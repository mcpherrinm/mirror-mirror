package push

import (
	"bytes"
	"compress/gzip"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/storage"
)

const testOrigin = "oid/1.3.6.1.4.1.32473.1.0.7"

func newSigner(t *testing.T, name string) *torchwood.CosignatureSigner {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := torchwood.NewCosignatureSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// testLog is a log with a copy in storage.
type testLog struct {
	signer *torchwood.CosignatureSigner
	store  *storage.Storage
	hashes []tlog.Hash // stored hashes
}

func testEntry(i int64) []byte { return fmt.Appendf(nil, "entry %d", i) }

func (l *testLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	var hashes []tlog.Hash
	for _, i := range indexes {
		hashes = append(hashes, l.hashes[i])
	}
	return hashes, nil
}

func newTestLog(t *testing.T, size int64) *testLog {
	t.Helper()
	l := &testLog{signer: newSigner(t, "oid/1.3.6.1.4.1.32473.1"), store: storage.New(t.TempDir())}
	for i := range size {
		hashes, err := tlog.StoredHashes(i, testEntry(i), l)
		if err != nil {
			t.Fatal(err)
		}
		l.hashes = append(l.hashes, hashes...)
	}
	return l
}

// save stores the log's first size entries.
func (l *testLog) save(t *testing.T, size int64) {
	t.Helper()
	tiles := tlog.NewTiles(torchwood.TileHeight, 0, size)
	var data [][]byte
	for _, tile := range tiles {
		d, err := tlog.ReadTileData(tile, l)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, d)
	}
	for _, tile := range tiles {
		if tile.L != 0 {
			continue
		}
		var bundle []byte
		for i := range tile.W {
			bundle, _ = torchwood.AppendTileEntry(bundle, testEntry(tile.N*torchwood.TileWidth+int64(i)))
		}
		tile.L = -1
		tiles, data = append(tiles, tile), append(data, bundle)
	}
	if err := errors.Join(l.store.SaveTiles(testOrigin, tiles, data),
		l.store.SavePending(testOrigin, l.checkpoint(t, size, l.signer)),
		l.store.CommitPending(testOrigin)); err != nil {
		t.Fatal(err)
	}
}

func (l *testLog) tree(t *testing.T, size int64) tlog.Tree {
	t.Helper()
	hash, err := tlog.TreeHash(size, l)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Tree{N: size, Hash: hash}
}

func (l *testLog) checkpoint(t *testing.T, size int64, signer note.Signer) []byte {
	t.Helper()
	c := torchwood.Checkpoint{Origin: testOrigin, Tree: l.tree(t, size)}
	signed, err := note.Sign(&note.Note{Text: c.String()}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// testMirror is a c2sp.org/tlog-mirror. It checks that requests follow the spec,
// and have the same contents as the log. It's the HTTP client's transport, as real
// connections don't work with synctest.
type testMirror struct {
	t      *testing.T
	log    *testLog
	signer *torchwood.CosignatureSigner

	mu                  sync.Mutex // protects the fields below
	size, pending, next int64
	posts               int
}

func (m *testMirror) set(size int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.size, m.pending, m.next = size, size, size
}

func (m *testMirror) get() (size int64, posts int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.size, m.posts
}

func newTestMirror(t *testing.T, l *testLog) (*testMirror, *Pusher) {
	tm := &testMirror{t: t, log: l, signer: newSigner(t, "oid/1.3.6.1.4.1.32473.2")}
	m := NewMirror(tm.signer.Verifier(), "https://mirror.example/monitoring", "https://mirror.example/submission/", "mirror-mirror-test")
	m.client.Transport = tm
	return tm, New(testOrigin, l.signer.Verifier(), l.store, m, slog.New(slog.DiscardHandler))
}

func (m *testMirror) RoundTrip(r *http.Request) (*http.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := httptest.NewRecorder()
	if r.UserAgent() != "mirror-mirror-test" {
		m.t.Errorf("got user agent %q", r.UserAgent())
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /monitoring/" + storage.OriginHash(testOrigin) + "/checkpoint":
		if m.size == 0 {
			http.NotFound(w, r)
		} else {
			w.Write(m.log.checkpoint(m.t, m.size, m.signer))
		}
	case "POST /submission/add-checkpoint":
		m.posts++
		m.addCheckpoint(w, r)
	case "POST /submission/add-entries":
		m.posts++
		m.addEntries(w, r)
	default:
		m.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
	return w.Result(), nil
}

func (m *testMirror) addCheckpoint(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	header, signed, _ := strings.Cut(string(body), "\n\n")
	lines := strings.Split(header, "\n")
	c, _, err := torchwood.VerifyCheckpoint([]byte(signed), torchwood.ThresholdPolicy(2,
		torchwood.OriginPolicy(testOrigin), torchwood.SingleVerifierPolicy(m.log.signer.Verifier())))
	if err != nil {
		m.t.Errorf("add-checkpoint: %v in %.200q", err, body)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if lines[0] != fmt.Sprintf("old %d", m.pending) {
		w.WriteHeader(http.StatusConflict)
		fmt.Fprintln(w, m.pending)
		return
	}
	var proof tlog.TreeProof
	for _, line := range lines[1:] {
		h, err := tlog.ParseHash(line)
		if err != nil {
			m.t.Error(err)
		}
		proof = append(proof, h)
	}
	if m.pending > 0 {
		if err := tlog.CheckTree(proof, c.N, c.Hash, m.pending, m.log.tree(m.t, m.pending).Hash); err != nil {
			m.t.Errorf("add-checkpoint from %d: %v", m.pending, err)
		}
	} else if len(proof) > 0 {
		m.t.Error("add-checkpoint has a proof from size 0")
	}
	m.pending = c.N
}

func (m *testMirror) addEntries(w http.ResponseWriter, r *http.Request) {
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		m.t.Error(err)
		return
	}
	body, err := io.ReadAll(z)
	if err != nil {
		m.t.Error(err)
	}
	b := bytes.NewBuffer(body)
	if origin := string(b.Next(int(b.Next(1)[0]))); origin != testOrigin {
		m.t.Errorf("add-entries has origin %q", origin)
	}
	start := int64(binary.BigEndian.Uint64(b.Next(8)))
	end := int64(binary.BigEndian.Uint64(b.Next(8)))
	ticket := string(b.Next(int(binary.BigEndian.Uint16(b.Next(2)))))
	if ticket != "" && ticket != "ticket" {
		m.t.Errorf("got ticket %q", ticket)
	}
	info := func(status int) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "%d\n%d\n%s\n", m.pending, m.next, base64.StdEncoding.EncodeToString([]byte("ticket")))
	}
	if end != m.pending || start > m.next || m.next-start > 2048 {
		info(http.StatusConflict)
		return
	}

	packages := 0
	for ; b.Len() > 0; packages++ {
		first := start / torchwood.TileWidth * torchwood.TileWidth
		last := min(first+torchwood.TileWidth, end)
		for ; start < last; start++ {
			entry := b.Next(int(binary.BigEndian.Uint16(b.Next(2))))
			if !bytes.Equal(entry, testEntry(start)) {
				m.t.Fatalf("got entry %q at %d", entry, start)
			}
		}
		proof := make(torchwood.SubtreeProof, b.Next(1)[0])
		for i := range proof {
			copy(proof[i][:], b.Next(tlog.HashSize))
		}
		hash, err := torchwood.SubtreeHash(first, last, m.log)
		if err != nil {
			m.t.Fatal(err)
		}
		if err := torchwood.CheckSubtree(proof, end, m.log.tree(m.t, end).Hash, first, last, hash); err != nil {
			m.t.Fatalf("proof for [%d, %d) in %d: %v", first, last, end, err)
		}
		m.next = max(m.next, start)
	}
	if packages > 32 {
		m.t.Errorf("got %d packages in one request", packages)
	}
	if m.next < end {
		if packages == 0 {
			m.t.Error("got no packages")
		}
		info(http.StatusAccepted)
		return
	}
	m.size = end
	_, sigs, _ := strings.Cut(string(m.log.checkpoint(m.t, end, m.signer)), "\n\n")
	io.WriteString(w, sigs)
}

func TestUpdate(t *testing.T) {
	const size = 40*torchwood.TileWidth + 10 // more than fits in one request
	l := newTestLog(t, size)
	l.save(t, size)
	for _, tc := range []struct {
		name                string
		size, pending, next int64
	}{
		{name: "empty"},
		{"within a tile", 300, 300, 300},
		{"between tiles", 512, 512, 512},
		{"within last tile", size - 5, size - 5, size - 5},
		{"interrupted", 300, 9000, 1000},
		{"interrupted when far ahead", 300, 9000, 5000}, // which conflicts with our guess
		{"interrupted with only our checkpoint", 0, size, 0},
		{"interrupted before finishing", 0, size, size},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, p := newTestMirror(t, l)
			m.size, m.pending, m.next = tc.size, tc.pending, tc.next
			if err := p.update(t.Context(), size); err != nil {
				t.Fatal(err)
			}
			if m.size != size {
				t.Errorf("mirror has size %d, want %d", m.size, size)
			}
		})
	}
}

func TestUpdateMirrorAhead(t *testing.T) {
	l := newTestLog(t, 600)
	l.save(t, 500)
	m, p := newTestMirror(t, l)
	m.size, m.pending, m.next = 300, 600, 400
	if err := p.update(t.Context(), 500); err == nil {
		t.Error("expected an error when the mirror has a larger pending checkpoint")
	}
	if m.pending != 600 || m.size != 300 {
		t.Errorf("mirror changed to size %d, pending %d", m.size, m.pending)
	}
}

func TestReadDeletedPartialTile(t *testing.T) {
	l := newTestLog(t, 600)
	l.save(t, 600) // so it has a full tile 1, and no partial ones
	partial := tlog.Tile{H: torchwood.TileHeight, L: 0, N: 1, W: 44}
	want, err := tlog.ReadTileData(partial, l)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tileReader{l.store, testOrigin}.ReadTiles(t.Context(), []tlog.Tile{partial})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[0], want) {
		t.Error("got the wrong contents")
	}
}

func TestRunDelay(t *testing.T) {
	const interval, delay = time.Minute, 10 * time.Minute
	for _, tc := range []struct {
		name   string
		others int64 // size that something else pushes during the delay
		pushed bool
	}{
		{"nothing else pushes", 100, true},
		{"still behind", 250, true},
		{"up to date", 300, false},
		{"ahead", 350, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newTestLog(t, 400)
				l.save(t, 300)
				m, p := newTestMirror(t, l)
				m.set(100)
				go p.Run(t.Context(), interval, delay)

				time.Sleep(delay - time.Second)
				synctest.Wait()
				if _, posts := m.get(); posts != 0 {
					t.Error("pushed before the delay")
				}
				m.set(tc.others)
				l.save(t, 400)

				// The mirror is behind again, but not for long enough yet.
				time.Sleep(interval + time.Second)
				synctest.Wait()
				size, posts := m.get()
				if pushed := posts > 0; pushed != tc.pushed {
					t.Errorf("pushed: %v, want %v", pushed, tc.pushed)
				}
				if tc.pushed && size != 400 {
					t.Errorf("pushed size %d, want our latest of 400", size)
				}

				time.Sleep(delay + interval)
				synctest.Wait()
				if size, _ := m.get(); size != 400 {
					t.Errorf("mirror still has size %d after another delay", size)
				}
			})
		})
	}
}
