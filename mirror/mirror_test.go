package mirror

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/multireader"
	"mcpherrin.ca/mirror-mirror/storage"
)

const (
	testOrigin = "oid/1.3.6.1.4.1.32473.1.0.7"
	// The hash is sha256 of 'oid/1.3.6.1.4.1.32473.1.0.7'
	testOriginHash = "82085dbcfbcf37d37c7e8bd29734a476e0fa591f43c0a203f5469bf529c54898"
)

// testLog is an issuer log that can grow, and a directory to mirror it to.
type testLog struct {
	source *multireader.Source
	signer *torchwood.CosignatureSigner
	dir    string

	mu     sync.Mutex        // held by requests, which can outlast a failed Sync
	files  map[string][]byte // served by the issuer
	reads  map[string]int    // requests for each file
	onRead func(path string) // called for each request, if set

	entries [][]byte
	hashes  []tlog.Hash
}

func newTestLog(t *testing.T) *testLog {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	l := &testLog{dir: t.TempDir(), reads: make(map[string]int)}
	l.signer, err = torchwood.NewCosignatureSigner("oid/1.3.6.1.4.1.32473.1", key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/7/")
		l.reads[path]++
		if l.onRead != nil {
			l.onRead(path)
		}
		data, ok := l.files[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	l.source, err = multireader.NewLogSource("issuer", srv.URL+"/7", multireader.NewHTTPClient(), "mirror-mirror-test")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *testLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	var hashes []tlog.Hash
	for _, i := range indexes {
		hashes = append(hashes, l.hashes[i])
	}
	return hashes, nil
}

// grow adds entries to the log. Only files for the new size are then served.
func (l *testLog) grow(t *testing.T, size int64, content string) {
	t.Helper()
	for i := int64(len(l.entries)); i < size; i++ {
		entry := fmt.Appendf(nil, "%s %d", content, i)
		hashes, err := tlog.StoredHashes(i, entry, l)
		if err != nil {
			t.Fatal(err)
		}
		l.entries = append(l.entries, entry)
		l.hashes = append(l.hashes, hashes...)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.files = make(map[string][]byte)
	for _, tile := range tlog.NewTiles(torchwood.TileHeight, 0, size) {
		data, err := tlog.ReadTileData(tile, l)
		if err != nil {
			t.Fatal(err)
		}
		l.files[torchwood.TilePath(tile)] = data
		if tile.L == 0 {
			var bundle []byte
			first := tile.N * torchwood.TileWidth
			for _, entry := range l.entries[first : first+int64(tile.W)] {
				if bundle, err = torchwood.AppendTileEntry(bundle, entry); err != nil {
					t.Fatal(err)
				}
			}
			tile.L = -1
			l.files[torchwood.TilePath(tile)] = bundle
		}
	}
	hash, err := tlog.TreeHash(size, l)
	if err != nil {
		t.Fatal(err)
	}
	c := torchwood.Checkpoint{Origin: testOrigin, N: size, Hash: hash}
	l.files["checkpoint"], err = note.Sign(&note.Note{Text: c.String()}, l.signer)
	if err != nil {
		t.Fatal(err)
	}
}

// restart returns a new Mirror, which only knows what's on disk.
func (l *testLog) restart(t *testing.T) *Mirror {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	store := storage.New(l.dir)
	janitor := storage.NewJanitor(store, logger)
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	wg.Go(func() { janitor.Run(ctx) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	m, err := New(multireader.NewMultiReader(testOrigin, l.signer.Verifier(), []*multireader.Source{l.source}, store, logger), store, janitor, logger)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// checkStored checks that everything served by the issuer has been stored.
func (l *testLog) checkStored(t *testing.T) {
	t.Helper()
	// Read it as Sunlight does, to check that our storage is compatible.
	stored, err := torchwood.NewTileFS(os.DirFS(filepath.Join(l.dir, testOriginHash)), torchwood.WithGzipDataTiles())
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) ([]byte, error) {
		tile, err := torchwood.ParseTilePath(path)
		if err != nil {
			return stored.ReadEndpoint(t.Context(), path) // the checkpoint
		}
		data, err := stored.ReadTiles(t.Context(), []tlog.Tile{tile})
		if err != nil {
			return nil, err
		}
		return data[0], nil
	}
	for path, want := range l.files {
		got, err := read(path)
		if err != nil {
			t.Error(err)
		} else if !bytes.Equal(got, want) {
			t.Errorf("stored %s doesn't match the issuer's", path)
		}
	}
}

func TestSync(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	running := l.restart(t)
	// These start and end both on and between tile boundaries.
	for _, size := range []int64{0, 10, 256, 300, 512, 1000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			l.grow(t, size, "entry")
			if err := running.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			l.checkStored(t)
		})
	}
}

func TestStatus(t *testing.T) {
	l := newTestLog(t)
	const size = 13000 // the last tile is read after the rest are verified
	l.grow(t, size, "entry")
	m := l.restart(t)
	if s := m.Status(); s.Size != 0 || s.Syncing != nil || s.Sources[0].Size != nil {
		t.Errorf("got status %+v before syncing", s)
	}

	var during Status
	l.onRead = func(path string) {
		if path == "tile/entries/050.p/200" {
			during = m.Status()
		}
	}
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p := during.Syncing; during.Size != 0 || p == nil || p.From != 0 || p.To != size || p.Verified != 12800 {
		t.Errorf("got status %+v with progress %+v while syncing", during, p)
	}
	s := m.Status()
	if s.Size != size || s.Syncing != nil {
		t.Errorf("got status %+v after syncing", s)
	}
	if src := s.Sources[0]; src.Type != "issuer" || src.Size == nil || *src.Size != size || src.CheckedAt.IsZero() {
		t.Errorf("got source %+v after syncing", src)
	}
}

func TestSyncAfterRestart(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	for _, size := range []int64{1000, 1500} {
		l.grow(t, size, "entry")
		if err := l.restart(t).Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		l.checkStored(t)
	}
	if n := l.reads["tile/entries/000"]; n != 1 {
		t.Errorf("read the first tile %d times, want 1", n)
	}

	// The stored checkpoint stays if the sources are behind.
	want := l.files["checkpoint"]
	l.grow(t, 1200, "entry")
	if err := l.restart(t).Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.files = map[string][]byte{"checkpoint": want}
	l.checkStored(t)
}

func TestSyncInterrupted(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	l.grow(t, 52*torchwood.TileWidth, "entry")
	// The client reads 50 tiles at a time, so this is in the second batch.
	const missing = "tile/entries/051"
	data := l.files[missing]
	l.mu.Lock()
	delete(l.files, missing)
	l.mu.Unlock()
	if err := l.restart(t).Sync(t.Context()); err == nil {
		t.Fatal("expected an error with a tile missing")
	}
	if _, err := storage.New(l.dir).ReadCheckpoint(testOrigin); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got error %v reading checkpoint, want it not to exist", err)
	}

	l.mu.Lock()
	l.files[missing] = data
	l.mu.Unlock()
	if err := l.restart(t).Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.checkStored(t)
	if n := l.reads["tile/entries/010"]; n != 1 {
		t.Errorf("read a tile that was already stored %d times, want 1", n)
	}
}

// The log growing shouldn't change what an interrupted sync is working towards.
func TestSyncPending(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	const first, second = 52*torchwood.TileWidth + 10, 54*torchwood.TileWidth + 20
	l.grow(t, first, "entry")
	l.mu.Lock()
	delete(l.files, "tile/entries/051") // in the second batch
	l.mu.Unlock()
	if err := l.restart(t).Sync(t.Context()); err == nil {
		t.Fatal("expected an error with a tile missing")
	}

	// The partial tiles of the first size are no longer served.
	l.grow(t, second, "entry")
	m := l.restart(t)
	for _, want := range []int64{first, second} {
		if err := m.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		c, err := storage.New(l.dir).ReadCheckpoint(testOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if c.N != want {
			t.Errorf("synced to size %d, want %d", c.N, want)
		}
	}
	l.checkStored(t)
}

func TestSyncCancelled(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)
	l.grow(t, 1000, "entry")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := l.restart(t).Sync(ctx); err == nil {
		t.Error("expected an error")
	}
}

func TestSyncInconsistent(t *testing.T) {
	t.Parallel()
	for _, size := range []int64{100, 300} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			l := newTestLog(t)
			l.grow(t, 100, "entry")
			if err := l.restart(t).Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			stored := l.files

			l.entries, l.hashes = nil, nil
			l.grow(t, size, "different")
			if err := l.restart(t).Sync(t.Context()); err == nil {
				t.Error("expected an error")
			}
			l.files = stored
			l.checkStored(t)
		})
	}
}

func TestJitter(t *testing.T) {
	const d = time.Minute
	seen := make(map[time.Duration]bool)
	for range 1000 {
		got := jitter(d)
		if got < d*9/10 || got > d*11/10 {
			t.Fatalf("jitter(%v) = %v, want within 10%%", d, got)
		}
		seen[got] = true
	}
	if len(seen) < 2 {
		t.Errorf("jitter(%v) always returned %v", d, jitter(d))
	}
	for _, d := range []time.Duration{0, 9} {
		if got := jitter(d); got != d {
			t.Errorf("jitter(%v) = %v, want it unchanged", d, got)
		}
	}
}
