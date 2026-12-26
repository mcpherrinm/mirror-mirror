package multireader

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/storage"
)

const (
	testOrigin    = "oid/1.3.6.1.4.1.32473.1.0.7"
	testUserAgent = "mirror-mirror-test"

	issuerPath = "/base/7/"
	// The hash is sha256 of 'oid/1.3.6.1.4.1.32473.1.0.7'
	mirrorPath = "/base/82085dbcfbcf37d37c7e8bd29734a476e0fa591f43c0a203f5469bf529c54898/"
)

// testSource is a Source with a server for its files, which are keyed by path.
type testSource struct {
	*Source
	signer *torchwood.CosignatureSigner
	files  map[string][]byte
}

func newTestSource(t *testing.T, name string, mirror bool) *testSource {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := torchwood.NewCosignatureSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	ts := &testSource{signer: signer, files: make(map[string][]byte)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != testUserAgent {
			t.Errorf("got user agent %q, want %q", r.UserAgent(), testUserAgent)
		}
		data, ok := ts.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	if mirror {
		ts.Source, err = NewMirrorSource(signer.Verifier(), srv.URL+"/base", NewHTTPClient(), testUserAgent)
	} else {
		ts.Source, err = NewLogSource(signer.Name(), srv.URL+"/base/7", NewHTTPClient(), testUserAgent)
	}
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

// newTestReader returns a reader of testOrigin, and its issuer and one mirror.
func newTestReader(t *testing.T) (m *MultiReader, issuer, mirror *testSource) {
	t.Helper()
	issuer = newTestSource(t, "oid/1.3.6.1.4.1.32473.1", false)
	mirror = newTestSource(t, "oid/1.3.6.1.4.1.32473.2", true)
	m = NewMultiReader(testOrigin, issuer.signer.Verifier(), []*Source{issuer.Source, mirror.Source}, storage.New(t.TempDir()), slog.New(slog.DiscardHandler))
	return m, issuer, mirror
}

func signCheckpoint(t *testing.T, size int64, hash tlog.Hash, signers ...*testSource) []byte {
	t.Helper()
	var noteSigners []note.Signer
	for _, s := range signers {
		noteSigners = append(noteSigners, s.signer)
	}
	c := torchwood.Checkpoint{Origin: testOrigin, Tree: tlog.Tree{N: size, Hash: hash}}
	signed, err := note.Sign(&note.Note{Text: c.String()}, noteSigners...)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestCheckpointSignatures(t *testing.T) {
	m, issuer, mirror := newTestReader(t)
	hash := tlog.Hash{1}

	// Mirror checkpoints are ignored unless both it and the issuer signed.
	issuer.files[issuerPath+"checkpoint"] = signCheckpoint(t, 10, hash, issuer)
	for _, signer := range []*testSource{issuer, mirror} {
		mirror.files[mirrorPath+"checkpoint"] = signCheckpoint(t, 20, hash, signer)
		c, _, err := m.Checkpoint(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if c.N != 10 {
			t.Errorf("used a mirror checkpoint signed only by %s", signer.name)
		}
	}

	// The mirror's cosignature isn't included in the result.
	mirror.files[mirrorPath+"checkpoint"] = signCheckpoint(t, 20, hash, issuer, mirror)
	c, signed, err := m.Checkpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if c.N != 20 {
		t.Errorf("got size %d, want 20", c.N)
	}
	n, err := note.Open(signed, note.VerifierList(issuer.signer.Verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Sigs) != 1 || len(n.UnverifiedSigs) != 0 {
		t.Errorf("checkpoint isn't signed by only the issuer:\n%s", signed)
	}

	// A smaller checkpoint doesn't replace it.
	delete(mirror.files, mirrorPath+"checkpoint")
	c, _, err = m.Checkpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if c.N != 20 {
		t.Errorf("went back to size %d from 20", c.N)
	}

	delete(issuer.files, issuerPath+"checkpoint")
	if _, _, err := m.Checkpoint(t.Context()); err == nil {
		t.Error("expected an error with no checkpoints available")
	}
}

func TestCheckpointSplitView(t *testing.T) {
	m, issuer, mirror := newTestReader(t)
	issuer.files[issuerPath+"checkpoint"] = signCheckpoint(t, 256, tlog.Hash{1}, issuer)
	mirror.files[mirrorPath+"checkpoint"] = signCheckpoint(t, 256, tlog.Hash{2}, issuer, mirror)
	if _, _, err := m.Checkpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := m.sourcesFor(tlog.Tile{H: torchwood.TileHeight, W: torchwood.TileWidth})
	if !slices.Equal(got, []*Source{issuer.Source}) {
		t.Error("tiles would be read from a mirror with an inconsistent checkpoint")
	}
}

func TestSourcesFor(t *testing.T) {
	big, small := &Source{name: "big"}, &Source{name: "small"}
	failed := &Source{name: "failed", failedUntil: time.Now().Add(time.Hour)}
	m := &MultiReader{
		sources: []*Source{failed, big, small},
		sizes:   map[*Source]int64{big: 1000, small: 600, failed: 600},
	}
	for _, tc := range []struct {
		name    string
		level   int
		n       int64
		width   int
		want    []*Source
		shuffle bool // the first two can be in either order
	}{
		{"full tile", 0, 1, 256, []*Source{big, small, failed}, true},
		{"full tile only in big", 0, 2, 256, []*Source{big}, false},
		{"full entry tile only in big", -1, 2, 256, []*Source{big}, false},
		{"small's partial tile", 0, 2, 88, []*Source{small, big, failed}, false},
		{"beyond small's partial tile", 0, 2, 89, []*Source{big}, false},
		{"beyond every checkpoint", 0, 3, 233, nil, false},
		{"level 1", 1, 0, 2, []*Source{small, big, failed}, false},
		{"level 1 only in big", 1, 0, 3, []*Source{big}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := make(map[*Source]bool)
			for range 100 {
				got := m.sourcesFor(tlog.Tile{H: torchwood.TileHeight, L: tc.level, N: tc.n, W: tc.width})
				if len(got) > 0 {
					first[got[0]] = true
				}
				if tc.shuffle && len(got) > 1 && got[0] != tc.want[0] {
					got[0], got[1] = got[1], got[0]
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %v, want %v", names(got), names(tc.want))
				}
			}
			if tc.shuffle && len(first) != 2 {
				t.Error("equally good sources aren't shuffled")
			}
		})
	}
}

func names(sources []*Source) []string {
	var names []string
	for _, s := range sources {
		names = append(names, s.name)
	}
	return names
}

func TestReadTilesTruncated(t *testing.T) {
	m, issuer, mirror := newTestReader(t)
	m.sizes[issuer.Source], m.sizes[mirror.Source] = 256, 200
	var entries, hashes []byte
	for i := range torchwood.TileWidth {
		var err error
		if entries, err = torchwood.AppendTileEntry(entries, bytes.Repeat([]byte{byte(i)}, i)); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, bytes.Repeat([]byte{byte(i)}, tlog.HashSize)...)
	}
	// Only the issuer has the full tiles, and nobody has the partial ones.
	issuer.files[issuerPath+"tile/entries/000"] = entries
	issuer.files[issuerPath+"tile/0/000"] = hashes

	const width = 3
	data, err := m.ReadTiles(t.Context(), []tlog.Tile{
		{H: torchwood.TileHeight, L: -1, W: width},
		{H: torchwood.TileHeight, L: 0, W: width},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0, 0, 0, 1, 1, 0, 2, 2, 2}; !bytes.Equal(data[0], want) {
		t.Errorf("got entries %v, want %v", data[0], want)
	}
	if want := hashes[:width*tlog.HashSize]; !bytes.Equal(data[1], want) {
		t.Errorf("got hashes %x, want %x", data[1], want)
	}
}

func TestReadTilesFailover(t *testing.T) {
	m, issuer, mirror := newTestReader(t)
	m.sizes[issuer.Source], m.sizes[mirror.Source] = 300, 300
	full := tlog.Tile{H: torchwood.TileHeight, W: torchwood.TileWidth}
	partial := tlog.Tile{H: torchwood.TileHeight, N: 1, W: 44}
	issuer.files[issuerPath+torchwood.TilePath(full)] = []byte("full")

	// Neither of these mean that there's anything wrong with the source.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.ReadTiles(cancelled, []tlog.Tile{full}); err == nil {
		t.Error("expected an error when cancelled")
	}
	if _, err := m.ReadTiles(t.Context(), []tlog.Tile{partial}); err == nil {
		t.Error("expected an error for a tile that's missing everywhere")
	}
	if !issuer.healthy() || !mirror.healthy() {
		t.Fatal("source was marked as failed")
	}

	// The mirror is missing this tile, so is marked as failed once it's chosen.
	for range 100 {
		data, err := m.ReadTiles(t.Context(), []tlog.Tile{full})
		if err != nil {
			t.Fatal(err)
		}
		if string(data[0]) != "full" {
			t.Fatalf("got %q", data[0])
		}
	}
	if mirror.healthy() || !issuer.healthy() {
		t.Error("expected only the mirror to be marked as failed")
	}
}
