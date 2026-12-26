package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	testOrigin = "oid/1.3.6.1.4.1.32473.1.0.7"
	// The hash is sha256 of 'oid/1.3.6.1.4.1.32473.1.0.7'
	testOriginHash = "82085dbcfbcf37d37c7e8bd29734a476e0fa591f43c0a203f5469bf529c54898"
)

func TestSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s := New(dir)
	tiles := []tlog.Tile{
		{H: torchwood.TileHeight, L: -1, N: 1234, W: torchwood.TileWidth},
		{H: torchwood.TileHeight, L: 0, N: 5, W: torchwood.TileWidth},
		{H: torchwood.TileHeight, L: 1, N: 0, W: 7},
	}
	if err := s.SaveTiles(testOrigin, tiles, [][]byte{[]byte("entries"), []byte("full"), []byte("partial")}); err != nil {
		t.Fatal(err)
	}
	for _, checkpoint := range []string{"old", "new"} {
		if err := errors.Join(s.SavePending(testOrigin, []byte(checkpoint)), s.CommitPending(testOrigin)); err != nil {
			t.Fatal(err)
		}
	}

	for urlPath, want := range map[string]string{
		"tile/entries/x001/234": "entries",
		"tile/0/005":            "full",
		"tile/1/000.p/7":        "partial",
		"checkpoint":            "new",
	} {
		path := filepath.Join(dir, testOriginHash, filepath.FromSlash(urlPath))
		got, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
			continue
		}
		if strings.HasPrefix(urlPath, "tile/entries/") {
			if got, err = decompress(got); err != nil {
				t.Errorf("%s isn't gzipped: %v", path, err)
			}
		}
		if string(got) != want {
			t.Errorf("%s contains %q, want %q", path, got, want)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("%s has mode %v, so a webserver may not be able to read it", path, info.Mode())
		}
	}

	for i, want := range []string{"entries", "full", "partial"} {
		if got, err := s.ReadTile(testOrigin, tiles[i]); err != nil || string(got) != want {
			t.Errorf("ReadTile(%v) = %q, %v, want %q", tiles[i], got, err, want)
		}
	}

	// Temporary files should have been renamed.
	entries, err := os.ReadDir(filepath.Join(dir, testOriginHash))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("got %v, want only the checkpoint and tile directory", entries)
	}
}
