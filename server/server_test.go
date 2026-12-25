package server

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
	"mcpherrin.ca/mirror-mirror/storage"
)

func TestServer(t *testing.T) {
	const served, notServed = "oid/1.3.6.1.4.1.32473.1.0.7", "oid/1.3.6.1.4.1.32473.1.0.8"
	hash := func(origin string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(origin))) }

	dir := t.TempDir()
	store := storage.New(dir)
	for _, origin := range []string{served, notServed} {
		tiles := []tlog.Tile{
			{H: torchwood.TileHeight, L: -1, N: 1234, W: torchwood.TileWidth},
			{H: torchwood.TileHeight, L: 0, N: 5, W: 7},
		}
		if err := store.SaveTiles(origin, tiles, [][]byte{[]byte("entries"), []byte("partial")}); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveCheckpoint(origin, []byte("checkpoint")); err != nil {
			t.Fatal(err)
		}
	}
	// Files that exist, but aren't part of a log.
	for _, name := range []string{"secret", hash(served) + "/secret", hash(served) + "/tile/0/secret", hash(served) + "/tile/0/.tmp-1"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	handler := New(store, []string{served}, slog.New(slog.DiscardHandler))
	log := "/" + hash(served)
	const text, binary = "text/plain; charset=utf-8", "application/octet-stream"
	tests := []struct {
		path, body, contentType string // no body means it's not found
	}{
		{log + "/checkpoint", "checkpoint", text},
		{log + "/tile/entries/x001/234", "entries", binary},
		{log + "/tile/0/005.p/7", "partial", binary},

		{log + "/tile/0/005", "", ""},         // not stored
		{log + "/tile/data/x001/234", "", ""}, // not the path of an entry bundle
		{log + "/tile/entries/x001", "", ""},  // a directory
		{log + "/tile/0/005.p/07", "", ""},    // not canonical
		{log + "/tile/0/", "", ""},            // a directory
		{log + "/tile/0/secret", "", ""},
		{log + "/tile/0/.tmp-1", "", ""},
		{log + "/tile/0/%2e%2e/%2e%2e/secret", "", ""},
		{log + "/tile/..%2f..%2fsecret", "", ""},
		{log + "/secret", "", ""},
		{"/secret", "", ""},
		{"/", "", ""},
		{"/" + hash(notServed) + "/checkpoint", "", ""},
		{"/" + hash(notServed) + "/tile/entries/x001/234", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if tc.body == "" {
				if w.Code != http.StatusNotFound {
					t.Errorf("got status %d with body %q, want 404", w.Code, w.Body)
				}
				return
			}
			if w.Code != http.StatusOK || w.Body.String() != tc.body {
				t.Errorf("got status %d with body %q, want %q", w.Code, w.Body, tc.body)
			}
			if got := w.Header().Get("Content-Type"); got != tc.contentType {
				t.Errorf("got content type %q, want %q", got, tc.contentType)
			}
		})
	}
}
