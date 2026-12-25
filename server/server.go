// Package server serves stored logs over HTTP, as the monitoring prefix of a
// c2sp.org/tlog-mirror.
package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"filippo.io/torchwood"
	"mcpherrin.ca/mirror-mirror/storage"
)

type server struct {
	store   *storage.Storage
	origins map[string]string // by the hex SHA-256 hash of the origin
	log     *slog.Logger
}

// New creates a handler which serves the checkpoint and tiles of the logs with
// the given origins. Everything else is a 404, even if it's in the storage's
// directory: requests are parsed, instead of being used as file paths.
func New(store *storage.Storage, origins []string, logger *slog.Logger) http.Handler {
	s := &server{store: store, origins: make(map[string]string), log: logger}
	for _, o := range origins {
		s.origins[fmt.Sprintf("%x", sha256.Sum256([]byte(o)))] = o
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{hash}/checkpoint", s.checkpoint)
	mux.HandleFunc("GET /{hash}/tile/{tile...}", s.tile)
	return mux
}

func (s *server) checkpoint(w http.ResponseWriter, r *http.Request) {
	origin, ok := s.origins[r.PathValue("hash")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := s.store.ReadSignedCheckpoint(origin)
	s.serve(w, r, data, err, "text/plain; charset=utf-8", "public, max-age=5")
}

func (s *server) tile(w http.ResponseWriter, r *http.Request) {
	origin, ok := s.origins[r.PathValue("hash")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	path := "tile/" + r.PathValue("tile")
	t, err := torchwood.ParseTilePath(path)
	// ParseTilePath also accepts tile/data/ for entries, which isn't in the spec.
	if err != nil || torchwood.TilePath(t) != path {
		http.NotFound(w, r)
		return
	}
	data, err := s.store.ReadTile(origin, t)
	s.serve(w, r, data, err, "application/octet-stream", "public, max-age=31536000, immutable")
}

// serve responds with the result of reading from storage.
func (s *server) serve(w http.ResponseWriter, r *http.Request, data []byte, err error, contentType, cacheControl string) {
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "serving failed", "path", r.URL.Path, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("Access-Control-Allow-Origin", "*") // for viewers in a browser
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}
