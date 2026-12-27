// Package server serves stored logs over HTTP, as the monitoring prefix of a
// c2sp.org/tlog-mirror.
package server

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"filippo.io/torchwood"
	"mcpherrin.ca/mirror-mirror/mirror"
	"mcpherrin.ca/mirror-mirror/storage"
)

// index is a page that shows mirror.json as a table.
//
//go:embed index.html
var index []byte

type server struct {
	store   *storage.Storage
	mirrors map[string]*mirror.Mirror // by the hex SHA-256 hash of the origin
	log     *slog.Logger
}

// Run a webserver. Returns early if listenAddr is empty.
func Run(ctx context.Context, listenAddr string, store *storage.Storage, mirrors []*mirror.Mirror, logger *slog.Logger) error {
	if listenAddr == "" {
		// Don't run a server if no listen address configured
		return nil
	}

	srv := &http.Server{
		Handler:           handler(store, mirrors, logger),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	logger.Info("serving", "addr", listener.Addr().String())

	// Allow a graceful shutdown
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
	})

	err = srv.Serve(listener)
	if !stop() {
		<-stopped
		return nil
	}

	return fmt.Errorf("serving HTTP: %w", err)
}

// logStatus is the status of a log in mirror.json.
type logStatus struct {
	Path string `json:"path"` // of the log on this server
	mirror.Status
}

func handler(store *storage.Storage, mirrors []*mirror.Mirror, logger *slog.Logger) http.Handler {
	s := &server{store: store, mirrors: make(map[string]*mirror.Mirror), log: logger}
	for _, m := range mirrors {
		s.mirrors[storage.OriginHash(m.Origin())] = m
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		s.serve(w, r, index, nil, "text/html; charset=utf-8", "public, max-age=5")
	})
	mux.HandleFunc("GET /mirror.json", s.status)
	mux.HandleFunc("GET /{hash}/checkpoint", s.checkpoint)
	mux.HandleFunc("GET /{hash}/tile/{tile...}", s.tile)

	return mux
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	logs := make(map[string]logStatus)
	for hash, m := range s.mirrors {
		logs[m.Origin()] = logStatus{hash, m.Status()}
	}
	data, err := json.MarshalIndent(map[string]any{"logs": logs}, "", "  ")
	s.serve(w, r, append(data, '\n'), err, "application/json", "public, max-age=5")
}

func (s *server) checkpoint(w http.ResponseWriter, r *http.Request) {
	m, ok := s.mirrors[r.PathValue("hash")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := s.store.ReadSignedCheckpoint(m.Origin())
	s.serve(w, r, data, err, "text/plain; charset=utf-8", "public, max-age=5")
}

func (s *server) tile(w http.ResponseWriter, r *http.Request) {
	m, ok := s.mirrors[r.PathValue("hash")]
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
	data, err := s.store.ReadStoredTile(m.Origin(), t)
	if err == nil && storage.Gzipped(t) {
		// c2sp.org/tlog-tiles allows this whatever the request's Accept-Encoding.
		w.Header().Set("Content-Encoding", "gzip")
	}
	s.serve(w, r, data, err, "application/octet-stream", "public, max-age=31536000, immutable")
}

// serve responds with data, or an error if there was one getting it.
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
