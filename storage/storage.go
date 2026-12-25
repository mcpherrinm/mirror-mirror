// Package storage stores logs on disk, with the layout of a c2sp.org/tlog-mirror
// so that they can be served by a standard webserver.
package storage

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
	"golang.org/x/sync/errgroup"
)

// maxConcurrentWrites is how many tiles a SaveTiles call writes at a time.
const maxConcurrentWrites = 128

// Storage stores any number of logs in a directory, which can be the document
// root of a webserver. Each log has a subdirectory, named for its origin's hash.
type Storage struct {
	dir string
}

// New creates a Storage in dir, which is created when first written to.
func New(dir string) *Storage {
	return &Storage{dir: dir}
}

// SaveTiles writes tiles of the log with the given origin. They should already
// have been verified. If it fails, some of the tiles may have been written.
func (s *Storage) SaveTiles(origin string, tiles []tlog.Tile, data [][]byte) error {
	var group errgroup.Group
	group.SetLimit(maxConcurrentWrites)
	for i, t := range tiles {
		group.Go(func() error {
			return writeFile(s.path(origin, torchwood.TilePath(t)), data[i])
		})
	}
	return group.Wait()
}

// SaveCheckpoint writes the signed checkpoint of the log with the given origin,
// replacing any previous one. Every tile that it includes must be saved first,
// as this is what tells readers that they're available.
func (s *Storage) SaveCheckpoint(origin string, signed []byte) error {
	return writeFile(s.path(origin, "checkpoint"), signed)
}

// path is where a file is stored, given its URL path relative to the log's.
func (s *Storage) path(origin, urlPath string) string {
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(origin)))
	return filepath.Join(s.dir, hash, filepath.FromSlash(urlPath))
}

// writeFile atomically writes a file that a webserver can read, creating its
// directory if needed. The webserver will never see a partly written file.
func writeFile(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(f.Name()))
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		// CreateTemp makes files that only we can read.
		err = f.Chmod(0o644)
	}
	if err == nil {
		// Otherwise a crash could leave an empty file after the rename.
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
