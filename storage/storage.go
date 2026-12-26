// Package storage stores logs on disk, with the layout of a c2sp.org/tlog-mirror
// so that they can be served by a standard webserver.
//
// Entry bundles are gzipped, without changing their names, so the webserver must
// add "Content-Encoding: gzip" to everything in tile/entries/. This is the same
// as Sunlight's storage. Hash tiles aren't compressible, so they're stored as is.
package storage

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
	"golang.org/x/sync/errgroup"
)

// maxConcurrentWrites is how many tiles a SaveTiles call writes at a time.
const maxConcurrentWrites = 128

// pendingName is the file for a log's pending checkpoint.
const pendingName = "pending-checkpoint"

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
			if old, err := s.ReadTile(origin, t); err == nil && bytes.Equal(old, data[i]) {
				return nil // writing is much slower than reading
			}
			stored := data[i]
			if Gzipped(t) {
				var err error
				if stored, err = compress(stored); err != nil {
					return err
				}
			}
			return writeFile(s.path(origin, torchwood.TilePath(t)), stored)
		})
	}
	return group.Wait()
}

// ReadTile reads a tile of the log with the given origin. The error matches
// fs.ErrNotExist if it hasn't been saved.
func (s *Storage) ReadTile(origin string, t tlog.Tile) ([]byte, error) {
	data, err := s.ReadStoredTile(origin, t)
	if err != nil || !Gzipped(t) {
		return data, err
	}
	if data, err = decompress(data); err != nil {
		return nil, fmt.Errorf("decompressing %s: %w", torchwood.TilePath(t), err)
	}
	return data, nil
}

// ReadStoredTile is like ReadTile, but doesn't decompress tiles that are Gzipped.
func (s *Storage) ReadStoredTile(origin string, t tlog.Tile) ([]byte, error) {
	return os.ReadFile(s.path(origin, torchwood.TilePath(t)))
}

// Gzipped returns whether a tile is stored gzipped, which entry bundles are.
func Gzipped(t tlog.Tile) bool {
	return t.L == -1
}

// TruncateTile returns the contents of the partial tile t, given those of the
// full tile. The result isn't verified.
func TruncateTile(full []byte, t tlog.Tile) ([]byte, error) {
	if t.L >= 0 {
		size := t.W * tlog.HashSize
		if len(full) < size {
			return nil, fmt.Errorf("tile is only %d bytes", len(full))
		}
		return full[:size], nil
	}
	rest := full
	for range t.W {
		var err error
		if _, rest, err = torchwood.ReadTileEntry(rest); err != nil {
			return nil, err
		}
	}
	return full[:len(full)-len(rest)], nil
}

// SavePending writes the signed checkpoint that the log with the given origin is
// being synced to, replacing any previous one. It isn't served to readers.
func (s *Storage) SavePending(origin string, signed []byte) error {
	return writeFile(s.path(origin, pendingName), signed)
}

// CommitPending makes the pending checkpoint of the log with the given origin
// its checkpoint, replacing any previous one. Every tile that it includes must be
// saved first, as this is what tells readers that they're available.
func (s *Storage) CommitPending(origin string) error {
	return os.Rename(s.path(origin, pendingName), s.path(origin, "checkpoint"))
}

// ReadSignedCheckpoint reads the checkpoint of the log with the given origin, as
// it was saved. The error matches fs.ErrNotExist if there isn't one.
func (s *Storage) ReadSignedCheckpoint(origin string) ([]byte, error) {
	return os.ReadFile(s.path(origin, "checkpoint"))
}

// ReadCheckpoint reads the checkpoint of the log with the given origin. The
// error matches fs.ErrNotExist if there isn't one. Signatures aren't verified,
// as that should be done before saving it.
func (s *Storage) ReadCheckpoint(origin string) (torchwood.Checkpoint, error) {
	return s.readCheckpoint(origin, "checkpoint")
}

// ReadPending is like ReadCheckpoint, for the pending checkpoint.
func (s *Storage) ReadPending(origin string) (torchwood.Checkpoint, error) {
	return s.readCheckpoint(origin, pendingName)
}

func (s *Storage) readCheckpoint(origin, name string) (torchwood.Checkpoint, error) {
	signed, err := os.ReadFile(s.path(origin, name))
	if err != nil {
		return torchwood.Checkpoint{}, err
	}
	// With no verifiers, a well-formed note always gives this error.
	_, err = note.Open(signed, note.VerifierList())
	unverified, ok := errors.AsType[*note.UnverifiedNoteError](err)
	if !ok {
		return torchwood.Checkpoint{}, fmt.Errorf("parsing checkpoint: %w", err)
	}
	c, err := torchwood.ParseCheckpoint(unverified.Note.Text)
	if err != nil {
		return torchwood.Checkpoint{}, err
	}
	if c.Origin != origin {
		return torchwood.Checkpoint{}, fmt.Errorf("checkpoint has origin %q, want %q", c.Origin, origin)
	}
	return c, nil
}

// OriginHash is the hex SHA-256 hash of a log's origin. It names the log's
// directory in storage, and is the log's path in a c2sp.org/tlog-mirror's URLs.
func OriginHash(origin string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(origin)))
}

// path is where a file is stored, given its URL path relative to the log's.
func (s *Storage) path(origin, urlPath string) string {
	return filepath.Join(s.dir, OriginHash(origin), filepath.FromSlash(urlPath))
}

// compress uses the default level, as Sunlight does, so that our files are the
// same as its are if built with the same version of Go.
func compress(data []byte) ([]byte, error) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func decompress(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r) // which also verifies the checksum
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
