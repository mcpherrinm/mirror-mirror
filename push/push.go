// Package push keeps other mirrors up to date, by pushing our copies of logs to
// those that have fallen behind.
package push

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/storage"
)

// Pusher pushes a single log to a single mirror.
type Pusher struct {
	origin   string
	verifier note.Verifier // of the log's signatures
	storage  *storage.Storage
	mirror   *Mirror
	log      *slog.Logger

	size int64 // of the mirror's checkpoint, when we last knew
}

// New creates a Pusher of the log with the given origin, whose checkpoints are
// signed by verifier, from store to mirror.
func New(origin string, verifier note.Verifier, store *storage.Storage, mirror *Mirror, logger *slog.Logger) *Pusher {
	return &Pusher{
		origin:   origin,
		verifier: verifier,
		storage:  store,
		mirror:   mirror,
		log:      logger.With("origin", origin, "mirror", mirror.cosigner.Name()),
	}
}

// Run pushes to the mirror whenever it has fallen behind, until ctx is
// cancelled. It looks for a new checkpoint in storage about every interval.
//
// The mirror has fallen behind if it still doesn't have a checkpoint after we've
// had it for the delay. So we don't do anything if something else is keeping the
// mirror up to date, even if it's always slightly behind us.
func (p *Pusher) Run(ctx context.Context, interval, delay time.Duration) {
	// Start at a random time, so that logs aren't all pushed at the same moment.
	wait := rand.N(interval)
	for sleep(ctx, wait) {
		wait = interval
		c, _, err := p.checkpoint()
		if err != nil {
			p.log.ErrorContext(ctx, "reading checkpoint to push", "error", err)
			continue
		}
		if c.N <= p.size {
			continue
		}
		if !sleep(ctx, delay) {
			return
		}
		if err := p.update(ctx, c.N); err != nil && ctx.Err() == nil {
			p.log.WarnContext(ctx, "push failed", "error", err)
		}
	}
}

// sleep returns whether it finished before the context was cancelled.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return ctx.Err() == nil
	}
}

// update pushes our latest checkpoint if the mirror is smaller than want.
func (p *Pusher) update(ctx context.Context, want int64) error {
	size, err := p.mirror.size(ctx, p.origin)
	if err != nil {
		return fmt.Errorf("fetching mirror's checkpoint: %w", err)
	}
	p.size = size
	if size >= want {
		return nil
	}

	c, signed, err := p.checkpoint() // which may be newer than want
	if err != nil {
		return err
	}
	p.log.InfoContext(ctx, "pushing", "from", size, "to", c.N)
	start := time.Now()
	if err := p.mirror.push(ctx, c, signed, tileReader{p.storage, p.origin}, size); err != nil {
		return err
	}
	p.size = c.N
	p.log.InfoContext(ctx, "pushed", "size", c.N, "duration", time.Since(start))
	return nil
}

// checkpoint returns our checkpoint, which has a size of zero if there's none.
func (p *Pusher) checkpoint() (torchwood.Checkpoint, []byte, error) {
	signed, err := p.storage.ReadSignedCheckpoint(p.origin)
	if errors.Is(err, fs.ErrNotExist) {
		return torchwood.Checkpoint{}, nil, nil
	}
	if err != nil {
		return torchwood.Checkpoint{}, nil, err
	}
	policy := torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(p.origin), torchwood.SingleVerifierPolicy(p.verifier))
	c, _, err := torchwood.VerifyCheckpoint(signed, policy)
	return c, signed, err
}

// tileReader reads a log's tiles from storage.
type tileReader struct {
	storage *storage.Storage
	origin  string
}

var _ torchwood.TileReader = tileReader{}

func (r tileReader) ReadTiles(ctx context.Context, tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, t := range tiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var err error
		data[i], err = r.storage.ReadTile(r.origin, t)
		if errors.Is(err, fs.ErrNotExist) && t.W < torchwood.TileWidth {
			// We've grown while pushing, and deleted the partial tile.
			full := t
			full.W = torchwood.TileWidth
			if data[i], err = r.storage.ReadTile(r.origin, full); err == nil {
				data[i], err = storage.TruncateTile(data[i], t)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func (r tileReader) SaveTiles([]tlog.Tile, [][]byte) {}

func (r tileReader) ReadEndpoint(context.Context, string) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
