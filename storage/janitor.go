package storage

import (
	"context"
	"log/slog"
	"os"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// Janitor deletes partial tiles in the background, once they've been replaced by
// full ones. It can be shared by any number of logs.
//
// A tile's partial versions are kept until the tile after it is full too. That
// gives readers with a slightly old checkpoint time to finish using them.
type Janitor struct {
	storage *Storage
	log     *slog.Logger
	queue   chan growth
}

// growth is a log's tree growing from one size to another.
type growth struct {
	origin   string
	from, to int64
}

// NewJanitor creates a Janitor, which does nothing until Run is called.
func NewJanitor(storage *Storage, logger *slog.Logger) *Janitor {
	return &Janitor{storage: storage, log: logger, queue: make(chan growth, 100)}
}

// Grown queues deletion of the partial tiles that are no longer needed since the
// log grew between the two sizes. All of the log's full tiles must have been
// saved, and be known to be consistent with its earlier checkpoints.
//
// If the queue is full, it waits for space or for the context to be cancelled.
// Anything still queued when the program exits is lost, so call this with the
// log's whole size at startup.
func (j *Janitor) Grown(ctx context.Context, origin string, from, to int64) {
	select {
	case j.queue <- growth{origin, from, to}:
	case <-ctx.Done():
	}
}

// Run deletes what's been queued until the context is cancelled.
func (j *Janitor) Run(ctx context.Context) {
	for {
		select {
		case g := <-j.queue:
			if err := j.storage.deletePartials(ctx, g); err != nil && ctx.Err() == nil {
				// This only wastes space, and is retried after a restart.
				j.log.ErrorContext(ctx, "deleting partial tiles failed", "origin", g.origin, "error", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Storage) deletePartials(ctx context.Context, g growth) error {
	// Entries are level -1, with the same tile numbers as level 0.
	for level := -1; ; level++ {
		shift := torchwood.TileHeight * (max(level, 0) + 1)
		// The number of full tiles at this level, before and after.
		before, after := g.from>>shift, g.to>>shift
		if after == 0 {
			return nil // nor are there any at the levels above
		}
		// The last full tile is kept, so start from the one that was last before.
		for n := max(before-1, 0); n < after-1; n++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			full := tlog.Tile{H: torchwood.TileHeight, L: level, N: n, W: torchwood.TileWidth}
			if err := os.RemoveAll(s.path(g.origin, torchwood.TilePath(full)+".p")); err != nil {
				return err
			}
		}
	}
}
