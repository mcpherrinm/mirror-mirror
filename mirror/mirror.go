// Package mirror keeps a copy of a log on disk up to date.
package mirror

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/multireader"
	"mcpherrin.ca/mirror-mirror/storage"
)

// Mirror keeps the stored copy of a single log up to date.
type Mirror struct {
	reader  *multireader.MultiReader
	client  *torchwood.Client
	storage *storage.Storage
	janitor *storage.Janitor
	log     *slog.Logger

	// pending is the checkpoint in storage that we last started syncing to. We
	// haven't finished if it's larger than latest.
	pending torchwood.Checkpoint

	// Only Sync changes these, so it can read them without holding mu.
	mu      sync.Mutex
	latest  torchwood.Checkpoint // in storage; zero if none
	syncing *Progress            // nil if there's nothing to sync
}

// Status describes our copy of a log, and the sources that it's read from.
type Status struct {
	Size    int64                      `json:"size"` // of the stored checkpoint; 0 if none
	Syncing *Progress                  `json:"syncing,omitempty"`
	Sources []multireader.SourceStatus `json:"sources"`
}

// Progress is how far a Sync has got. All of its sizes count from the start of
// the log.
type Progress struct {
	From      int64     `json:"from"`
	To        int64     `json:"to"`
	Verified  int64     `json:"verified"` // and stored
	StartedAt time.Time `json:"started_at"`
}

// New creates a Mirror of the reader's log, continuing from the checkpoints in
// store if it has any. The reader must save its tiles to the same store.
func New(reader *multireader.MultiReader, store *storage.Storage, janitor *storage.Janitor, logger *slog.Logger) (*Mirror, error) {
	client, err := torchwood.NewClient(reader)
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}
	latest, err := store.ReadCheckpoint(reader.Origin())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading stored checkpoint: %w", err)
	}
	pending, err := store.ReadPending(reader.Origin())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading pending checkpoint: %w", err)
	}
	return &Mirror{
		reader:  reader,
		client:  client,
		storage: store,
		janitor: janitor,
		log:     logger.With("origin", reader.Origin()),
		pending: pending,
		latest:  latest,
	}, nil
}

// Origin is the origin of the log that this mirrors.
func (m *Mirror) Origin() string {
	return m.reader.Origin()
}

// Status returns the current status. It can be called during a Sync.
func (m *Mirror) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := Status{Size: m.latest.N, Sources: m.reader.Sources()}
	if m.syncing != nil {
		progress := *m.syncing
		status.Syncing = &progress
	}
	return status
}

// Run the mirror, syncing about every interval, until ctx is cancelled. The
// first sync is at a random time within the first interval.
//
// The times are random so that mirrors started together don't all poll their
// sources at the same moment.
func (m *Mirror) Run(ctx context.Context, interval time.Duration) {
	// Clean up anything that was still queued when we last stopped.
	m.janitor.Grown(ctx, m.reader.Origin(), 0, m.latest.N)
	wait := time.Duration(0)
	if interval > 0 {
		wait = rand.N(interval)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		err := m.Sync(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.log.ErrorContext(ctx, "sync failed", "error", err)
		}
		wait = jitter(interval)
	}
}

// jitter returns a random duration within 10% of d.
func jitter(d time.Duration) time.Duration {
	spread := int64(d / 10)
	if spread <= 0 {
		return d
	}
	return d + time.Duration(rand.Int64N(2*spread+1)-spread)
}

// Sync fetches the latest checkpoint, and stores everything in it that isn't
// already stored, followed by the checkpoint itself. It must not be called
// concurrently.
//
// If it fails, the stored checkpoint is unchanged. The next Sync continues to the
// same checkpoint, even if there's a later one, so that a growing log can't keep
// us from finishing. Tiles that were already saved aren't downloaded again.
func (m *Mirror) Sync(ctx context.Context) error {
	c, signed, err := m.reader.Checkpoint(ctx)
	if err != nil {
		return err
	}
	resuming := m.pending.N > m.latest.N
	if resuming {
		if c.N < m.pending.N {
			m.log.InfoContext(ctx, "sources are behind pending checkpoint", "size", c.N, "pending", m.pending.N)
			return nil
		}
		c = m.pending
	}
	if m.latest.Origin != "" {
		if c.N < m.latest.N {
			// Expected if we restart while our sources are behind.
			m.log.InfoContext(ctx, "sources are behind storage", "size", c.N, "stored", m.latest.N)
			return nil
		}
		if err := m.checkConsistency(ctx, c.Tree); err != nil {
			return fmt.Errorf("checkpoint of size %d is not consistent with stored size %d: %w", c.N, m.latest.N, err)
		}
		if c.N == m.latest.N {
			return nil
		}
	}

	if !resuming {
		if err := m.storage.SavePending(c.Origin, signed); err != nil {
			// As with tiles, we can't do anything useful without working storage.
			panic(fmt.Sprintf("saving pending checkpoint: %v", err))
		}
		m.pending = c
	}

	m.log.InfoContext(ctx, "syncing", "from", m.latest.N, "to", c.N, "resuming", resuming)
	start := time.Now()
	next := m.latest.N
	m.mu.Lock()
	m.syncing = &Progress{From: next, To: c.N, Verified: next, StartedAt: start.UTC().Truncate(time.Second)}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.syncing = nil
		m.mu.Unlock()
	}()
	// The client verifies the entries, and saves the tiles using the reader.
	for i := range m.client.AllEntries(ctx, c.Tree, next) {
		next = i + 1
		if next%torchwood.TileWidth == 0 {
			m.mu.Lock()
			m.syncing.Verified = next
			m.mu.Unlock()
		}
	}
	if err := m.client.Err(); err != nil {
		return fmt.Errorf("reading entries from %d: %w", next, err)
	}
	if next != c.N {
		// The client doesn't always set an error if the context is cancelled.
		return errors.Join(fmt.Errorf("read entries up to %d of %d", next, c.N), ctx.Err())
	}

	if err := m.storage.CommitPending(c.Origin); err != nil {
		panic(fmt.Sprintf("saving checkpoint: %v", err))
	}
	// Now that a new checkpoint is persisted, clean up any old partial tiles
	m.janitor.Grown(ctx, c.Origin, m.latest.N, c.N)
	m.mu.Lock()
	m.latest = c
	m.mu.Unlock()
	m.log.InfoContext(ctx, "synced", "size", c.N, "duration", time.Since(start))
	return nil
}

// checkConsistency checks that tree is the stored one with entries appended.
func (m *Mirror) checkConsistency(ctx context.Context, tree tlog.Tree) error {
	if tree.N == m.latest.N {
		if tree.Hash != m.latest.Hash {
			return errors.New("same size but different hashes")
		}
		return nil
	}
	if m.latest.N == 0 {
		return nil
	}
	reader := torchwood.TileHashReaderWithContext(ctx, tree, m.reader)
	proof, err := tlog.ProveTree(tree.N, m.latest.N, reader)
	if err != nil {
		return fmt.Errorf("creating proof: %w", err)
	}
	return tlog.CheckTree(proof, tree.N, tree.Hash, m.latest.N, m.latest.Hash)
}
