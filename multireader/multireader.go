package multireader

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
	"golang.org/x/sync/errgroup"

	"mcpherrin.ca/mirror-mirror/storage"
)

// maxConcurrentReads is how many tiles a ReadTiles call fetches at a time.
const maxConcurrentReads = 32

// MultiReader implements torchwood.TileReader for a single log.
// It reads from multiple sources, like other mirrors and issuer logs.
// It handles load-balancing traffic its input sources.
// It stores the resulting tiles into the on-disk mirror for serving.
type MultiReader struct {
	origin   string
	verifier note.Verifier // of the log's signatures
	sources  []*Source
	storage  *storage.Storage
	log      *slog.Logger

	mu      sync.Mutex            // protects the fields below
	sizes   map[*Source]int64     // of each source's last verified checkpoint
	checked map[*Source]time.Time // when that checkpoint was fetched
	latest  torchwood.Checkpoint  // largest verified checkpoint seen
	signed  []byte                // latest, signed only by the issuer; nil if none
}

var _ torchwood.TileReader = (*MultiReader)(nil)

// NewMultiReader creates a MultiReader for the log with the given origin, whose
// checkpoints are signed by verifier. Tiles are saved to store.
func NewMultiReader(origin string, verifier note.Verifier, sources []*Source, store *storage.Storage, logger *slog.Logger) *MultiReader {
	return &MultiReader{
		origin:   origin,
		verifier: verifier,
		sources:  sources,
		storage:  store,
		log:      logger.With("origin", origin),
		sizes:    make(map[*Source]int64),
		checked:  make(map[*Source]time.Time),
	}
}

// Origin is the origin of the log that this reads.
func (m *MultiReader) Origin() string {
	return m.origin
}

// SourceStatus is what's known about a source's copy of a log.
type SourceStatus struct {
	Name string `json:"name"`
	Type string `json:"type"` // "issuer" or "mirror"

	// Size and CheckedAt are from the last valid checkpoint read from the
	// source. They're omitted if there hasn't been one since we started.
	Size      *int64    `json:"size,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
}

// Sources returns the status of each source, without contacting them.
func (m *MultiReader) Sources() []SourceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	statuses := make([]SourceStatus, 0, len(m.sources))
	for _, s := range m.sources {
		status := SourceStatus{Name: s.name, Type: "issuer", CheckedAt: m.checked[s].UTC().Truncate(time.Second)}
		if s.cosigner != nil {
			status.Type = "mirror"
		}
		if size, ok := m.sizes[s]; ok {
			status.Size = &size
		}
		statuses = append(statuses, status)
	}
	return statuses
}

// Checkpoint fetches and verifies the checkpoint from every source, and returns
// the largest one seen so far. It fails only if no source has a valid one.
//
// The signed checkpoint returned has only the issuer's signature. Cosignatures
// are verified, but removed, as which mirrors we read from can change.
//
// This does not prove that checkpoints of different sizes are consistent.
func (m *MultiReader) Checkpoint(ctx context.Context) (torchwood.Checkpoint, []byte, error) {
	checkpoints := make([]torchwood.Checkpoint, len(m.sources))
	signed := make([][]byte, len(m.sources))
	errs := make([]error, len(m.sources))
	var wg sync.WaitGroup
	for i, s := range m.sources {
		wg.Go(func() {
			checkpoints[i], signed[i], errs[i] = s.readCheckpoint(ctx, m.origin, m.verifier)
		})
	}
	wg.Wait()
	now := time.Now()
	if err := ctx.Err(); err != nil {
		return torchwood.Checkpoint{}, nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	ok := false
	for i, s := range m.sources {
		if errs[i] != nil {
			// Not all mirrors carry all logs, so this can be routine.
			m.log.WarnContext(ctx, "no checkpoint from source", "source", s.name, "error", errs[i])
			errs[i] = fmt.Errorf("%s: %w", s.name, errs[i])
			continue
		}
		c := checkpoints[i]
		if m.signed != nil && c.N == m.latest.N && c.Hash != m.latest.Hash {
			// The issuer has signed two different trees.
			m.log.ErrorContext(ctx, "split view: checkpoints have the same size but different hashes",
				"source", s.name, "size", c.N, "hash", c.Hash, "want", m.latest.Hash)
			errs[i] = fmt.Errorf("%s: checkpoint of size %d is inconsistent", s.name, c.N)
			delete(m.sizes, s)
			delete(m.checked, s)
			continue
		}
		ok = true
		m.sizes[s], m.checked[s] = c.N, now
		if m.signed == nil || c.N > m.latest.N {
			m.latest, m.signed = c, signed[i]
		}
	}
	if !ok {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("no valid checkpoint from any source: %w", errors.Join(errs...))
	}
	return m.latest, slices.Clone(m.signed), nil
}

// ReadTiles implements torchwood.TileReader. Tiles that have been saved are read
// from storage. Others are read from a random source that should have them,
// moving on to the others if that fails.
//
// Only tiles included in a source's last checkpoint are read from it, so
// Checkpoint must be called first.
func (m *MultiReader) ReadTiles(ctx context.Context, tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(maxConcurrentReads)
	for i, t := range tiles {
		group.Go(func() error {
			var err error
			data[i], err = m.readTile(ctx, t)
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	return data, nil
}

func (m *MultiReader) readTile(ctx context.Context, t tlog.Tile) ([]byte, error) {
	data, err := m.storage.ReadTile(m.origin, t)
	if err == nil {
		return data, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		// As with SaveTiles, we can't do anything useful without storage.
		panic(fmt.Sprintf("reading stored tile: %v", err))
	}

	sources := m.sourcesFor(t)
	if len(sources) == 0 {
		return nil, fmt.Errorf("no source has a checkpoint that includes tile %s", torchwood.TilePath(t))
	}
	var errs []error
	for _, s := range sources {
		data, err := s.readTile(ctx, m.origin, t)
		if err == nil {
			return data, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		m.log.WarnContext(ctx, "reading tile failed", "source", s.name, "tile", torchwood.TilePath(t), "error", err)
		errs = append(errs, fmt.Errorf("%s: %w", s.name, err))
	}
	if t.W < torchwood.TileWidth {
		// Sources can delete a partial tile once they have the full one, which
		// starts with the same contents.
		full := t
		full.W = torchwood.TileWidth
		if len(m.sourcesFor(full)) > 0 {
			data, err := m.readTile(ctx, full)
			if err == nil {
				data, err = truncateTile(data, t)
			}
			if err == nil {
				return data, nil
			}
			errs = append(errs, fmt.Errorf("reading the full tile instead: %w", err))
		}
	}
	return nil, fmt.Errorf("no source could read tile: %w", errors.Join(errs...))
}

// truncateTile returns the contents of the partial tile t, given those of the
// full tile. The result isn't verified, just like any other tile that's read.
func truncateTile(full []byte, t tlog.Tile) ([]byte, error) {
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

// sourcesFor returns the sources whose checkpoint includes the tile.
// They are shuffled, with unhealthy sources later.
func (m *MultiReader) sourcesFor(t tlog.Tile) []*Source {
	// Compare the number of hashes at the tile's level. Entries are level -1,
	// with the same width as the level 0 tile of their hashes.
	need := t.N*torchwood.TileWidth + int64(t.W)
	ranks := make(map[*Source]int)
	var sources []*Source
	m.mu.Lock()
	for _, s := range m.sources {
		have := m.sizes[s] >> (torchwood.TileHeight * max(t.L, 0))
		if have < need {
			continue
		}
		switch {
		case !s.healthy():
			ranks[s] = 2
		case have > need && t.W < torchwood.TileWidth:
			// It may have deleted this partial tile since adding to it.
			ranks[s] = 1
		}
		sources = append(sources, s)
	}
	m.mu.Unlock()
	rand.Shuffle(len(sources), func(i, j int) { sources[i], sources[j] = sources[j], sources[i] })
	slices.SortStableFunc(sources, func(a, b *Source) int { return cmp.Compare(ranks[a], ranks[b]) })
	return sources
}

// SaveTiles implements torchwood.TileReader. It's called with verified tiles,
// and writes them to storage. It panics if that fails, as there's no way to
// return an error, and we can't do anything useful without working storage.
func (m *MultiReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {
	err := m.storage.SaveTiles(m.origin, tiles, data)
	if err != nil {
		panic(fmt.Sprintf("saving tiles: %v", err))
	}
}

// ReadEndpoint implements torchwood.TileReader. The only supported path is
// "checkpoint", which returns the signed checkpoint from Checkpoint.
func (m *MultiReader) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	if path != "checkpoint" {
		return nil, fmt.Errorf("unsupported endpoint %q", path)
	}
	_, signed, err := m.Checkpoint(ctx)
	return signed, err
}
