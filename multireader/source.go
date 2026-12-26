package multireader

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/storage"
)

const (
	// readTimeout (including retries) to read checkpoints and tiles
	readTimeout = 10 * time.Second

	// failureCooldown is how long to avoid a source after it fails.
	failureCooldown = time.Minute
)

// Source is somewhere that logs can be read from: either a mirror, or a log's own
// URL.
//
// A mirror usually carries many logs. Its Source should be created once, and
// shared by the MultiReader of each log, so that they all use its one HTTP
// client, and all avoid it when it fails.
type Source struct {
	name     string
	cosigner note.Verifier          // of a mirror; nil for a log's own URL
	fetcher  *torchwood.TileFetcher // paths start with a logPath

	mu          sync.Mutex // protects the fields below
	failedUntil time.Time
}

// NewHTTPClient creates a client for use by one or more sources.
func NewHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = transport.MaxIdleConns
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

// NewMirrorSource creates a source for a mirror, given its monitoring prefix.
// Checkpoints are only accepted from it if they have the mirror's cosignature.
//
// The userAgent is sent with every request, and is required. Mirror operators
// have requirements for what it contains, so that they can identify clients.
func NewMirrorSource(cosigner note.Verifier, url string, client *http.Client, userAgent string) (*Source, error) {
	s, err := newSource(cosigner.Name(), url, client, userAgent)
	if err != nil {
		return nil, err
	}
	s.cosigner = cosigner
	return s, nil
}

// NewLogSource creates a source for a single log's own URL. An issuer's logs
// should share a client. The name is only used for logging.
func NewLogSource(name, url string, client *http.Client, userAgent string) (*Source, error) {
	return newSource(name, url, client, userAgent)
}

func newSource(name, url string, client *http.Client, userAgent string) (*Source, error) {
	fetcher, err := torchwood.NewTileFetcher(url,
		torchwood.WithHTTPClient(client), torchwood.WithUserAgent(userAgent))
	if err != nil {
		return nil, fmt.Errorf("creating fetcher for %s: %w", name, err)
	}
	return &Source{name: name, fetcher: fetcher}, nil
}

// logPath is the prefix of the log's paths, relative to the source's URL.
func (s *Source) logPath(origin string) string {
	if s.cosigner == nil {
		return "" // the URL is already the log's
	}
	return storage.OriginHash(origin) + "/"
}

// policy is what a checkpoint of the log must satisfy when read from this
// source. The log must always have signed it, and a mirror must also have
// cosigned it, which is its statement that it has all the log's contents.
func (s *Source) policy(origin string, log note.Verifier) torchwood.Policy {
	policies := []torchwood.Policy{
		torchwood.OriginPolicy(origin),
		torchwood.SingleVerifierPolicy(log),
	}
	if s.cosigner != nil {
		policies = append(policies, torchwood.SingleVerifierPolicy(s.cosigner))
	}
	return torchwood.ThresholdPolicy(len(policies), policies...)
}

// readCheckpoint fetches and verifies this source's checkpoint of a log. It also
// returns the signed checkpoint, with every signature but the log's removed.
func (s *Source) readCheckpoint(ctx context.Context, origin string, log note.Verifier) (torchwood.Checkpoint, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	data, err := s.fetcher.ReadEndpoint(ctx, s.logPath(origin)+"checkpoint")
	if err != nil {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("fetching checkpoint: %w", err)
	}
	c, n, err := torchwood.VerifyCheckpoint(data, s.policy(origin, log))
	if err != nil {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("verifying checkpoint: %w", err)
	}
	stripped := &note.Note{Text: n.Text}
	for _, sig := range n.Sigs {
		if sig.Name == log.Name() && sig.Hash == log.KeyHash() {
			stripped.Sigs = append(stripped.Sigs, sig)
		}
	}
	// With no signers, this only encodes the signatures already there.
	signed, err := note.Sign(stripped)
	if err != nil {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("encoding checkpoint: %w", err)
	}
	return c, signed, nil
}

// readTile reads a tile of a log. It should only be called for tiles that this
// source's checkpoint includes, as failing to read a full tile marks the source as
// unhealthy.
func (s *Source) readTile(ctx context.Context, origin string, t tlog.Tile) ([]byte, error) {
	readCtx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	data, err := s.fetcher.ReadEndpoint(readCtx, s.logPath(origin)+torchwood.TilePath(t))
	if err != nil {
		// Sources may delete partial tiles once they have the full one, so not
		// having one doesn't mean that anything is wrong.
		if ctx.Err() == nil && t.W == torchwood.TileWidth {
			s.mu.Lock()
			s.failedUntil = time.Now().Add(failureCooldown)
			s.mu.Unlock()
		}
		return nil, err
	}
	return data, nil
}

// healthy is whether the source hasn't failed recently.
func (s *Source) healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !time.Now().Before(s.failedUntil)
}
