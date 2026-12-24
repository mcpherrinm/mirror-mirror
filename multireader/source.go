package multireader

import (
	"context"
	"crypto"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/config"
)

const (
	// readTimeout (including retries) to read checkpoints and tiles
	readTimeout = 10 * time.Second

	// failureCooldown is how long to avoid a source after it fails.
	failureCooldown = time.Minute
)

// Source is an issuer or mirror that logs can be read from.
//
// A Source usually carries many logs. It should be created once, and shared by
// the MultiReader of each log, so that they all use its one HTTP client, and
// all avoid it when it fails.
type Source struct {
	name         string
	cosignerType config.CosignerType
	verifier     *torchwood.CosignatureVerifier
	fetcher      *torchwood.TileFetcher // of baseURL, so paths start with a logPath

	mu          sync.Mutex // protects the fields below
	failedUntil time.Time
}

// Trust Anchor IDs are OIDs relative to this
const privateEnterpriseNumbers = "oid/1.3.6.1.4.1."

// NewSource creates a source for an issuer or mirror.
// Its key should be one of the entries in keys.
//
// The userAgent is sent with every request, and is required. Mirror operators
// have requirements for what it contains, so that they can identify clients.
func NewSource(signer config.Signer, keys map[string]crypto.PublicKey, userAgent string) (*Source, error) {
	key, ok := keys[signer.KeySHA256]
	if !ok {
		return nil, fmt.Errorf("no key %s for cosigner %s", signer.KeySHA256, signer.BaseID)
	}

	name := privateEnterpriseNumbers + signer.BaseID
	verifier, err := torchwood.NewCosignatureVerifierFromKey(name, key)
	if err != nil {
		return nil, fmt.Errorf("creating verifier for %s: %w", name, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = transport.MaxIdleConns

	fetcher, err := torchwood.NewTileFetcher(signer.BaseURL,
		torchwood.WithHTTPClient(&http.Client{Transport: transport, Timeout: 10 * time.Second}),
		torchwood.WithUserAgent(userAgent))
	if err != nil {
		return nil, fmt.Errorf("creating fetcher for %s: %w", name, err)
	}

	return &Source{
		name:         name,
		cosignerType: signer.Type,
		verifier:     verifier,
		fetcher:      fetcher,
	}, nil
}

// logOrigin is the origin of one of an issuer's logs.
func (s *Source) logOrigin(logNumber uint64) string {
	return fmt.Sprintf("%s.0.%d", s.name, logNumber)
}

// logPath is where this source serves one of the issuer's logs, relative to its
// base URL.
func (s *Source) logPath(issuer *Source, logNumber uint64) string {
	if s.cosignerType == config.CosignerTypeMirror {
		// Mirrors have an extra URL segment for the origin hash
		return fmt.Sprintf("%x", sha256.Sum256([]byte(issuer.logOrigin(logNumber))))
	}
	return fmt.Sprintf("%d", logNumber)
}

// policy is what a checkpoint of the log must satisfy when read from this
// source. The issuer must always have signed it, and a mirror must also have
// cosigned it, which is its statement that it has all the log's contents.
func (s *Source) policy(issuer *Source, logNumber uint64) torchwood.Policy {
	policies := []torchwood.Policy{
		torchwood.OriginPolicy(issuer.logOrigin(logNumber)),
		torchwood.SingleVerifierPolicy(issuer.verifier),
	}
	if s.cosignerType == config.CosignerTypeMirror {
		policies = append(policies, torchwood.SingleVerifierPolicy(s.verifier))
	}
	return torchwood.ThresholdPolicy(len(policies), policies...)
}

// readCheckpoint fetches and verifies this source's checkpoint of one of the
// issuer's logs. It also returns the signed checkpoint, with every signature but
// the issuer's removed.
func (s *Source) readCheckpoint(ctx context.Context, issuer *Source, logNumber uint64) (torchwood.Checkpoint, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	data, err := s.fetcher.ReadEndpoint(ctx, s.logPath(issuer, logNumber)+"/checkpoint")
	if err != nil {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("fetching checkpoint: %w", err)
	}
	c, n, err := torchwood.VerifyCheckpoint(data, s.policy(issuer, logNumber))
	if err != nil {
		return torchwood.Checkpoint{}, nil, fmt.Errorf("verifying checkpoint: %w", err)
	}
	stripped := &note.Note{Text: n.Text}
	for _, sig := range n.Sigs {
		if sig.Name == issuer.verifier.Name() && sig.Hash == issuer.verifier.KeyHash() {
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

// readTile reads a tile of one of the issuer's logs. It should only be called
// for tiles that this source's checkpoint includes, as failing to read a full
// tile marks the source as unhealthy.
func (s *Source) readTile(ctx context.Context, issuer *Source, logNumber uint64, t tlog.Tile) ([]byte, error) {
	readCtx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	data, err := s.fetcher.ReadEndpoint(readCtx, s.logPath(issuer, logNumber)+"/"+torchwood.TilePath(t))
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
