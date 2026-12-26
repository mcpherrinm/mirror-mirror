package push

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"mcpherrin.ca/mirror-mirror/storage"
)

const (
	// maxPackages is how many entry packages to send in each request, which is
	// the most that c2sp.org/tlog-mirror recommends. Each is a tile's entries.
	maxPackages = 32

	// maxBody is the size at which a request won't have more packages added.
	maxBody = 4 << 20

	// maxConflicts is how many times to retry a request that the mirror says
	// conflicts with its state. It should only happen when that's changing.
	maxConflicts = 5

	// maxResponse is far larger than any response should be.
	maxResponse = 1 << 20
)

// Mirror is a c2sp.org/tlog-mirror that logs can be pushed to. It should be
// shared by all the logs pushed to it, so that they share its HTTP client.
type Mirror struct {
	cosigner      note.Verifier
	url           string // monitoring prefix
	submissionURL string
	client        *http.Client
	userAgent     string
}

// NewMirror creates a Mirror, given its monitoring and submission prefixes.
func NewMirror(cosigner note.Verifier, url, submissionURL, userAgent string) *Mirror {
	return &Mirror{
		cosigner:      cosigner,
		url:           strings.TrimSuffix(url, "/"),
		submissionURL: strings.TrimSuffix(submissionURL, "/"),
		client:        &http.Client{Timeout: time.Minute},
		userAgent:     userAgent,
	}
}

// size returns the size of the mirror's checkpoint, or zero if it has none.
func (m *Mirror) size(ctx context.Context, origin string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.url+"/"+storage.OriginHash(origin)+"/checkpoint", nil)
	if err != nil {
		return 0, err
	}
	status, data, err := m.do(req)
	if err != nil {
		return 0, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusForbidden: // some object stores use 403
		return 0, nil
	default:
		return 0, statusError(status, data)
	}
	c, _, err := torchwood.VerifyCheckpoint(data, m.policy(origin))
	if err != nil {
		return 0, fmt.Errorf("verifying checkpoint: %w", err)
	}
	return c.N, nil
}

// policy requires the mirror's cosignature. The log's isn't needed, as we only
// use the size, and check the signature of what we send to the mirror instead.
func (m *Mirror) policy(origin string) torchwood.Policy {
	return torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(origin), torchwood.SingleVerifierPolicy(m.cosigner))
}

// push updates the mirror to the checkpoint c, whose signed form is signed. The
// tiles must have everything in c, and size is that of the mirror's checkpoint.
func (m *Mirror) push(ctx context.Context, c torchwood.Checkpoint, signed []byte, tiles torchwood.TileReader, size int64) error {
	hashes := torchwood.TileHashReaderWithContext(ctx, c.Tree, tiles)
	if err := m.addCheckpoint(ctx, c, signed, hashes, size); err != nil {
		return fmt.Errorf("add-checkpoint: %w", err)
	}
	if err := m.addEntries(ctx, c, signed, tiles, hashes, size); err != nil {
		return fmt.Errorf("add-entries: %w", err)
	}
	return nil
}

// addCheckpoint makes c the mirror's pending checkpoint. The size is a guess at
// that of its current one.
func (m *Mirror) addCheckpoint(ctx context.Context, c torchwood.Checkpoint, signed []byte, hashes tlog.HashReader, size int64) error {
	for range maxConflicts {
		if size > c.N {
			return fmt.Errorf("mirror already has a pending checkpoint of size %d, larger than ours of %d", size, c.N)
		}
		body := fmt.Appendf(nil, "old %d\n", size)
		if size > 0 {
			proof, err := tlog.ProveTree(c.N, size, hashes)
			if err != nil {
				return fmt.Errorf("creating proof: %w", err)
			}
			for _, h := range proof {
				body = fmt.Appendln(body, h)
			}
		}
		body = append(append(body, '\n'), signed...)

		// The spec has no content type, but this is what mirrors expect.
		status, data, err := m.post(ctx, "/add-checkpoint", body, http.Header{"Content-Type": {"text/plain"}})
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			return nil
		case http.StatusConflict:
			if size, err = parseSize(strings.TrimSuffix(string(data), "\n")); err != nil {
				return fmt.Errorf("parsing conflict: %w", err)
			}
		default:
			return statusError(status, data)
		}
	}
	return errors.New("too many conflicts")
}

// addEntries uploads entries until the mirror has all those in c, which must be
// its pending checkpoint, or have been recently. It starts from the given index.
func (m *Mirror) addEntries(ctx context.Context, c torchwood.Checkpoint, signed []byte, tiles torchwood.TileReader, hashes tlog.HashReader, start int64) error {
	var ticket []byte
	conflicts := 0
	for {
		body, err := entriesBody(ctx, c, start, ticket, tiles, hashes)
		if err != nil {
			return fmt.Errorf("reading entries from %d: %w", start, err)
		}
		status, data, err := m.post(ctx, "/add-entries", body, http.Header{
			"Content-Type":     {"application/octet-stream"},
			"Content-Encoding": {"gzip"},
		})
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			// The response is the mirror's cosignatures of the checkpoint.
			if _, _, err := torchwood.VerifyCheckpoint(append(bytes.Clone(signed), data...), m.policy(c.Origin)); err != nil {
				return fmt.Errorf("verifying cosignature: %w", err)
			}
			return nil
		case http.StatusAccepted, http.StatusConflict:
		default:
			return statusError(status, data)
		}

		info, err := parseMirrorInfo(string(data))
		if err != nil {
			return fmt.Errorf("parsing mirror info: %w", err)
		}
		if info.pending != c.N || info.next > c.N {
			// Someone else is also pushing, and is ahead of us.
			return fmt.Errorf("mirror has moved on to size %d, from ours of %d", info.pending, c.N)
		}
		if status == http.StatusAccepted && info.next > start {
			conflicts = 0
		} else if conflicts++; conflicts > maxConflicts {
			return fmt.Errorf("no progress from %d", start)
		}
		start, ticket = info.next, info.ticket
	}
}

// entriesBody returns the gzipped body of an add-entries request for the entries
// in c from start, or as many of them as fit in one request.
func entriesBody(ctx context.Context, c torchwood.Checkpoint, start int64, ticket []byte, tiles torchwood.TileReader, hashes tlog.HashReader) ([]byte, error) {
	if len(c.Origin) > 0xff || len(ticket) > 0xffff {
		return nil, errors.New("origin or ticket is too long")
	}
	body := append([]byte{byte(len(c.Origin))}, c.Origin...)
	body = binary.BigEndian.AppendUint64(body, uint64(start))
	body = binary.BigEndian.AppendUint64(body, uint64(c.N))
	body = binary.BigEndian.AppendUint16(body, uint16(len(ticket)))
	body = append(body, ticket...)

	for n := 0; n < maxPackages && len(body) < maxBody && start < c.N; n++ {
		// A package is the entries of one tile, without any before start, and a
		// proof for the whole tile.
		t := tlog.Tile{H: torchwood.TileHeight, L: -1, N: start / torchwood.TileWidth}
		first := t.N * torchwood.TileWidth
		end := min(first+torchwood.TileWidth, c.N)
		t.W = int(end - first)
		data, err := tiles.ReadTiles(ctx, []tlog.Tile{t})
		if err != nil {
			return nil, err
		}
		entries := data[0]
		for range start - first {
			if _, entries, err = torchwood.ReadTileEntry(entries); err != nil {
				return nil, err
			}
		}
		body = append(body, entries...)

		proof, err := torchwood.ProveSubtree(c.N, first, end, hashes)
		if err != nil {
			return nil, fmt.Errorf("creating proof: %w", err)
		}
		body = append(body, byte(len(proof))) // at most 63
		for _, h := range proof {
			body = append(body, h[:]...)
		}
		start = end
	}

	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(body); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

// mirrorInfo is a text/x.tlog.mirror-info response.
type mirrorInfo struct {
	pending int64 // size of the checkpoint to upload entries for
	next    int64 // index of the first entry that the mirror doesn't have
	ticket  []byte
}

func parseMirrorInfo(s string) (mirrorInfo, error) {
	lines := strings.Split(s, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return mirrorInfo{}, fmt.Errorf("malformed response %.200q", s)
	}
	pending, err1 := parseSize(lines[0])
	next, err2 := parseSize(lines[1])
	ticket, err3 := base64.StdEncoding.DecodeString(lines[2])
	return mirrorInfo{pending, next, ticket}, errors.Join(err1, err2, err3)
}

func parseSize(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %.200q", s)
	}
	return n, nil
}

func (m *Mirror) post(ctx context.Context, path string, body []byte, header http.Header) (status int, data []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.submissionURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = header
	return m.do(req)
}

func (m *Mirror) do(req *http.Request) (status int, data []byte, err error) {
	req.Header.Set("User-Agent", m.userAgent)
	resp, err := m.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return 0, nil, fmt.Errorf("reading response: %w", err)
	}
	return resp.StatusCode, data, nil
}

func statusError(status int, data []byte) error {
	return fmt.Errorf("unexpected status code %d: %.200q", status, data)
}
