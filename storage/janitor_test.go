package storage

import (
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

func TestJanitor(t *testing.T) {
	s := New(t.TempDir())
	const from, to = 600, 3*65536 + 512
	tests := []struct {
		name    string
		level   int
		n       int64
		deleted bool
	}{
		{"already deleted", 0, 0, false}, // so it's not looked at again
		{"last full before", 0, 1, true},
		{"second last full", 0, 3 * 256, true},
		{"last full", 0, 3*256 + 1, false},
		{"still partial", 0, 3*256 + 2, false},
		{"entries second last full", -1, 3 * 256, true},
		{"entries last full", -1, 3*256 + 1, false},
		{"level 1 first", 1, 0, true},
		{"level 1 second last full", 1, 1, true},
		{"level 1 last full", 1, 2, false},
		{"level 1 still partial", 1, 3, false},
		{"level 2 still partial", 2, 0, false},
	}
	tile := func(level int, n int64, width int) tlog.Tile {
		return tlog.Tile{H: torchwood.TileHeight, L: level, N: n, W: width}
	}
	widths := []int{1, 2, torchwood.TileWidth}
	for _, tc := range tests {
		for _, w := range widths {
			if err := s.SaveTiles(testOrigin, []tlog.Tile{tile(tc.level, tc.n, w)}, [][]byte{nil}); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := s.deletePartials(t.Context(), growth{testOrigin, from, to}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, w := range widths {
				_, err := s.ReadTile(testOrigin, tile(tc.level, tc.n, w))
				if want := tc.deleted && w < torchwood.TileWidth; (err != nil) != want {
					t.Errorf("width %d: got error %v, want deleted: %v", w, err, want)
				}
			}
		})
	}
}
