package multireader

import (
	"context"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// MultiReader implements torchwood.TileReader
// It reads from multiple sources, like other mirrors and issuer logs.
// It handles load-balancing traffic its input sources.
// It stores the resulting tiles into the on-disk mirror for serving.
type MultiReader struct {
}

func (m MultiReader) ReadTiles(ctx context.Context, tiles []tlog.Tile) (data [][]byte, err error) {
	//TODO implement me
	panic("implement me")
}

func (m MultiReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {
	//TODO implement me
	panic("implement me")
}

func (m MultiReader) ReadEndpoint(ctx context.Context, path string) (data []byte, err error) {
	//TODO implement me
	panic("implement me")
}

var _ torchwood.TileReader = (*MultiReader)(nil)

func NewMultiReader() *MultiReader {
	return &MultiReader{}
}
