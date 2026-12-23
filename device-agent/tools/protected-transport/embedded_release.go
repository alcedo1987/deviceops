//go:build !rs4dev

package protectedtransport

import (
	"context"
	c "github.com/QF1987/deviceops-protected-proto/contract"
)

func provisionEmbedded(context.Context, *c.Authority, WorkerOptions) (*activation, error) {
	return nil, c.ErrClosed
}
