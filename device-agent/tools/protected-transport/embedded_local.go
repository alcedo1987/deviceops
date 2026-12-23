//go:build rs4dev

package protectedtransport

import (
	"context"
	c "github.com/QF1987/deviceops-protected-proto/contract"
)

func provisionEmbedded(ctx context.Context, a *c.Authority, o WorkerOptions) (*activation, error) {
	return ProvisionLocal(ctx, a, o)
}
