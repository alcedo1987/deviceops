//go:build windows

package protectedtransport

import "context"

func (b *Broker) persistReceipt(ctx context.Context, g, raw []byte) error {
	_, e := b.worker.request(ctx, "persist-receipt", g, raw, nil, nil)
	return e
}
