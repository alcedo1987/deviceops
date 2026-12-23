//go:build darwin || linux

package protectedtransport

import "context"

func (b *Broker) persistReceipt(ctx context.Context, g, raw []byte) error {
	return writeReceipt(b.receiptPath, raw)
}
