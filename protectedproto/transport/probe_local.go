//go:build rs4dev

package transport

import (
	"context"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	"google.golang.org/protobuf/proto"
)

// CaptureLocal returns DATA with a channel MAC for adversarial replay tests only.
func (c1 *Client) CaptureLocal(r *pb.Envelope) *pb.Envelope {
	c1.mu.Lock()
	defer c1.mu.Unlock()
	c1.seq++
	x := proto.Clone(r).(*pb.Envelope)
	x.SessionId = c1.id
	x.Sequence = c1.seq
	x.ChannelProof = mac(c1.key, proofBytes(x))
	return x
}
func (c1 *Client) SendCapturedLocal(ctx context.Context, x *pb.Envelope) (*pb.Snapshot, error) {
	return c1.rpc.Exchange(ctx, x)
}
