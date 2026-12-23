package server

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	download "github.com/QF1987/terminal-agent-go/gen/terminal_agent/download/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type downloadCarrier struct {
	download.UnimplementedReleaseDownloadServer
	guard *labEnrollmentGuard
	pg    *store.PGStore
	root  string
}

// Register exclusively on the isolated enrollment listener before serving.
func (s *Server) RegisterStrictDownloads(server *grpc.Server, root string) error {
	pg, ok := s.store.(*store.PGStore)
	if !ok || s.labEnrollment == nil || !filepath.IsAbs(root) {
		return errDownloadDenied
	}
	pg.EnableStrictDownloads()
	download.RegisterReleaseDownloadServer(server, &downloadCarrier{guard: s.labEnrollment, pg: pg, root: root})
	return nil
}

var errDownloadDenied = status.Error(codes.PermissionDenied, "download not authorized")

func (c *downloadCarrier) authorize(ctx context.Context, id string) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	tokens := md.Get(deviceTokenMetadataKey)
	if err := c.guard.validate(ctx, id, md.Get(deviceIDMetadataKey), tokens); err != nil {
		return "", err
	}
	if _, _, err := authorizeSetupRPC(ctx, c.pg, id, false); err != nil {
		return "", err
	}
	c.guard.mu.RLock()
	stream := c.guard.streams[id]
	c.guard.mu.RUnlock()
	if stream == nil || stream.ctx.Err() != nil {
		return "", errDownloadDenied
	}
	return tokens[0], nil
}

func (c *downloadCarrier) Next(ctx context.Context, p *download.Poll) (*download.Offer, error) {
	if p.GetVersion() != 1 || len(p.ProtoReflect().GetUnknown()) != 0 {
		return nil, errDownloadDenied
	}
	token, err := c.authorize(ctx, p.DeviceId)
	if err != nil {
		return nil, err
	}
	g, err := c.pg.NextDownload(ctx, p.DeviceId, token)
	if err != nil {
		return nil, errDownloadDenied
	}
	if g == nil {
		return &download.Offer{}, nil
	}
	return &download.Offer{Binding: &download.Binding{DeviceId: g.Device, CommandId: g.Command, TaskId: g.Task, BatchId: g.Batch, FileId: g.File},
		Size: uint64(g.Size), Sha256: g.Digest[:], ExpiresUnixMs: g.Expires}, nil
}

func downloadKey(b *download.Binding) (store.DownloadKey, error) {
	if b == nil || b.DeviceId == "" || len(b.ProtoReflect().GetUnknown()) != 0 {
		return store.DownloadKey{}, errDownloadDenied
	}
	for _, id := range []string{b.CommandId, b.TaskId, b.BatchId, b.FileId} {
		value, err := uuid.Parse(id)
		if err != nil || value.String() != id || value == uuid.Nil {
			return store.DownloadKey{}, errDownloadDenied
		}
	}
	return store.DownloadKey{Device: b.DeviceId, Command: b.CommandId, Task: b.TaskId, Batch: b.BatchId, File: b.FileId}, nil
}

func readDownload(root string, g *store.DownloadGrant) ([]byte, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := g.File + ".txt"
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != g.Size || g.Size < 1 || g.Size > store.DownloadLimit {
		return nil, errDownloadDenied
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errDownloadDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, g.Size+1))
	if err != nil || int64(len(data)) != g.Size || sha256.Sum256(data) != g.Digest ||
		!utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return nil, errDownloadDenied
	}
	return data, nil
}
func (c *downloadCarrier) Fetch(ctx context.Context, b *download.Binding) (*download.Content, error) {
	k, err := downloadKey(b)
	if err != nil {
		return nil, err
	}
	token, err := c.authorize(ctx, k.Device)
	if err != nil {
		return nil, err
	}
	g, err := c.pg.FetchDownload(ctx, k, token)
	if err != nil {
		return nil, errDownloadDenied
	}
	data, err := readDownload(c.root, g)
	if err != nil {
		return nil, status.Error(codes.DataLoss, "artifact unavailable or invalid")
	}
	return &download.Content{Data: data}, nil
}
func (c *downloadCarrier) Report(ctx context.Context, r *download.Receipt) (*download.Acknowledgement, error) {
	k, err := downloadKey(r.GetBinding())
	if err != nil || r.Size > store.DownloadLimit || len(r.ProtoReflect().GetUnknown()) != 0 {
		return nil, errDownloadDenied
	}
	token, err := c.authorize(ctx, k.Device)
	if err != nil {
		return nil, err
	}
	result := store.DownloadResult{Code: r.Outcome.String(), Size: int64(r.Size), Digest: r.Sha256}
	if err = c.pg.ReportDownload(ctx, k, token, result); err != nil {
		return nil, errDownloadDenied
	}
	return &download.Acknowledgement{Accepted: true}, nil
}
