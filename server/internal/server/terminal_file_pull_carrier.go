package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	TerminalFilePullStreamHeader     = "x-deviceops-terminal-file-pull"
	TerminalFilePullGenerationHeader = "x-deviceops-terminal-file-generation"
	TerminalFilePullVersion          = 1
	TerminalFilePullVersionHeader    = "v1"
	TerminalFileDeviceURIPrefix      = "urn:deviceops:terminal-file-device:"
	TerminalFileUploadPathPrefix     = "/api/v1/device/terminal-file-pulls/"
	TerminalFileUploadSHA256Header   = "X-Content-SHA256"

	terminalFileMaxFrame       = TerminalFileMaxFrame
	terminalFileIOTimeout      = 2 * time.Second
	terminalFileUnsupportedTTL = time.Minute
)

var (
	ErrTerminalFileReceiptConflict = errors.New("terminal file receipt does not match reserved state")
	ErrTerminalFileTargetMismatch  = errors.New("terminal file target mismatch")
	ErrInvalidTerminalFileEnvelope = errors.New("invalid terminal file envelope")
)

type TerminalFileDeliveryState string

const (
	TerminalFileDeliverySent      TerminalFileDeliveryState = "sent"
	TerminalFileDeliveryUncertain TerminalFileDeliveryState = "delivery_uncertain"
	TerminalFileDeliveryBlocked   TerminalFileDeliveryState = "blocked"
)

// A backend is deliberately supplied by the isolated acceptance fixture in
// W1c. Each reserve operation verifies the active enrollment, actor scope,
// policy snapshot, deadline and eligibility in its transaction and atomically
// leaves the pending queue; neither finishing nor expiring a claim requeues it.
// Record must check the device/generation/command binding, compare the digest
// for any existing command_id+seq, and ValidateTerminalFileReceipt before each
// new append. The receipt stages describe device observations. Completion of
// server-side object storage belongs to the separate upload service.
type TerminalFilePullBackend interface {
	ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error)
	FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID string, outcome TerminalFileDeliveryState) error
	RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error
}

type TerminalFilePullCarrierConfig struct {
	Enrollment   store.Store
	Backend      TerminalFilePullBackend
	PollInterval time.Duration
}

type terminalFileLease struct {
	generation string
	leafSHA    [32]byte
	tokenSHA   [32]byte
	leaf       *x509.Certificate
	ctx        context.Context
	cancel     context.CancelFunc
}

type TerminalFilePullCarrier struct {
	v1.UnimplementedDeviceServiceServer
	v1.UnimplementedCommandServiceServer

	enrollment store.Store
	backend    TerminalFilePullBackend
	poll       time.Duration

	mu          sync.Mutex
	closed      bool
	streams     map[string]*terminalFileLease
	unsupported map[string]time.Time
}

func NewTerminalFilePullCarrier(cfg TerminalFilePullCarrierConfig) (*TerminalFilePullCarrier, error) {
	if cfg.Enrollment == nil {
		return nil, errors.New("terminal file pull requires an enrollment store")
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	return &TerminalFilePullCarrier{enrollment: cfg.Enrollment, backend: cfg.Backend, poll: poll,
		streams: make(map[string]*terminalFileLease), unsupported: make(map[string]time.Time)}, nil
}

// Serve exclusively the C-4 methods. Other RPCs on either service stay
// unavailable even if the client has an otherwise valid device certificate.
func (c *TerminalFilePullCarrier) GRPCServer(cert tls.Certificate, clientCAs *x509.CertPool) (*grpc.Server, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientCAs == nil || len(clientCAs.Subjects()) == 0 {
		return nil, errors.New("terminal file pull requires dedicated server TLS and device CA")
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	return c.newGRPCServer(grpc.Creds(credentials.NewTLS(config))), nil
}

func (c *TerminalFilePullCarrier) newGRPCServer(options ...grpc.ServerOption) *grpc.Server {
	rpc := newDeviceCarrierGRPCServer(terminalFileMaxFrame,
		v1.DeviceService_ReportCommandResult_FullMethodName, v1.CommandService_CommandStream_FullMethodName, options...)
	v1.RegisterCommandServiceServer(rpc, c)
	v1.RegisterDeviceServiceServer(rpc, c)
	return rpc
}

func (c *TerminalFilePullCarrier) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, lease := range c.streams {
		lease.cancel()
	}
}

func (c *TerminalFilePullCarrier) available() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

type TerminalFilePreflightError struct {
	Status int
	Code   string
}

func (e *TerminalFilePreflightError) Error() string { return e.Code }

func terminalFilePreflight(status int, code string) error {
	return &TerminalFilePreflightError{Status: status, Code: code}
}

func terminalFileDeviceDeclaresCapability(dev *device.Device) bool {
	if dev == nil {
		return false
	}
	decision := capability.MustNewEvaluator(capability.DefaultMaxAge).Evaluate(
		capability.ActionTerminalFilePull, deviceCapabilityFacts(dev), time.Now())
	return decision.Eligible && decision.ManifestMode == capability.ManifestAuthoritative
}

// Preflight is called by trusted dispatch planning after its device/scope
// check. The ordinary heartbeat declaration alone cannot authorize dispatch.
func (c *TerminalFilePullCarrier) Preflight(ctx context.Context, id string) error {
	lease, err := c.preflight(ctx, id)
	if err != nil {
		return err
	}
	if err := c.verifyEnrollment(ctx, id, lease.tokenSHA, lease.leaf); err != nil || !c.current(id, lease) {
		return terminalFilePreflight(http.StatusConflict, "DEVICE_NOT_READY")
	}
	return nil
}

func (c *TerminalFilePullCarrier) preflight(ctx context.Context, id string) (*terminalFileLease, error) {
	if c == nil || c.backend == nil || !c.available() {
		return nil, terminalFilePreflight(http.StatusServiceUnavailable, "TERMINAL_FILE_PULL_DISABLED")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dev, err := deviceCarrierGetDevice(ctx, c.enrollment, id)
	if err != nil {
		return nil, terminalFilePreflight(http.StatusConflict, "DEVICE_NOT_READY")
	}
	if !terminalFileDeviceDeclaresCapability(dev) {
		return nil, terminalFilePreflight(http.StatusConflict, "DEVICE_CAPABILITY_REQUIRED")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if lease := c.streams[id]; lease != nil && lease.ctx.Err() == nil {
		return lease, nil
	}
	if time.Since(c.unsupported[id]) < terminalFileUnsupportedTTL {
		return nil, terminalFilePreflight(http.StatusConflict, "DEVICE_PROTOCOL_UNSUPPORTED")
	}
	return nil, terminalFilePreflight(http.StatusConflict, "DEVICE_NOT_READY")
}

func terminalFileTLSIdentity(ctx context.Context, id string) (*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "device mutual TLS required")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || !info.State.HandshakeComplete || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil, status.Error(codes.Unauthenticated, "device mutual TLS required")
	}
	leaf := info.State.VerifiedChains[0][0]
	if !validManagementDeviceID(id) || len(leaf.URIs) != 1 || leaf.URIs[0].String() != TerminalFileDeviceURIPrefix+id {
		return nil, status.Error(codes.PermissionDenied, "device certificate target mismatch")
	}
	return leaf, nil
}

func terminalFileCredentials(ctx context.Context, id string) (*x509.Certificate, string, error) {
	leaf, err := terminalFileTLSIdentity(ctx, id)
	if err != nil {
		return nil, "", err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	ids, tokens := md.Get(deviceIDMetadataKey), md.Get(deviceTokenMetadataKey)
	if len(ids) != 1 || ids[0] != id || len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > 64 {
		return nil, "", status.Error(codes.Unauthenticated, "active enrollment credential required")
	}
	return leaf, tokens[0], nil
}

func (c *TerminalFilePullCarrier) verifyEnrollment(ctx context.Context, id string, tokenSHA [32]byte, leaf *x509.Certificate) error {
	return verifyDeviceCarrierEnrollment(ctx, c.enrollment, id, tokenSHA, leaf)
}

func verifyDeviceCarrierEnrollment(ctx context.Context, enrollment store.Store, id string, tokenSHA [32]byte, leaf *x509.Certificate) error {
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return status.Error(codes.Unauthenticated, "device certificate expired or inactive")
	}
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	rows, err := enrollment.ListEnrollments(short, store.EnrollmentFilter{DeviceID: id, Status: store.EnrollmentStatusActive, Limit: 1})
	if err != nil {
		return status.Error(codes.Unavailable, "device enrollment temporarily unavailable")
	}
	if len(rows) != 1 || rows[0].DeviceID != id || rows[0].Status != store.EnrollmentStatusActive || rows[0].DeviceToken == "" {
		return status.Error(codes.Unauthenticated, "device enrollment inactive or invalid")
	}
	expected := sha256.Sum256([]byte(rows[0].DeviceToken))
	if subtle.ConstantTimeCompare(expected[:], tokenSHA[:]) != 1 {
		return status.Error(codes.Unauthenticated, "device enrollment inactive or invalid")
	}
	return nil
}

func (c *TerminalFilePullCarrier) observeUnsupportedProtocol(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for id, at := range c.unsupported {
		if now.Sub(at) >= terminalFileUnsupportedTTL {
			delete(c.unsupported, id)
		}
	}
	if len(c.unsupported) < 4096 {
		c.unsupported[id] = now
	}
}

func (c *TerminalFilePullCarrier) register(ctx context.Context, id string, tokenSHA [32]byte, leaf *x509.Certificate) *terminalFileLease {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	lease := &terminalFileLease{generation: uuid.NewString(), leafSHA: sha256.Sum256(leaf.Raw), tokenSHA: tokenSHA, leaf: leaf, ctx: ctx, cancel: cancel}
	if old := c.streams[id]; old != nil {
		old.cancel()
	}
	c.streams[id] = lease
	delete(c.unsupported, id)
	return lease
}

func (c *TerminalFilePullCarrier) remove(id string, lease *terminalFileLease) {
	lease.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.streams[id] == lease {
		delete(c.streams, id)
	}
}

func (c *TerminalFilePullCarrier) current(id string, lease *terminalFileLease) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id] == lease && lease.ctx.Err() == nil
}

func (c *TerminalFilePullCarrier) CommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	ctx, id := stream.Context(), req.GetDeviceId()
	leaf, token, err := terminalFileCredentials(ctx, id)
	if err != nil {
		return err
	}
	tokenSHA := sha256.Sum256([]byte(token))
	if err = c.verifyEnrollment(ctx, id, tokenSHA, leaf); err != nil {
		return err
	}
	if req.GetTerminalFilePullVersion() != TerminalFilePullVersion || req.TerminalConfigVersion != nil || req.OtaVersion != nil || terminalFileUnknownFields(req.ProtoReflect()) {
		c.observeUnsupportedProtocol(id)
		return status.Error(codes.FailedPrecondition, "unsupported terminal file pull protocol")
	}
	lease := c.register(ctx, id, tokenSHA, leaf)
	if lease == nil {
		return status.Error(codes.Unavailable, "terminal file service is stopped")
	}
	defer c.remove(id, lease)
	if err = stream.SendHeader(metadata.Pairs(TerminalFilePullStreamHeader, TerminalFilePullVersionHeader,
		TerminalFilePullGenerationHeader, lease.generation)); err != nil {
		return err
	}
	ticker := time.NewTicker(c.poll)
	defer ticker.Stop()
	for {
		if !c.current(id, lease) {
			return status.Error(codes.FailedPrecondition, "terminal file stream replaced")
		}
		if err = c.verifyEnrollment(lease.ctx, id, lease.tokenSHA, leaf); err != nil {
			return err
		}
		if c.backend != nil {
			if err = c.deliver(stream, id, lease); err != nil {
				return err
			}
		}
		select {
		case <-lease.ctx.Done():
			return status.FromContextError(lease.ctx.Err()).Err()
		case <-ticker.C:
		}
	}
}

func (c *TerminalFilePullCarrier) deliver(stream grpc.ServerStreamingServer[v1.Command], id string, lease *terminalFileLease) error {
	// Enrollment is verified on every loop, even for an empty or disabled
	// queue. The injected backend reserves only after its own active checks.
	if current, err := c.preflight(lease.ctx, id); err != nil || current != lease {
		return nil
	}
	short, cancel := context.WithTimeout(lease.ctx, terminalFileIOTimeout)
	command, err := c.backend.ReserveTerminalFileCommand(short, id, lease.generation)
	cancel()
	if err != nil {
		return terminalFileRPCError(err)
	}
	if command == nil {
		return nil
	}
	outcome := TerminalFileDeliveryBlocked
	var sendErr error
	if !c.current(id, lease) {
		sendErr = status.Error(codes.FailedPrecondition, "terminal file stream replaced")
	} else if err := c.verifyEnrollment(lease.ctx, id, lease.tokenSHA, lease.leaf); err != nil {
		sendErr = err
	} else if current, err := c.preflight(lease.ctx, id); err == nil && current == lease {
		if isTerminalConfigCommand(command) {
			sendErr = terminalFileRPCError(ErrInvalidTerminalFileEnvelope)
		} else if err := ValidateTerminalFileCommand(command, id, time.Now()); err != nil {
			sendErr = terminalFileRPCError(err)
		} else {
			outcome = TerminalFileDeliveryUncertain
			sendErr = c.sendFrame(stream, id, lease, command)
			if sendErr == nil && c.current(id, lease) {
				outcome = TerminalFileDeliverySent
			}
		}
	}
	// Start with a detached but bounded status write. A disconnect after
	// publication must leave a non-replayable attempt even if the status
	// write fails; the reservation already removed it from the queue.
	finish, stop := context.WithTimeout(context.WithoutCancel(lease.ctx), terminalFileIOTimeout)
	defer stop()
	if err = c.backend.FinishTerminalFileDelivery(finish, id, lease.generation, command.GetCommandId(), outcome); err != nil {
		return terminalFileRPCError(err)
	}
	return sendErr
}

func (c *TerminalFilePullCarrier) sendFrame(stream grpc.ServerStreamingServer[v1.Command], id string, lease *terminalFileLease, command *v1.Command) error {
	if !c.current(id, lease) {
		return status.Error(codes.FailedPrecondition, "terminal file stream replaced")
	}
	// A stream handler never sends a second frame until this single writer
	// completes. Returning the RPC on replacement/revoke releases a blocked
	// transport writer without waiting under any DB or registry lock.
	done := make(chan error, 1)
	go func() {
		if !c.current(id, lease) {
			done <- status.Error(codes.FailedPrecondition, "terminal file stream replaced")
			return
		}
		done <- stream.Send(command)
	}()
	tick := time.NewTicker(c.poll)
	defer tick.Stop()
	expiry := time.NewTimer(time.Until(time.UnixMilli(terminalFileDeadline(command))))
	defer expiry.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-lease.ctx.Done():
			return status.FromContextError(lease.ctx.Err()).Err()
		case <-expiry.C:
			return status.Error(codes.DeadlineExceeded, "terminal file delivery expired")
		case <-tick.C:
			if err := c.verifyEnrollment(lease.ctx, id, lease.tokenSHA, lease.leaf); err != nil {
				return err
			}
			if current, err := c.preflight(lease.ctx, id); err != nil || current != lease {
				return status.Error(codes.FailedPrecondition, "terminal file device no longer ready")
			}
		}
	}
}

func (c *TerminalFilePullCarrier) ReportCommandResult(ctx context.Context, req *v1.CommandResult) (*v1.CommandResultResponse, error) {
	id := req.GetDeviceId()
	leaf, token, err := terminalFileCredentials(ctx, id)
	if err != nil {
		return nil, err
	}
	tokenSHA := sha256.Sum256([]byte(token))
	if err = c.verifyEnrollment(ctx, id, tokenSHA, leaf); err != nil {
		return nil, err
	}
	if req.GetTerminalConfig() != nil {
		return nil, terminalFileRPCError(ErrInvalidTerminalFileEnvelope)
	}
	if err = validateTerminalFileResultEnvelope(req); err != nil {
		return nil, terminalFileRPCError(err)
	}
	if c.backend == nil {
		return nil, status.Error(codes.FailedPrecondition, "terminal file dispatch is disabled")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	gens := md.Get(TerminalFilePullGenerationHeader)
	c.mu.Lock()
	lease := c.streams[id]
	c.mu.Unlock()
	if len(gens) != 1 || lease == nil || lease.ctx.Err() != nil || gens[0] != lease.generation ||
		sha256.Sum256(leaf.Raw) != lease.leafSHA || tokenSHA != lease.tokenSHA {
		return nil, status.Error(codes.FailedPrecondition, "current terminal file stream required")
	}
	output, err := proto.MarshalOptions{Deterministic: true}.Marshal(req.GetTerminalFile())
	if err != nil {
		return nil, terminalFileRPCError(ErrInvalidTerminalFileEnvelope)
	}
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	// Cancel a concurrent receipt as soon as the current stream is replaced.
	stop := context.AfterFunc(lease.ctx, cancel)
	defer stop()
	err = c.backend.RecordTerminalFileReceipt(short, id, lease.generation, req, sha256.Sum256(output))
	if !c.current(id, lease) {
		return nil, status.Error(codes.FailedPrecondition, "terminal file stream replaced")
	}
	if err != nil {
		return nil, terminalFileRPCError(err)
	}
	return &v1.CommandResultResponse{Accepted: true}, nil
}

func terminalFileRPCError(err error) error {
	switch {
	case errors.Is(err, ErrTerminalFileReceiptConflict):
		return status.Error(codes.FailedPrecondition, "terminal file state conflict")
	case errors.Is(err, ErrTerminalFileTargetMismatch):
		return status.Error(codes.PermissionDenied, "terminal file target mismatch")
	case errors.Is(err, ErrInvalidTerminalFileEnvelope):
		return status.Error(codes.InvalidArgument, "invalid terminal file message")
	case errors.Is(err, store.ErrStrictEnrollmentInactive):
		return status.Error(codes.Unauthenticated, "device enrollment inactive")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	default:
		return status.Error(codes.Unavailable, "terminal file authority temporarily unavailable")
	}
}

func TerminalFileUploadPath(pullID string) (string, error) {
	if !validTerminalFileUUID(pullID) {
		return "", fmt.Errorf("%w: pull ID", ErrInvalidTerminalFileEnvelope)
	}
	return TerminalFileUploadPathPrefix + pullID + "/upload", nil
}
