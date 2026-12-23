package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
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

const c4CarrierTestDevice = "synthetic-terminal-c4"
const c4CarrierTestToken = "synthetic-active-token"

func carrierFileListCommand(now time.Time) *v1.Command {
	return &v1.Command{DeviceId: c4CarrierTestDevice, CommandId: uuid.NewString(), CommandType: terminalFileListType,
		IssuedAt: now.UnixMilli(), TimeoutSeconds: 20, TerminalFile: &v1.TerminalFileCommand{Version: 1,
			Action: &v1.TerminalFileCommand_List{List: &v1.TerminalFileListCommand{
				ListingId: uuid.NewString(), Policy: &v1.TerminalFilePolicyBinding{PolicyId: uuid.NewString(),
					PolicyRevision: 1, Root: "/opt/fixture/logs", Extensions: []string{"*.log"}, MaxBytes: 1 << 20},
				MaxEntries: 200, DeadlineUnixMs: now.Add(20 * time.Second).UnixMilli(), EntryExpiresUnixMs: now.Add(2 * time.Minute).UnixMilli(),
			}},
		}}
}

func carrierFileListResult(command *v1.Command) *v1.CommandResult {
	list := command.GetTerminalFile().GetList()
	return &v1.CommandResult{DeviceId: command.GetDeviceId(), CommandId: command.GetCommandId(),
		TerminalFile: &v1.TerminalFileReceipt{Version: 1, Seq: 1, Result: &v1.TerminalFileReceipt_Listing{Listing: &v1.TerminalFileListingReceipt{
			ListingId: list.GetListingId(), PolicyId: list.GetPolicy().GetPolicyId(), PolicyRevision: list.GetPolicy().GetPolicyRevision(),
			Entries: []*v1.TerminalFileEntry{{EntryId: uuid.NewString(), Name: "fixture.log", SizeBytes: 3}},
		}}}}
}

func TestTerminalFileCarrierProtocol(t *testing.T) {
	now := time.Now()
	command := carrierFileListCommand(now)
	if err := ValidateTerminalFileCommand(command, c4CarrierTestDevice, now); err != nil {
		t.Fatal(err)
	}
	result := carrierFileListResult(command)
	if err := ValidateTerminalFileReceipt(command, nil, result); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*v1.CommandResult)
		want   error
	}{
		{"wrong-device", func(r *v1.CommandResult) { r.DeviceId = "other" }, ErrTerminalFileTargetMismatch},
		{"unexpected-free-text", func(r *v1.CommandResult) { r.Message = "private" }, ErrInvalidTerminalFileEnvelope},
		{"wrong-seq", func(r *v1.CommandResult) { r.TerminalFile.Seq = 2 }, ErrTerminalFileReceiptConflict},
		{"policy-changed", func(r *v1.CommandResult) { r.TerminalFile.GetListing().PolicyRevision++ }, ErrTerminalFileReceiptConflict},
		{"wrong-filename", func(r *v1.CommandResult) { r.TerminalFile.GetListing().Entries[0].Name = "../fixture.log" }, ErrInvalidTerminalFileEnvelope},
		{"wrong-extension", func(r *v1.CommandResult) { r.TerminalFile.GetListing().Entries[0].Name = "fixture.txt" }, ErrInvalidTerminalFileEnvelope},
		{"unknown-error", func(r *v1.CommandResult) { r.TerminalFile.GetListing().Error = 99 }, ErrInvalidTerminalFileEnvelope},
		{"duplicate-id", func(r *v1.CommandResult) {
			l := r.TerminalFile.GetListing()
			l.Entries = append(l.Entries, l.Entries[0])
		}, ErrInvalidTerminalFileEnvelope},
		{"unknown-field", func(r *v1.CommandResult) { r.TerminalFile.GetListing().ProtoReflect().SetUnknown([]byte{0x50, 0x01}) }, ErrInvalidTerminalFileEnvelope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := proto.CloneOf(result)
			tc.change(next)
			if err := ValidateTerminalFileReceipt(command, nil, next); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	other := proto.CloneOf(command)
	other.GetTerminalFile().GetList().Query = "../example"
	if err := ValidateTerminalFileCommand(other, c4CarrierTestDevice, now); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
		t.Fatalf("unsafe listing query: %v", err)
	}
	other = proto.CloneOf(command)
	other.PayloadJson = "{}"
	if err := ValidateTerminalFileCommand(other, c4CarrierTestDevice, now); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
		t.Fatalf("legacy payload allowed: %v", err)
	}
}

func carrierFilePullCommand(now time.Time, timeout, grantTTL time.Duration) *v1.Command {
	command := carrierFileListCommand(now)
	l := command.TerminalFile.GetList()
	grant := &v1.TerminalFileUploadGrant{Credential: strings.Repeat("A", 43), ExpiresUnixMs: now.Add(grantTTL).UnixMilli(),
		MaxBytes: 256, AttemptId: uuid.NewString()}
	p := &v1.TerminalFilePullCommand{PullId: uuid.NewString(), ListingId: l.ListingId, Policy: l.Policy, EntryIds: []string{uuid.NewString()},
		Encoding: v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_RAW, Upload: grant, DeadlineUnixMs: now.Add(timeout).UnixMilli()}
	command.CommandType = terminalFilePullType
	command.TimeoutSeconds = int64(timeout / time.Second)
	command.TerminalFile.Action = &v1.TerminalFileCommand_Pull{Pull: p}
	return command
}

func TestTerminalFileCarrierDeadlinesAndGrant(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	list := carrierFileListCommand(now)
	if err := ValidateTerminalFileCommand(list, c4CarrierTestDevice, now); err != nil {
		t.Fatalf("list at the 20-second limit: %v", err)
	}
	list.GetTerminalFile().GetList().DeadlineUnixMs++
	if err := ValidateTerminalFileCommand(list, c4CarrierTestDevice, now); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
		t.Fatalf("list past the 20-second limit: %v", err)
	}

	base := carrierFilePullCommand(now, 8*time.Minute, 5*time.Minute)
	if err := ValidateTerminalFileCommand(base, c4CarrierTestDevice, now); err != nil {
		t.Fatalf("8-minute pull with a 5-minute, 43-character grant: %v", err)
	}
	shorter := carrierFilePullCommand(now, 2*time.Minute, 2*time.Minute)
	if err := ValidateTerminalFileCommand(shorter, c4CarrierTestDevice, now); err != nil {
		t.Fatalf("grant may expire exactly at a shorter job deadline: %v", err)
	}

	for _, tc := range []struct {
		name   string
		change func(*v1.Command, *v1.TerminalFilePullCommand)
	}{
		{"pull-deadline-over-eight-minutes", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.DeadlineUnixMs++ }},
		{"pull-limit-measured-from-issued-time", func(c *v1.Command, _ *v1.TerminalFilePullCommand) { c.IssuedAt-- }},
		{"grant-over-five-minutes", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Upload.ExpiresUnixMs++ }},
		{"grant-after-shorter-deadline", func(_ *v1.Command, p *v1.TerminalFilePullCommand) {
			p.DeadlineUnixMs = now.Add(time.Minute).UnixMilli()
			p.Upload.ExpiresUnixMs = p.DeadlineUnixMs + 1
		}},
		{"grant-expired-now", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Upload.ExpiresUnixMs = now.UnixMilli() }},
		{"grant-short", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Upload.Credential = strings.Repeat("A", 32) }},
		{"grant-long", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Upload.Credential += "A" }},
		{"grant-padding", func(_ *v1.Command, p *v1.TerminalFilePullCommand) {
			p.Upload.Credential = p.Upload.Credential[:42] + "="
		}},
		{"grant-non-url-alphabet", func(_ *v1.Command, p *v1.TerminalFilePullCommand) {
			p.Upload.Credential = "+" + p.Upload.Credential[1:]
		}},
		{"nil-command-id", func(c *v1.Command, _ *v1.TerminalFilePullCommand) { c.CommandId = uuid.Nil.String() }},
		{"nil-pull-id", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.PullId = uuid.Nil.String() }},
		{"nil-listing-id", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.ListingId = uuid.Nil.String() }},
		{"nil-policy-id", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Policy.PolicyId = uuid.Nil.String() }},
		{"nil-attempt-id", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.Upload.AttemptId = uuid.Nil.String() }},
		{"nil-entry-id", func(_ *v1.Command, p *v1.TerminalFilePullCommand) { p.EntryIds[0] = uuid.Nil.String() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := proto.CloneOf(base)
			tc.change(command, command.GetTerminalFile().GetPull())
			if err := ValidateTerminalFileCommand(command, c4CarrierTestDevice, now); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
				t.Fatalf("invalid pull/grant returned %v", err)
			}
		})
	}
	if _, err := TerminalFileUploadPath(uuid.Nil.String()); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
		t.Fatalf("Nil UUID upload path returned %v", err)
	}
}

func TestTerminalFileCarrierPullReceiptTransitions(t *testing.T) {
	now := time.Now()
	command := carrierFilePullCommand(now, time.Minute, time.Minute)
	p := command.GetTerminalFile().GetPull()
	entry := p.EntryIds[0]
	if err := ValidateTerminalFileCommand(command, c4CarrierTestDevice, now); err != nil {
		t.Fatal(err)
	}
	result := &v1.CommandResult{DeviceId: command.DeviceId, CommandId: command.CommandId, TerminalFile: &v1.TerminalFileReceipt{
		Version: 1, Seq: 1, Result: &v1.TerminalFileReceipt_Pull{Pull: &v1.TerminalFilePullReceipt{PullId: p.PullId, PolicyId: p.Policy.PolicyId,
			PolicyRevision: p.Policy.PolicyRevision, AttemptId: p.Upload.AttemptId, Phase: v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING}},
	}}
	if err := ValidateTerminalFileReceipt(command, nil, result); err != nil {
		t.Fatal(err)
	}
	prepared := proto.CloneOf(result)
	prepared.TerminalFile.Seq = 2
	prepared.TerminalFile.GetPull().Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED
	prepared.TerminalFile.GetPull().Sha256 = make([]byte, 32)
	prepared.TerminalFile.GetPull().Manifest = []*v1.TerminalFileEntry{{EntryId: entry, Name: "empty.log", SizeBytes: 0}}
	if err := ValidateTerminalFileReceipt(command, result.TerminalFile, prepared); err != nil {
		t.Fatal("zero-byte RAW", err)
	}
	bad := proto.CloneOf(prepared)
	bad.TerminalFile.GetPull().Manifest[0].SizeBytes = 257
	if err := ValidateTerminalFileReceipt(command, result.TerminalFile, bad); !errors.Is(err, ErrInvalidTerminalFileEnvelope) {
		t.Fatal("allowed source bytes above grant", err)
	}
	ack := proto.CloneOf(prepared)
	ack.TerminalFile.Seq = 3
	ack.TerminalFile.GetPull().Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED
	ack.TerminalFile.GetPull().Manifest = nil
	if err := ValidateTerminalFileReceipt(command, prepared.TerminalFile, ack); err != nil {
		t.Fatal(err)
	}
	ack.TerminalFile.GetPull().Sha256[0] = 1
	if err := ValidateTerminalFileReceipt(command, prepared.TerminalFile, ack); !errors.Is(err, ErrTerminalFileReceiptConflict) {
		t.Fatal("accepted digest mismatch", err)
	}
}

type carrierEnrollmentTestStore struct {
	store.Store
	active   atomic.Bool
	declared atomic.Bool
}

func (s *carrierEnrollmentTestStore) GetDevice(string) (*device.Device, error) {
	now := time.Now()
	d := &device.Device{ID: c4CarrierTestDevice, Platform: "linux", CapabilitiesReceivedAt: &now}
	if s.declared.Load() {
		d.Capabilities.SupportedFeatures = []string{"capability_manifest_v1", "terminal_file_pull"}
	}
	return d, nil
}
func (s *carrierEnrollmentTestStore) ListEnrollments(ctx context.Context, f store.EnrollmentFilter) ([]store.EnrollmentRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.active.Load() || f.DeviceID != c4CarrierTestDevice {
		return nil, nil
	}
	return []store.EnrollmentRecord{{DeviceID: c4CarrierTestDevice, Status: store.EnrollmentStatusActive, DeviceToken: c4CarrierTestToken}}, nil
}

type c4CarrierTestBackend struct {
	mu         sync.Mutex
	command    *v1.Command
	claims     int
	generation string
	outcomes   chan TerminalFileDeliveryState
	last       *v1.TerminalFileReceipt
	digest     [32]byte
}

func (q *c4CarrierTestBackend) ReserveTerminalFileCommand(ctx context.Context, id, generation string) (*v1.Command, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.command == nil || q.claims != 0 {
		return nil, nil
	}
	q.claims++
	q.generation = generation
	return q.command, nil
}
func (q *c4CarrierTestBackend) FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID string, state TerminalFileDeliveryState) error {
	q.outcomes <- state
	return nil
}
func (q *c4CarrierTestBackend) RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if generation != q.generation {
		return ErrTerminalFileReceiptConflict
	}
	if q.last != nil && q.last.GetSeq() == result.GetTerminalFile().GetSeq() {
		if q.digest == digest {
			return nil
		}
		return ErrTerminalFileReceiptConflict
	}
	if err := ValidateTerminalFileReceipt(q.command, q.last, result); err != nil {
		return err
	}
	q.last, q.digest = result.TerminalFile, digest
	return nil
}

type c4CarrierTestStream struct {
	grpc.ServerStreamingServer[v1.Command]
	ctx     context.Context
	headers chan metadata.MD
	frames  chan *v1.Command
	wait    <-chan struct{}
}

func (s *c4CarrierTestStream) Context() context.Context        { return s.ctx }
func (s *c4CarrierTestStream) SendHeader(md metadata.MD) error { s.headers <- md; return nil }
func (s *c4CarrierTestStream) Send(command *v1.Command) error {
	s.frames <- command
	if s.wait != nil {
		select {
		case <-s.wait:
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
	return nil
}
func carrierTestContext(ctx context.Context, certificateID, reportedID, token, generation string) context.Context {
	uri, _ := url.Parse(TerminalFileDeviceURIPrefix + certificateID)
	cert := &x509.Certificate{URIs: []*url.URL{uri}, Raw: []byte(certificateID), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{cert}}}}})
	md := metadata.Pairs(deviceIDMetadataKey, reportedID, deviceTokenMetadataKey, token)
	if generation != "" {
		md.Set(TerminalFilePullGenerationHeader, generation)
	}
	return metadata.NewIncomingContext(ctx, md)
}
func carrierWait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-t.Context().Done():
		t.Fatal("test canceled")
	case <-time.After(3 * time.Second):
		t.Fatal("carrier fixture timed out")
	}
	var zero T
	return zero
}

func TestTerminalFileCarrierAuthenticationAndReplay(t *testing.T) {
	st := &carrierEnrollmentTestStore{Store: store.NewMockStore()}
	st.active.Store(true)
	queue := &c4CarrierTestBackend{command: carrierFileListCommand(time.Now()), outcomes: make(chan TerminalFileDeliveryState, 4)}
	carrier, err := NewTerminalFilePullCarrier(TerminalFilePullCarrierConfig{Enrollment: st, Backend: queue, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if got := carrier.Preflight(t.Context(), c4CarrierTestDevice); got == nil || got.Error() != "DEVICE_CAPABILITY_REQUIRED" {
		t.Fatalf("legacy capability %v", got)
	}
	st.declared.Store(true)
	if got := carrier.Preflight(t.Context(), c4CarrierTestDevice); got == nil || got.Error() != "DEVICE_NOT_READY" {
		t.Fatalf("unconnected device %v", got)
	}
	streamCtx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	auth := carrierTestContext(streamCtx, c4CarrierTestDevice, c4CarrierTestDevice, c4CarrierTestToken, "")
	oldVersion := uint32(9)
	if err := carrier.CommandStream(&v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalFilePullVersion: &oldVersion}, &c4CarrierTestStream{ctx: auth}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("protocol mismatch: %v", err)
	}
	if got := carrier.Preflight(t.Context(), c4CarrierTestDevice); got == nil || got.Error() != "DEVICE_PROTOCOL_UNSUPPORTED" {
		t.Fatalf("protocol downgrade %v", got)
	}
	run := func(ctx context.Context) (*c4CarrierTestStream, <-chan error) {
		testStream := &c4CarrierTestStream{ctx: ctx, headers: make(chan metadata.MD, 1), frames: make(chan *v1.Command, 1)}
		errCh := make(chan error, 1)
		go func() {
			version := uint32(1)
			errCh <- carrier.CommandStream(&v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalFilePullVersion: &version}, testStream)
		}()
		return testStream, errCh
	}
	first, firstDone := run(auth)
	header := carrierWait(t, first.headers)
	generation := header.Get(TerminalFilePullGenerationHeader)[0]
	if header.Get(TerminalFilePullStreamHeader)[0] != "v1" {
		t.Fatal("no readiness metadata")
	}
	frame := carrierWait(t, first.frames)
	if carrierWait(t, queue.outcomes) != TerminalFileDeliverySent {
		t.Fatal("not marked sent")
	}
	result := carrierFileListResult(frame)
	reportCtx := func(cert, token, gen string) context.Context {
		return carrierTestContext(t.Context(), cert, c4CarrierTestDevice, token, gen)
	}
	for _, tc := range []struct {
		cert, token, gen string
		code             codes.Code
	}{
		{"wrong-certificate", c4CarrierTestToken, generation, codes.PermissionDenied},
		{c4CarrierTestDevice, "incorrect", generation, codes.Unauthenticated},
		{c4CarrierTestDevice, c4CarrierTestToken, uuid.NewString(), codes.FailedPrecondition},
	} {
		if _, err := carrier.ReportCommandResult(reportCtx(tc.cert, tc.token, tc.gen), result); status.Code(err) != tc.code {
			t.Fatalf("got %v, want %v", err, tc.code)
		}
	}
	ctx := reportCtx(c4CarrierTestDevice, c4CarrierTestToken, generation)
	for range 2 {
		if answer, err := carrier.ReportCommandResult(ctx, result); err != nil || !answer.GetAccepted() {
			t.Fatalf("receipt/replay rejected: %v", err)
		}
	}
	conflict := proto.CloneOf(result)
	conflict.GetTerminalFile().GetListing().Entries[0].SizeBytes++
	if _, err := carrier.ReportCommandResult(ctx, conflict); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("conflicting replay: %v", err)
	}
	second, secondDone := run(auth)
	replacement := carrierWait(t, second.headers).Get(TerminalFilePullGenerationHeader)[0]
	if replacement == generation {
		t.Fatal("replacement reused a generation")
	}
	_ = carrierWait(t, firstDone)
	if _, err := carrier.ReportCommandResult(ctx, result); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("old lease receipt: %v", err)
	}
	st.active.Store(false)
	if err := carrierWait(t, secondDone); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("stream did not observe enrollment revocation: %v", err)
	}
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.claims != 1 {
		t.Fatalf("claimed the same command %d times", queue.claims)
	}
}

func TestTerminalFileCarrierBlockedTransportRecordsUncertain(t *testing.T) {
	st := &carrierEnrollmentTestStore{Store: store.NewMockStore()}
	st.active.Store(true)
	st.declared.Store(true)
	queue := &c4CarrierTestBackend{command: carrierFileListCommand(time.Now()), outcomes: make(chan TerminalFileDeliveryState, 1)}
	carrier, err := NewTerminalFilePullCarrier(TerminalFilePullCarrierConfig{Enrollment: st, Backend: queue, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	auth := carrierTestContext(ctx, c4CarrierTestDevice, c4CarrierTestDevice, c4CarrierTestToken, "")
	wait := make(chan struct{})
	stream := &c4CarrierTestStream{ctx: auth, headers: make(chan metadata.MD, 1), frames: make(chan *v1.Command, 1), wait: wait}
	done := make(chan error, 1)
	go func() {
		version := uint32(1)
		done <- carrier.CommandStream(&v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalFilePullVersion: &version}, stream)
	}()
	_ = carrierWait(t, stream.frames)
	st.active.Store(false)
	if got := carrierWait(t, queue.outcomes); got != TerminalFileDeliveryUncertain {
		t.Fatalf("blocked write marked %v", got)
	}
	if err := carrierWait(t, done); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked stream did not stop %v", err)
	}
	close(wait)
}

func TestTerminalFileOrdinaryCarriersRejectTypedFrames(t *testing.T) {
	st := store.NewMockStore()
	ordinary := NewDeviceGRPCServer(st, NewConnectionManager())
	command := carrierFileListCommand(time.Now())
	for _, candidate := range []*v1.Command{command, {CommandType: terminalFilePullType}, {CommandType: "reboot", TerminalFile: command.TerminalFile}} {
		if _, err := ordinary.PushCommand(t.Context(), candidate); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("ordinary push did not reject C4: %v", err)
		}
	}
	result := carrierFileListResult(command)
	if _, err := ordinary.ReportCommandResult(t.Context(), result); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ordinary receipt %v", err)
	}
	guard := &labEnrollmentGuard{store: st}
	if _, err := guard.recordReceipt(t.Context(), result); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("strict receipt %v", err)
	}
	httpSrv := &Server{store: st}
	for _, body := range []string{
		`{"command_id":"test","status":"completed","terminal_file":{}}`,
		`{"command_id":"test","status":"completed","terminalFile":{}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+c4CarrierTestDevice+"/report", strings.NewReader(body))
		w := httptest.NewRecorder()
		httpSrv.handleReportStatus(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("legacy HTTP report returned %d", w.Code)
		}
	}
	row := device.Command{ID: "c4-unexpected-legacy-queue-row", CommandID: command.CommandId, DeviceID: c4CarrierTestDevice,
		CommandType: terminalFileListType, Status: device.CommandStatusPending}
	if err := st.CreateCommand(row); err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.ReportCommandResult(t.Context(), &v1.CommandResult{CommandId: row.CommandID, Status: "completed"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ordinary receipt was able to settle an unexpected legacy C4 row: %v", err)
	}
	cmdGRPC := NewCommandGRPCServer(st, NewConnectionManager())
	if !cmdGRPC.pushCommand(c4CarrierTestDevice, row, nil) {
		t.Fatal("legacy stream did not skip the unexpected C4 row")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+c4CarrierTestDevice+"/poll", nil)
	w := httptest.NewRecorder()
	httpSrv.handleDevicePoll(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), row.CommandID) {
		t.Fatalf("legacy HTTP poll gave out the unexpected C4 row: %s", w.Body.String())
	}
	stored, err := st.GetCommandByUUID(row.CommandID)
	if err != nil || stored.Status != device.CommandStatusPending {
		t.Fatalf("generic carrier mutated the unexpected C4 row: %+v %v", stored, err)
	}
}
