package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	otaLeaseHeader   = "x-ota-lease"
	otaAttemptHeader = "x-ota-attempt"
	otaDownloadRoot  = "/device/ota/artifacts/"
)

type otaCarrierLease struct {
	identity store.OTADevicePeer
	epoch    int64
	ctx      context.Context
}

type otaCarrier struct {
	v1.UnimplementedOTAServiceServer
	pg      *store.PGStore
	objects *otaObjectStore
	accept  bool
	mu      sync.RWMutex
	leases  map[string]*otaCarrierLease
}

func (srv *Server) NewFixtureOTACarrier() (http.Handler, func(), error) {
	pg, ok := srv.store.(*store.PGStore)
	if !ok || srv.ota == nil || srv.ota.objects == nil {
		return nil, nil, store.ErrOTAUnavailable
	}
	c := &otaCarrier{pg: pg, objects: srv.ota.objects, accept: srv.ota.accept, leases: make(map[string]*otaCarrierLease)}
	rpc := grpc.NewServer(grpc.MaxRecvMsgSize(16<<10), grpc.MaxSendMsgSize(128<<10), grpc.ForceServerCodec(terminalConfigProtoCodec{}))
	v1.RegisterOTAServiceServer(rpc, c)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || !r.TLS.HandshakeComplete || len(r.TLS.VerifiedChains) == 0 ||
			r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, otaDownloadRoot):
			c.download(w, r)
		case r.Method == http.MethodPost && r.ProtoMajor == 2 && slices.Contains([]string{
			v1.OTAService_OTACommandStream_FullMethodName,
			v1.OTAService_ClaimOTAStep_FullMethodName,
			v1.OTAService_ReportOTAResult_FullMethodName,
		}, r.URL.Path):
			content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || content != "application/grpc" && content != "application/grpc+proto" {
				http.NotFound(w, r)
				return
			}
			rpc.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	return handler, rpc.Stop, nil
}

func (c *otaCarrier) authenticate(ctx context.Context, id string) (store.OTADevicePeer, error) {
	leaf, token, err := terminalFileCredentials(ctx, id)
	if err != nil {
		return store.OTADevicePeer{}, err
	}
	if !jarvisAgentLowerHex(token, sha256.Size) {
		return store.OTADevicePeer{}, status.Error(codes.Unauthenticated, "OTA enrollment credential required")
	}
	out := store.OTADevicePeer{DeviceID: id, TokenSHA256: sha256.Sum256([]byte(token)),
		CertificateSHA256: sha256.Sum256(leaf.Raw), Fixture: true}
	if err := verifyDeviceCarrierEnrollment(ctx, c.pg, id, out.TokenSHA256, leaf); err != nil {
		return store.OTADevicePeer{}, err
	}
	dev, err := deviceCarrierGetDevice(ctx, c.pg, id)
	if err != nil || dev == nil {
		return store.OTADevicePeer{}, status.Error(codes.Unauthenticated, "OTA device unavailable")
	}
	if dev.Capabilities.ProtoVersion < 1 || dev.CapabilitiesReceivedAt == nil ||
		time.Since(*dev.CapabilitiesReceivedAt) > 10*time.Minute || time.Until(*dev.CapabilitiesReceivedAt) > 2*time.Second ||
		!slices.Contains(dev.Capabilities.SupportedFeatures, otaCommandType) {
		return store.OTADevicePeer{}, status.Error(codes.PermissionDenied, "OTA fixture capability required")
	}
	return out, nil
}

func (c *otaCarrier) active(ctx context.Context, id string) (*otaCarrierLease, error) {
	identity, err := c.authenticate(ctx, id)
	if err != nil {
		return nil, err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	raw := md.Get(otaLeaseHeader)
	if len(raw) != 1 {
		return nil, status.Error(codes.Unauthenticated, "current OTA lease required")
	}
	c.mu.RLock()
	lease := c.leases[id]
	c.mu.RUnlock()
	if lease == nil || lease.ctx.Err() != nil || strconv.FormatInt(lease.epoch, 10) != raw[0] ||
		subtle.ConstantTimeCompare(identity.CertificateSHA256[:], lease.identity.CertificateSHA256[:]) != 1 ||
		subtle.ConstantTimeCompare(identity.TokenSHA256[:], lease.identity.TokenSHA256[:]) != 1 {
		return nil, status.Error(codes.Unauthenticated, "current OTA lease required")
	}
	return lease, nil
}

func (c *otaCarrier) OTACommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	if req == nil || req.GetOtaVersion() != 1 || req.GetTerminalConfigVersion() != 0 || req.GetTerminalFilePullVersion() != 0 ||
		req.TerminalConfigVersion != nil || req.TerminalFilePullVersion != nil || terminalFileUnknownFields(req.ProtoReflect()) {
		return status.Error(codes.InvalidArgument, "OTA carrier requires only OTA version 1")
	}
	ctx, id := stream.Context(), req.DeviceId
	identity, err := c.authenticate(ctx, id)
	if err != nil {
		return err
	}
	if _, err := rand.Read(identity.StreamSHA256[:]); err != nil {
		return status.Error(codes.Unavailable, "OTA lease unavailable")
	}
	epoch := int64(binary.BigEndian.Uint64(identity.StreamSHA256[:8]) & ((1 << 63) - 1))
	if epoch == 0 {
		return status.Error(codes.Unavailable, "OTA lease unavailable")
	}
	identity.LeaseEpoch = epoch
	if err := c.pg.AuthorizeOTAFixturePeer(ctx, identity); err != nil {
		return otaRPCError(err)
	}
	lease := &otaCarrierLease{identity: identity, epoch: epoch, ctx: ctx}
	c.mu.Lock()
	if old := c.leases[id]; old != nil && old.ctx.Err() == nil || len(c.leases) >= 128 {
		c.mu.Unlock()
		return status.Error(codes.ResourceExhausted, "OTA fixture stream unavailable")
	}
	c.leases[id] = lease
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.leases[id] == lease {
			delete(c.leases, id)
		}
		c.mu.Unlock()
	}()
	if err := stream.SendHeader(metadata.Pairs(otaLeaseHeader, strconv.FormatInt(epoch, 10))); err != nil {
		return err
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	reserve := c.pg.ReserveOTAReconciliation
	if c.accept {
		reserve = c.pg.ReserveOTACommand
	}
	for {
		if _, err := c.authenticate(ctx, id); err != nil {
			return err
		}
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		command, err := reserve(probe, lease.identity)
		cancel()
		if err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrOTANotFound) {
			return otaRPCError(err)
		}
		if err == nil && command.ID != "" {
			frame, err := otaCommandFrame(command, id, epoch)
			if err != nil {
				return otaRPCError(err)
			}
			if err := stream.Send(frame); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func otaCommandFrame(command store.OTACommand, id string, epoch int64) (*v1.Command, error) {
	wire := &v1.OTACommand{Binding: command.BindingProto()}
	if wire.Binding.LeaseEpoch != strconv.FormatInt(epoch, 10) || command.Environment != store.OTAEnvironmentFixture {
		return nil, store.ErrOTAUnavailable
	}
	switch command.Action {
	case store.OTAStage:
		if command.ArtifactSize < 1 || command.ArtifactSize > otaFixtureMax {
			return nil, store.ErrOTAInvalid
		}
		wire.Action = &v1.OTACommand_Stage{Stage: &v1.OTAStage{ArtifactId: command.ArtifactID, SizeBytes: uint64(command.ArtifactSize)}}
	case store.OTAApply:
		wire.Action = &v1.OTACommand_Apply{Apply: &v1.OTAApply{Challenge: slices.Clone(command.Challenge[:])}}
	case store.OTAReboot:
		wire.Action = &v1.OTACommand_Reboot{Reboot: &v1.OTAReboot{Challenge: slices.Clone(command.Challenge[:])}}
	case store.OTARecover:
		wire.Action = &v1.OTACommand_Recover{Recover: &v1.OTARecover{Challenge: slices.Clone(command.Challenge[:]), OriginAttemptId: command.AttemptID}}
	case store.OTAReconcile:
		wire.Action = &v1.OTACommand_Reconcile{Reconcile: &v1.OTAReconcile{OriginCommandId: command.PreviousCommandID, PreviousBootRef: hex.EncodeToString(command.PreviousBoot[:])}}
	default:
		return nil, store.ErrOTAInvalid
	}
	return &v1.Command{CommandId: command.ID, DeviceId: id, CommandType: otaCommandType, IssuedAt: time.Now().UTC().UnixMilli(), Ota: wire}, nil
}

func otaStep(action v1.OTAAction) string {
	switch action {
	case v1.OTAAction_OTA_ACTION_APPLY:
		return store.OTAApply
	case v1.OTAAction_OTA_ACTION_REBOOT:
		return store.OTAReboot
	case v1.OTAAction_OTA_ACTION_RECOVER:
		return store.OTARecover
	default:
		return ""
	}
}

func (c *otaCarrier) ClaimOTAStep(ctx context.Context, req *v1.OTAStepClaim) (*v1.OTAStepGrant, error) {
	action := otaStep(req.GetAction())
	if req == nil || action == "" || !validTerminalFileUUID(req.CommandId) || !validTerminalFileUUID(req.AttemptId) ||
		len(req.BindingSha256) != 32 || len(req.Challenge) != 32 || terminalFileUnknownFields(req.ProtoReflect()) {
		return nil, status.Error(codes.InvalidArgument, "invalid OTA step claim")
	}
	if !c.accept {
		return nil, status.Error(codes.PermissionDenied, "OTA fixture grants disabled")
	}
	lease, err := c.active(ctx, req.DeviceId)
	if err != nil {
		return nil, err
	}
	if req.LeaseEpoch != strconv.FormatInt(lease.epoch, 10) {
		return nil, status.Error(codes.PermissionDenied, "OTA lease mismatch")
	}
	input := store.OTAClaim{CommandID: req.CommandId, AttemptID: req.AttemptId, Action: action, LeaseEpoch: lease.epoch}
	copy(input.BindingSHA256[:], req.BindingSha256)
	copy(input.Challenge[:], req.Challenge)
	grant, err := c.pg.ClaimOTAStep(ctx, lease.identity, input)
	if err != nil {
		return nil, otaRPCError(err)
	}
	return &v1.OTAStepGrant{CommandId: grant.CommandID, AttemptId: grant.AttemptID, Action: req.Action,
		BindingSha256: grant.BindingSHA256[:], Challenge: grant.Challenge[:], LeaseEpoch: strconv.FormatInt(grant.LeaseEpoch, 10),
		GrantSerial: grant.Serial, IssuedAtMs: grant.IssuedAt.UnixMilli(), ExpiresAtMs: grant.ExpiresAt.UnixMilli()}, nil
}

var otaReceiptVersion = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

func parseOTAWireReceipt(req *v1.CommandResult) (store.OTAReceipt, bool) {
	var out store.OTAReceipt
	if req == nil || req.GetOta() == nil || req.GetTerminalConfig() != nil || req.GetTerminalFile() != nil ||
		req.Status != "" || req.Message != "" || !validTerminalFileUUID(req.CommandId) || terminalFileUnknownFields(req.ProtoReflect()) {
		return out, false
	}
	rc := req.Ota
	b := rc.GetBinding()
	phase, knownPhase := v1.OTAReceiptPhase_name[int32(rc.Phase)]
	reason, knownReason := v1.OTAReceiptReason_name[int32(rc.Reason)]
	if b == nil || b.Environment != v1.OTAEnvironment_OTA_ENVIRONMENT_FIXTURE || b.GetProfileRevision() == 0 ||
		b.GetWindowRevision() == 0 || b.NotBeforeMs <= 0 || b.ExpiresAtMs <= b.NotBeforeMs || b.ExpiresAtMs > 253402300799999 ||
		rc.Sequence == 0 || rc.ObservedAtMs <= 0 || rc.ObservedAtMs > 253402300799999 || !knownPhase || rc.Phase == 0 ||
		!knownReason || rc.Reason == 0 || len(b.ArtifactSha256) != 32 || len(b.ManifestSha256) != 32 ||
		len(b.FrozenTargetDigest) != 32 || rc.ProofRef != "" {
		return out, false
	}
	epoch, err := strconv.ParseInt(b.LeaseEpoch, 10, 64)
	if err != nil || epoch < 1 || strconv.FormatInt(epoch, 10) != b.LeaseEpoch {
		return out, false
	}
	for _, id := range []string{b.JobId, b.AttemptId, b.ArtifactId, b.ProfileId} {
		if !validTerminalFileUUID(id) {
			return out, false
		}
	}
	for _, version := range []string{rc.ObservedSystemVersion, rc.ObservedFirmwareVersion} {
		if version != "" && !otaReceiptVersion.MatchString(version) {
			return out, false
		}
	}
	if rc.OriginCommandId != "" && !validTerminalFileUUID(rc.OriginCommandId) || rc.BootRef != "" && !jarvisAgentLowerHex(rc.BootRef, sha256.Size) {
		return out, false
	}
	cmd := store.OTACommand{ID: req.CommandId, JobID: b.JobId, AttemptID: b.AttemptId, ArtifactID: b.ArtifactId, ProfileID: b.ProfileId,
		Environment: store.OTAEnvironmentFixture, ProfileRevision: int64(b.ProfileRevision), WindowRevision: int64(b.WindowRevision),
		LeaseEpoch: epoch, WindowStart: time.UnixMilli(b.NotBeforeMs).UTC(), WindowEnd: time.UnixMilli(b.ExpiresAtMs).UTC()}
	copy(cmd.ArtifactSHA256[:], b.ArtifactSha256)
	copy(cmd.ManifestSHA256[:], b.ManifestSha256)
	copy(cmd.TargetSetDigest[:], b.FrozenTargetDigest)
	out = store.OTAReceipt{Command: cmd, Sequence: int64(rc.Sequence), Outcome: strings.TrimPrefix(phase, "OTA_RECEIPT_PHASE_"),
		Reason: strings.TrimPrefix(reason, "OTA_RECEIPT_REASON_"), ObservedAt: time.UnixMilli(rc.ObservedAtMs).UTC(),
		SystemVersion: rc.ObservedSystemVersion, FirmwareVersion: rc.ObservedFirmwareVersion, OriginCommandID: rc.OriginCommandId}
	boot, _ := hex.DecodeString(rc.BootRef)
	copy(out.BootRef[:], boot)
	return out, true
}

func (c *otaCarrier) ReportOTAResult(ctx context.Context, req *v1.CommandResult) (*v1.CommandResultResponse, error) {
	record, ok := parseOTAWireReceipt(req)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid OTA receipt")
	}
	lease, err := c.active(ctx, req.DeviceId)
	if err != nil {
		return nil, err
	}
	if record.Command.LeaseEpoch != lease.epoch {
		return nil, status.Error(codes.PermissionDenied, "OTA lease mismatch")
	}
	if _, err := c.pg.RecordOTAReceipt(ctx, lease.identity, record); err != nil {
		return nil, otaRPCError(err)
	}
	return &v1.CommandResultResponse{Accepted: true, Message: "ok"}, nil
}

func otaRPCError(err error) error {
	switch {
	case errors.Is(err, store.ErrOTAInvalid):
		return status.Error(codes.InvalidArgument, "invalid OTA input")
	case errors.Is(err, store.ErrOTAUnauthenticated):
		return status.Error(codes.Unauthenticated, "active OTA enrollment required")
	case errors.Is(err, store.ErrOTAForbidden), errors.Is(err, store.ErrOTANotFound), errors.Is(err, sql.ErrNoRows):
		return status.Error(codes.PermissionDenied, "OTA operation not authorized")
	case errors.Is(err, store.ErrOTAConflict), errors.Is(err, store.ErrOTADeviceBusy):
		return status.Error(codes.FailedPrecondition, "OTA version or state conflict")
	default:
		return status.Error(codes.Unavailable, "OTA authority unavailable")
	}
}

func (c *otaCarrier) download(w http.ResponseWriter, r *http.Request) {
	artifactID := strings.TrimPrefix(r.URL.Path, otaDownloadRoot)
	attempts := r.Header.Values(otaAttemptHeader)
	ids := r.Header.Values(deviceIDMetadataKey)
	if r.Method != http.MethodGet || len(r.Header.Values("Range")) != 0 || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || !validTerminalFileUUID(artifactID) || len(attempts) != 1 ||
		!validTerminalFileUUID(attempts[0]) || len(ids) != 1 {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: *r.TLS}})
	ctx = metadata.NewIncomingContext(ctx, metadata.MD{
		deviceIDMetadataKey: ids, deviceTokenMetadataKey: r.Header.Values(deviceTokenMetadataKey), otaLeaseHeader: r.Header.Values(otaLeaseHeader),
	})
	lease, err := c.active(ctx, ids[0])
	if err != nil {
		http.NotFound(w, r)
		return
	}
	artifact, err := c.pg.AuthorizeOTADownload(ctx, lease.identity, artifactID, attempts[0])
	if err != nil || artifact.SizeBytes < 1 || artifact.SizeBytes > otaFixtureMax || !validTerminalFileUUID(artifact.ObjectID) ||
		len(artifact.Manifest) == 0 || len(artifact.Manifest) > otaManifestMax || len(artifact.Signature) != 64 {
		http.NotFound(w, r)
		return
	}
	file, err := c.objects.openVerified(artifact)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "OTA_OBJECT_UNAVAILABLE", "OTA 制品暂不可用")
		return
	}
	defer file.Close()
	if ctx.Err() != nil {
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(time.Now().Add(20*time.Second)) == nil {
		defer controller.SetWriteDeadline(time.Time{})
	}
	w.Header().Set("Content-Type", "application/vnd.deviceops.ota-fixture.v1")
	w.Header().Set("Content-Length", strconv.FormatInt(4+int64(len(artifact.Manifest)+len(artifact.Signature))+artifact.SizeBytes, 10))
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(artifact.Manifest)))
	for _, data := range [][]byte{header[:], artifact.Manifest, artifact.Signature} {
		if _, err := w.Write(data); err != nil {
			return
		}
	}
	_, _ = io.CopyN(w, file, artifact.SizeBytes)
}

func (s *otaObjectStore) openVerified(artifact store.OTAArtifact) (*os.File, error) {
	name := artifact.ObjectID + ".blob"
	lstat, err := s.root.Lstat(name)
	if err != nil || !lstat.Mode().IsRegular() || lstat.Size() != artifact.SizeBytes {
		return nil, store.ErrOTAUnavailable
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	stat, err := f.Stat()
	hash := sha256.New()
	if err == nil && os.SameFile(lstat, stat) {
		n, err := io.Copy(hash, io.LimitReader(f, artifact.SizeBytes+1))
		if err == nil && n == artifact.SizeBytes && subtle.ConstantTimeCompare(hash.Sum(nil), artifact.BlobSHA256[:]) == 1 {
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				return f, nil
			}
		}
	}
	_ = f.Close()
	return nil, store.ErrOTAUnavailable
}
