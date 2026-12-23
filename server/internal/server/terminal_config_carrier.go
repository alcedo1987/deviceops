package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	TerminalConfigVersion          = 1
	TerminalConfigCommandType      = "terminal_config_v1"
	TerminalConfigStreamHeader     = "x-deviceops-terminal-config"
	TerminalConfigGenerationHeader = "x-deviceops-terminal-config-generation"
	TerminalConfigMaxContent       = 256 << 10

	terminalConfigCarrierRequired = "TERMINAL_CONFIG_CARRIER_REQUIRED"
)

var (
	errTerminalConfigEnvelope = status.Error(codes.InvalidArgument, "invalid terminal config envelope")
	errTerminalConfigLease    = status.Error(codes.FailedPrecondition, "current terminal config stream required")
	errTerminalConfigDisabled = status.Error(codes.FailedPrecondition, "terminal config dispatch is disabled")
)

// TerminalConfigBackend owns persisted apply and rollback attempts.
// A reserve must remove command/attempt from the pending queue before sending.
// The action describes the reserved operation, including the original operation
// for reconcile. Receipt recording must bind the device, generation, command,
// task, attempt and allowed phase, and must reject conflicting sequence digests.
type TerminalConfigBackend interface {
	ReserveTerminalConfigCommand(ctx context.Context, deviceID, generation string) (*v1.Command, capability.Action, error)
	FinishTerminalConfigDelivery(ctx context.Context, deviceID, generation, commandID string, outcome TerminalConfigDeliveryState) error
	RecordTerminalConfigReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error
}

type TerminalConfigDeliveryState string

const (
	TerminalConfigDeliverySent      TerminalConfigDeliveryState = "sent"
	TerminalConfigDeliveryUncertain TerminalConfigDeliveryState = "delivery_uncertain"
	TerminalConfigDeliveryBlocked   TerminalConfigDeliveryState = "blocked"
)

type TerminalConfigCarrierConfig struct {
	Enrollment   store.Store
	Backend      TerminalConfigBackend
	Authority    store.ScopeAuthority
	RecoveryOnly bool
	PollInterval time.Duration
}

type TerminalConfigCarrier struct {
	v1.UnimplementedTerminalConfigServiceServer

	enrollment store.Store
	backend    TerminalConfigBackend
	authority  store.ScopeAuthority
	recovery   bool
	poll       time.Duration

	mu      sync.Mutex
	closed  bool
	streams map[string]*terminalConfigLease
	reads   map[string]*terminalConfigRead
}

func NewTerminalConfigCarrier(cfg TerminalConfigCarrierConfig) (*TerminalConfigCarrier, error) {
	if cfg.Enrollment == nil {
		return nil, errors.New("terminal config requires an enrollment store")
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	return &TerminalConfigCarrier{enrollment: cfg.Enrollment, backend: cfg.Backend, authority: cfg.Authority, recovery: cfg.RecoveryOnly, poll: poll,
		streams: make(map[string]*terminalConfigLease), reads: make(map[string]*terminalConfigRead)}, nil
}

func (c *TerminalConfigCarrier) newGRPCServer() *grpc.Server {
	rpc := newDeviceCarrierGRPCServer(TerminalConfigMaxFrame,
		v1.TerminalConfigService_ReportConfigResult_FullMethodName, v1.TerminalConfigService_ConfigCommandStream_FullMethodName,
		grpc.ForceServerCodec(terminalConfigProtoCodec{}))
	v1.RegisterTerminalConfigServiceServer(rpc, c)
	return rpc
}

// The usual protobuf decoder accepts the last occurrence of a singular field.
// C-2 requires one unequivocal set of identities, digests and oneof selections.
// The gRPC receive limit applies before this codec sees the serialized message.
type terminalConfigProtoCodec struct{}

func (terminalConfigProtoCodec) Name() string { return "proto" }

func (terminalConfigProtoCodec) Marshal(v any) ([]byte, error) {
	message, ok := v.(proto.Message)
	if !ok {
		return nil, errTerminalConfigEnvelope
	}
	return proto.Marshal(message)
}

func (terminalConfigProtoCodec) Unmarshal(data []byte, v any) error {
	message, ok := v.(proto.Message)
	if !ok || !validTerminalConfigWire(data, message.ProtoReflect().Descriptor(), 0) {
		return errTerminalConfigEnvelope
	}
	return proto.Unmarshal(data, message)
}

func validTerminalConfigWire(data []byte, descriptor protoreflect.MessageDescriptor, depth int) bool {
	if depth > 16 {
		return false
	}
	seen := make(map[protoreflect.FieldNumber]bool)
	oneofs := make(map[int]bool)
	for len(data) > 0 {
		number, kind, head := protowire.ConsumeTag(data)
		if head < 0 || kind == protowire.StartGroupType || kind == protowire.EndGroupType {
			return false
		}
		data = data[head:]
		length := protowire.ConsumeFieldValue(number, kind, data)
		if length < 0 {
			return false
		}
		field := descriptor.Fields().ByNumber(number)
		if field == nil {
			return false
		}
		if !field.IsList() && seen[number] {
			return false
		}
		seen[number] = true
		if oneof := field.ContainingOneof(); oneof != nil {
			if oneofs[oneof.Index()] {
				return false
			}
			oneofs[oneof.Index()] = true
		}
		if field.Message() != nil {
			if kind != protowire.BytesType {
				return false
			}
			child, childLength := protowire.ConsumeBytes(data)
			if childLength < 0 || !validTerminalConfigWire(child, field.Message(), depth+1) {
				return false
			}
		}
		data = data[length:]
	}
	return true
}

func (c *TerminalConfigCarrier) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, lease := range c.streams {
		lease.cancel()
	}
}

func (c *TerminalConfigCarrier) ConfigCommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	id, ctx := req.GetDeviceId(), stream.Context()
	leaf, token, err := terminalFileCredentials(ctx, id)
	if err != nil {
		return err
	}
	tokenSHA := sha256.Sum256([]byte(token))
	if err := verifyDeviceCarrierEnrollment(ctx, c.enrollment, id, tokenSHA, leaf); err != nil {
		return err
	}
	if req.GetTerminalConfigVersion() != TerminalConfigVersion || req.TerminalFilePullVersion != nil || req.OtaVersion != nil ||
		terminalFileUnknownFields(req.ProtoReflect()) {
		return status.Error(codes.FailedPrecondition, "unsupported terminal config protocol")
	}
	if _, err := c.capableDevice(ctx, id, ""); err != nil {
		return err
	}

	leaseCtx, cancel := context.WithCancel(ctx)
	lease := &terminalConfigLease{
		terminalFileLease: terminalFileLease{generation: uuid.NewString(), leafSHA: sha256.Sum256(leaf.Raw),
			tokenSHA: tokenSHA, leaf: leaf, ctx: leaseCtx, cancel: cancel},
		reads: make(chan *terminalConfigRead, terminalConfigReadPerDevice),
	}
	defer c.remove(id, lease)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return status.Error(codes.Unavailable, "terminal config service is stopped")
	}
	if previous := c.streams[id]; previous != nil {
		previous.cancel()
	}
	c.streams[id] = lease
	c.mu.Unlock()

	if err := stream.SendHeader(metadata.Pairs(TerminalConfigStreamHeader, "v1", TerminalConfigGenerationHeader, lease.generation)); err != nil {
		return err
	}
	ticker := time.NewTicker(c.poll)
	defer ticker.Stop()
	var lastReconcile time.Time
	for {
		if _, err := c.authorizeLease(lease.ctx, id, lease, ""); err != nil {
			return err
		}
		select {
		case request := <-lease.reads:
			if err := c.sendRead(stream, request); err != nil {
				return err
			}
		default:
		}
		if c.backend != nil {
			if err := c.deliver(stream, id, lease); err != nil {
				return err
			}
		}
		if time.Since(lastReconcile) >= terminalConfigReconcileInterval {
			lastReconcile = time.Now()
			if err := c.reconcile(stream, id, lease); err != nil {
				return err
			}
		}
		select {
		case request := <-lease.reads:
			if err := c.sendRead(stream, request); err != nil {
				return err
			}
		case <-ticker.C:
		case <-lease.ctx.Done():
			return status.FromContextError(lease.ctx.Err()).Err()
		}
	}
}

func (c *TerminalConfigCarrier) capableDevice(ctx context.Context, id string, action capability.Action) (*device.Device, error) {
	dev, err := deviceCarrierGetDevice(ctx, c.enrollment, id)
	if err != nil || dev == nil || dev.ID != id {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, status.Error(codes.FailedPrecondition, "terminal config device unavailable")
	}
	evaluator, facts, now := capability.MustNewEvaluator(capability.DefaultMaxAge), deviceCapabilityFacts(dev), time.Now()
	eligible := func(action capability.Action) bool {
		decision := evaluator.Evaluate(action, facts, now)
		return decision.Eligible && decision.ManifestMode == capability.ManifestAuthoritative
	}
	if action == "" && (eligible(capability.ActionConfigRuntime) || eligible(capability.ActionConfigBusinessFile)) ||
		(action == capability.ActionConfigRuntime || action == capability.ActionConfigBusinessFile) && eligible(action) {
		return dev, nil
	}
	return nil, status.Error(codes.FailedPrecondition, "fresh terminal config capability required")
}

func (c *TerminalConfigCarrier) current(id string, lease *terminalConfigLease) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && c.streams[id] == lease && lease.ctx.Err() == nil
}

func (c *TerminalConfigCarrier) remove(id string, lease *terminalConfigLease) {
	lease.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.streams[id] == lease {
		delete(c.streams, id)
	}
}

func (c *TerminalConfigCarrier) authorizeLease(ctx context.Context, id string, lease *terminalConfigLease, action capability.Action) (*device.Device, error) {
	if !c.current(id, lease) {
		return nil, errTerminalConfigLease
	}
	if err := verifyDeviceCarrierEnrollment(ctx, c.enrollment, id, lease.tokenSHA, lease.leaf); err != nil {
		return nil, err
	}
	return c.capableDevice(ctx, id, action)
}

func (c *TerminalConfigCarrier) withAuthority(ctx context.Context, run func(context.Context) error) error {
	if c.authority == nil {
		return run(ctx)
	}
	var scopeErr, workErr error
	if authority, ok := c.authority.(store.ContextScopeAuthority); ok {
		scopeErr = authority.WithScopeAuthorityContext(ctx, false, func(held context.Context) { workErr = run(held) })
	} else {
		scopeErr = c.authority.WithScopeAuthority(ctx, false, func() { workErr = run(ctx) })
	}
	if scopeErr != nil {
		return scopeErr
	}
	return workErr
}

func (c *TerminalConfigCarrier) deliver(stream grpc.ServerStreamingServer[v1.Command], id string, lease *terminalConfigLease) error {
	guard, cancel := context.WithTimeout(lease.ctx, terminalConfigSendTimeout)
	defer cancel()
	guard = c.scheduledConfigReviewEvidence(guard, id, lease)
	var command *v1.Command
	outcome := TerminalConfigDeliveryBlocked
	err := c.withAuthority(guard, func(held context.Context) error {
		var action capability.Action
		var err error
		command, action, err = c.reserveCommand(held, id, lease.generation)
		if err != nil || command == nil {
			return err
		}
		dev, err := c.authorizeLease(held, id, lease, action)
		if err != nil {
			return err
		}
		if err = validateTerminalConfigCommand(command, id, action, time.Now()); err != nil {
			return err
		}
		if binding := terminalConfigCommandBinding(command.GetTerminalConfig()); binding != nil &&
			capability.NormalizePlatform(dev.Platform) != capability.Platform(binding.GetPlatform()) {
			return status.Error(codes.PermissionDenied, "terminal config platform mismatch")
		}
		outcome = TerminalConfigDeliveryUncertain
		err = c.sendFrame(held, stream, id, lease, command, action)
		if err == nil && c.current(id, lease) {
			outcome = TerminalConfigDeliverySent
		}
		return err
	})
	if command == nil {
		if err != nil {
			return terminalConfigBackendError(guard, err)
		}
		return nil
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(lease.ctx), terminalFileIOTimeout)
	defer stop()
	if finishErr := c.backend.FinishTerminalConfigDelivery(finish, id, lease.generation, command.GetCommandId(), outcome); finishErr != nil {
		return terminalConfigBackendError(finish, finishErr)
	}
	return err
}

func (c *TerminalConfigCarrier) reserveCommand(ctx context.Context, id, generation string) (*v1.Command, capability.Action, error) {
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	command, action, err := c.backend.ReserveTerminalConfigCommand(short, id, generation)
	// The database driver can report query cancellation as SQLSTATE 57014.
	// Preserve the shorter deadline's error before canceling this context.
	if ctxErr := short.Err(); err != nil && ctxErr != nil {
		err = ctxErr
	}
	return command, action, err
}

func (c *TerminalConfigCarrier) sendFrame(ctx context.Context, stream grpc.ServerStreamingServer[v1.Command], id string, lease *terminalConfigLease,
	command *v1.Command, action capability.Action) error {
	result := make(chan error, 1)
	go func() {
		if ctx.Err() != nil || !c.current(id, lease) {
			result <- errTerminalConfigLease
			return
		}
		result <- stream.Send(command)
	}()
	timer := time.NewTimer(time.Until(time.UnixMilli(command.GetTerminalConfig().GetDeadlineUnixMs())))
	defer timer.Stop()
	ticker := time.NewTicker(c.poll)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			return err
		case <-lease.ctx.Done():
			return errTerminalConfigLease
		case <-ctx.Done():
			lease.cancel()
			return status.FromContextError(ctx.Err()).Err()
		case <-timer.C:
			lease.cancel()
			return status.Error(codes.DeadlineExceeded, "terminal config delivery expired")
		case <-ticker.C:
			if _, err := c.authorizeLease(ctx, id, lease, action); err != nil {
				return err
			}
		}
	}
}

func (c *TerminalConfigCarrier) ReportConfigResult(ctx context.Context, result *v1.CommandResult) (*v1.CommandResultResponse, error) {
	id := result.GetDeviceId()
	leaf, token, err := terminalFileCredentials(ctx, id)
	if err != nil {
		return nil, err
	}
	tokenSHA := sha256.Sum256([]byte(token))
	if err := verifyDeviceCarrierEnrollment(ctx, c.enrollment, id, tokenSHA, leaf); err != nil {
		return nil, err
	}
	if err := validateTerminalConfigResult(result); err != nil {
		return nil, err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	generations := md.Get(TerminalConfigGenerationHeader)
	c.mu.Lock()
	lease := c.streams[id]
	c.mu.Unlock()
	if len(generations) != 1 || lease == nil || generations[0] != lease.generation ||
		lease.leafSHA != sha256.Sum256(leaf.Raw) || lease.tokenSHA != tokenSHA || !c.current(id, lease) {
		return nil, errTerminalConfigLease
	}
	var action capability.Action
	observation := result.GetTerminalConfig().GetObservation()
	switch {
	case observation.GetFile() != nil, len(result.GetTerminalConfig().GetBackupSha256()) != 0:
		action = capability.ActionConfigBusinessFile
	case observation.GetParameters() != nil, result.GetTerminalConfig().GetPhase() == v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED:
		action = capability.ActionConfigRuntime
	}
	if _, err := c.capableDevice(ctx, id, action); err != nil {
		return nil, err
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(result)
	if err != nil {
		return nil, errTerminalConfigEnvelope
	}
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	endOnReplace := context.AfterFunc(lease.ctx, cancel)
	defer endOnReplace()
	digest := sha256.Sum256(encoded)
	err = c.withAuthority(short, func(held context.Context) error {
		if _, err := c.authorizeLease(held, id, lease, action); err != nil {
			return err
		}
		if handled, readErr := c.reportRead(held, lease, result, digest); handled {
			return readErr
		}
		if c.backend != nil {
			return c.backend.RecordTerminalConfigReceipt(held, id, lease.generation, result, digest)
		}
		return errTerminalConfigDisabled
	})
	if !c.current(id, lease) {
		return nil, errTerminalConfigLease
	}
	if err != nil {
		return nil, terminalConfigBackendError(short, err)
	}
	return &v1.CommandResultResponse{Accepted: true}, nil
}

func terminalConfigBackendError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return status.FromContextError(ctxErr).Err()
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	case status.Code(err) == codes.Canceled, status.Code(err) == codes.DeadlineExceeded:
		return err
	case errors.Is(err, store.ErrTerminalConfigConflict), errors.Is(err, store.ErrTerminalConfigNotFound), status.Code(err) == codes.FailedPrecondition:
		return status.Error(codes.FailedPrecondition, "terminal config state conflict")
	case errors.Is(err, store.ErrTerminalConfigForbidden), status.Code(err) == codes.PermissionDenied:
		return status.Error(codes.PermissionDenied, "terminal config target mismatch")
	case errors.Is(err, store.ErrTerminalConfigInvalid), status.Code(err) == codes.InvalidArgument:
		return errTerminalConfigEnvelope
	case status.Code(err) == codes.Unauthenticated:
		return status.Error(codes.Unauthenticated, "device enrollment inactive or invalid")
	default:
		return status.Error(codes.Unavailable, "terminal config authority temporarily unavailable")
	}
}

func isTerminalConfigCommandType(commandType string) bool {
	return strings.EqualFold(strings.TrimSpace(commandType), TerminalConfigCommandType)
}

func isTerminalConfigCommand(command *v1.Command) bool {
	return command.GetTerminalConfig() != nil || isTerminalConfigCommandType(command.GetCommandType())
}

func terminalConfigCommandBinding(command *v1.TerminalConfigCommand) *v1.ConfigBinding {
	switch {
	case command.GetInspect() != nil:
		return command.GetInspect().GetBinding()
	case command.GetFileApply() != nil:
		return command.GetFileApply().GetBinding()
	default:
		return command.GetFileRollback().GetBinding()
	}
}

func validateTerminalConfigCommand(command *v1.Command, id string, action capability.Action, now time.Time) error {
	change := command.GetTerminalConfig()
	if change == nil || change.GetVersion() != TerminalConfigVersion || command.GetDeviceId() != id ||
		command.GetCommandType() != TerminalConfigCommandType || command.GetPayloadJson() != "" || command.GetTerminalFile() != nil || command.GetOta() != nil ||
		!validTerminalFileUUID(command.GetCommandId()) || !validTerminalFileUUID(change.GetTaskId()) ||
		!validTerminalFileUUID(change.GetAttemptId()) || !now.Before(time.UnixMilli(change.GetDeadlineUnixMs())) ||
		proto.Size(command) > TerminalConfigMaxFrame || terminalFileUnknownFields(command.ProtoReflect()) {
		return errTerminalConfigEnvelope
	}
	switch {
	case change.GetInspect() != nil:
		inspect := change.GetInspect()
		if action == capability.ActionConfigRuntime && terminalConfigParameterKeys(inspect.GetParameters().GetKeys()) ||
			action == capability.ActionConfigBusinessFile && validTerminalConfigBinding(inspect.GetBinding(), false) {
			return nil
		}
	case change.GetRuntimeApply() != nil:
		apply := change.GetRuntimeApply()
		if action == capability.ActionConfigRuntime && validTerminalConfigRuntime(apply) {
			return nil
		}
	case change.GetFileApply() != nil:
		file := change.GetFileApply()
		if action != capability.ActionConfigBusinessFile || !validTerminalConfigBinding(file.GetBinding(), true) ||
			!terminalConfigDigest(file.GetExpectedCurrentSha256()) || !terminalConfigDigest(file.GetTargetSha256()) {
			break
		}
		if len(file.GetContent()) > TerminalConfigMaxContent {
			return status.Error(codes.ResourceExhausted, "terminal config content exceeds 256 KiB")
		}
		target := sha256.Sum256(file.GetContent())
		if bytes.Equal(target[:], file.GetTargetSha256()) {
			return nil
		}
	case change.GetFileRollback() != nil:
		rollback := change.GetFileRollback()
		if action == capability.ActionConfigBusinessFile && validTerminalConfigBinding(rollback.GetBinding(), true) &&
			validTerminalFileUUID(rollback.GetOriginalCommandId()) && rollback.GetOriginalCommandId() != command.GetCommandId() &&
			terminalConfigDigest(rollback.GetBackupSha256()) && terminalConfigDigest(rollback.GetExpectedCurrentSha256()) &&
			bytes.Equal(rollback.GetTargetSha256(), rollback.GetBackupSha256()) {
			return nil
		}
	case change.GetReconcile() != nil:
		reconcile := change.GetReconcile()
		if (action == capability.ActionConfigBusinessFile || action == capability.ActionConfigRuntime) &&
			validTerminalFileUUID(reconcile.GetOriginalCommandId()) && reconcile.GetOriginalCommandId() != command.GetCommandId() &&
			validTerminalFileUUID(reconcile.GetOriginalAttemptId()) {
			return nil
		}
	}
	return errTerminalConfigEnvelope
}

func terminalConfigDigest(value []byte) bool { return len(value) == sha256.Size }

func terminalConfigParameterKeys(keys []string) bool {
	if len(keys) == 0 || len(keys) > 2 {
		return false
	}
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		if key != "agent_log_level" && key != "heartbeat_interval_sec" || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func terminalConfigParameterDigest(values []*v1.ParameterPatch, missingAllowed bool) ([]byte, bool) {
	if len(values) == 0 || len(values) > 2 {
		return nil, false
	}
	keys := make([]string, 0, len(values))
	for _, value := range values {
		keys = append(keys, value.GetKey())
		if value == nil || !validTerminalFileRevision(value.GetDefinitionRevision()) {
			return nil, false
		}
		if missingAllowed && value.GetValue() == nil {
			continue
		}
		switch value.GetKey() {
		case "agent_log_level":
			text, ok := value.GetValue().(*v1.ParameterPatch_Text)
			if !ok || !oneOfConsoleTabs(text.Text, "debug", "info", "warn", "error") {
				return nil, false
			}
		case "heartbeat_interval_sec":
			number, ok := value.GetValue().(*v1.ParameterPatch_Number)
			if !ok || number.Number < 10 || number.Number > 600 || number.Number != float64(int64(number.Number)) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	if !terminalConfigParameterKeys(keys) {
		return nil, false
	}
	digest, err := terminalConfigProjectionSHA256(values)
	return digest, err == nil
}

func validTerminalConfigRuntime(apply *v1.RuntimeApply) bool {
	if (apply.GetTemplateId() == "" && apply.GetTemplateRevision() != 0) ||
		(apply.GetTemplateId() != "" && (!validTerminalFileUUID(apply.GetTemplateId()) || !validTerminalFileRevision(apply.GetTemplateRevision()))) ||
		!terminalConfigDigest(apply.GetExpectedProjectionSha256()) || !terminalConfigDigest(apply.GetTargetProjectionSha256()) {
		return false
	}
	digest, valid := terminalConfigParameterDigest(apply.GetValues(), false)
	return valid && bytes.Equal(digest, apply.GetTargetProjectionSha256())
}

func validTerminalConfigBinding(binding *v1.ConfigBinding, needsAction bool) bool {
	if binding == nil || !validTerminalFileUUID(binding.GetProfileId()) || !validTerminalFileRevision(binding.GetProfileRevision()) ||
		!capability.TerminalConfigBusinessPlatform(binding.GetPlatform()) ||
		string(capability.NormalizePlatform(binding.GetPlatform())) != binding.GetPlatform() ||
		!store.ValidTerminalConfigPolicyTarget(binding.GetPlatform(), binding.GetRoot(), binding.GetRelativePath(), binding.GetServiceId()) {
		return false
	}
	switch binding.GetAction() {
	case v1.ConfigApplyAction_CONFIG_APPLY_ACTION_UNSPECIFIED:
		return !needsAction
	case v1.ConfigApplyAction_CONFIG_APPLY_ACTION_HOT_RELOAD, v1.ConfigApplyAction_CONFIG_APPLY_ACTION_SERVICE_RESTART:
		return binding.GetServiceId() != ""
	case v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED:
		return binding.GetServiceId() == ""
	default:
		return false
	}
}

func validateTerminalConfigResult(result *v1.CommandResult) error {
	receipt := result.GetTerminalConfig()
	if receipt == nil || result.GetTerminalFile() != nil || result.GetOta() != nil || !validTerminalFileUUID(result.GetCommandId()) ||
		result.GetMessage() != "" || result.GetStatus() != "" || result.GetExecutedAt() < 0 ||
		receipt.GetVersion() != TerminalConfigVersion || !validTerminalFileRevision(receipt.GetSeq()) ||
		!validTerminalFileUUID(receipt.GetTaskId()) || !validTerminalFileUUID(receipt.GetAttemptId()) ||
		proto.Size(result) > TerminalConfigMaxFrame || terminalFileUnknownFields(result.ProtoReflect()) {
		return errTerminalConfigEnvelope
	}
	for _, digest := range [][]byte{receipt.GetBackupSha256(), receipt.GetTargetSha256(), receipt.GetObservedSha256()} {
		if len(digest) != 0 && !terminalConfigDigest(digest) {
			return errTerminalConfigEnvelope
		}
	}
	phase := receipt.GetPhase()
	if _, known := v1.TerminalConfigPhase_name[int32(phase)]; !known || phase == v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_UNSPECIFIED {
		return errTerminalConfigEnvelope
	}
	if _, known := v1.TerminalConfigError_name[int32(receipt.GetErrorCode())]; !known {
		return errTerminalConfigEnvelope
	}
	switch phase {
	case v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_BACKED_UP,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_REPLACED,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_RELOADED,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_RELOAD_FAILED,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_RESTORED,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_ROLLED_BACK,
		v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_RESTORED_RELOAD_FAILED:
		if len(receipt.GetBackupSha256()) == 0 || len(receipt.GetTargetSha256()) == 0 {
			return errTerminalConfigEnvelope
		}
	case v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_NO_CHANGE, v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED:
		if len(receipt.GetBackupSha256()) != 0 || len(receipt.GetTargetSha256()) == 0 ||
			!bytes.Equal(receipt.GetTargetSha256(), receipt.GetObservedSha256()) {
			return errTerminalConfigEnvelope
		}
	case v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED:
		if receipt.GetObservation() == nil {
			return errTerminalConfigEnvelope
		}
	}
	observation := receipt.GetObservation()
	if observation == nil {
		return nil
	}
	if p := observation.GetParameters(); p != nil {
		digest, valid := terminalConfigParameterDigest(p.GetValues(), true)
		if valid && bytes.Equal(digest, p.GetProjectionSha256()) {
			return nil
		}
	}
	if file := observation.GetFile(); file != nil && validTerminalConfigFileObservation(file) {
		return nil
	}
	return errTerminalConfigEnvelope
}

func validTerminalConfigFileObservation(file *v1.ConfigFileObservation) bool {
	switch file.GetState() {
	case v1.ConfigFileState_CONFIG_FILE_STATE_AVAILABLE:
		return file.GetExists() && file.GetSizeBytes() <= TerminalConfigMaxContent && terminalConfigDigest(file.GetSha256())
	case v1.ConfigFileState_CONFIG_FILE_STATE_ABSENT:
		return !file.GetExists() && file.GetSizeBytes() == 0 && len(file.GetSha256()) == 0
	case v1.ConfigFileState_CONFIG_FILE_STATE_UNKNOWN, v1.ConfigFileState_CONFIG_FILE_STATE_DENIED, v1.ConfigFileState_CONFIG_FILE_STATE_INVALID:
		return file.GetSizeBytes() == 0 && len(file.GetSha256()) == 0
	default:
		return false
	}
}
