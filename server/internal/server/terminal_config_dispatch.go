package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	terminalConfigReadPerDevice     = 4
	terminalConfigReadTotal         = 128
	terminalConfigReadTimeout       = 7 * time.Second
	terminalConfigSendTimeout       = 4 * time.Second
	terminalConfigReconcileInterval = 30 * time.Second
	terminalConfigMaxWireLifetime   = 5 * time.Minute
)

type terminalConfigLease struct {
	terminalFileLease
	reads           chan *terminalConfigRead
	readCount       int                           // guarded by carrier.mu
	configClaimRead <-chan configClaimObservation // owned by the Watch goroutine
	configClaimLast configClaimObservation
}

type terminalConfigRead struct {
	ctx       context.Context
	lease     *terminalConfigLease
	command   *v1.Command
	action    capability.Action
	authorize func(context.Context) error
	commit    func(context.Context, *v1.TerminalConfigReceipt, [32]byte) error
	sent      bool // guarded by carrier.mu
	result    chan terminalConfigReadResult

	mu       sync.Mutex
	answered bool
	digest   [32]byte
}

type terminalConfigReadResult struct {
	receipt *v1.TerminalConfigReceipt
	err     error
}

func (c *TerminalConfigCarrier) currentLease(deviceID string) *terminalConfigLease {
	c.mu.Lock()
	defer c.mu.Unlock()
	lease := c.streams[deviceID]
	if c.closed || lease == nil || lease.ctx.Err() != nil {
		return nil
	}
	return lease
}

func (c *TerminalConfigCarrier) Available() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

func (c *TerminalConfigCarrier) Preflight(ctx context.Context, deviceID string, action capability.Action) error {
	if c == nil {
		return errTerminalConfigDisabled
	}
	lease := c.currentLease(deviceID)
	if lease == nil {
		return errTerminalConfigLease
	}
	_, err := c.authorizeLease(ctx, deviceID, lease, action)
	return err
}

// Inspect sends one bounded read-only challenge on the current lease. The
// caller's authorization is rechecked immediately before transport publication.
// Neither the command IDs nor its observation create a durable write attempt.
func (c *TerminalConfigCarrier) Inspect(ctx context.Context, deviceID string, action capability.Action,
	inspect *v1.ConfigInspect, authorize func(context.Context) error) (*v1.TerminalConfigReceipt, error) {
	if c == nil || c.recovery || authorize == nil {
		return nil, errTerminalConfigDisabled
	}
	if inspect == nil || (action != capability.ActionConfigRuntime && action != capability.ActionConfigBusinessFile) {
		return nil, errTerminalConfigEnvelope
	}
	lease := c.currentLease(deviceID)
	if lease == nil {
		return nil, errTerminalConfigLease
	}
	short, cancel := context.WithTimeout(ctx, terminalConfigReadTimeout)
	defer cancel()
	stop := context.AfterFunc(lease.ctx, cancel)
	defer stop()
	deadline, _ := short.Deadline()
	cmd := configCommandEnvelope(deviceID, uuid.NewString(), uuid.NewString(), uuid.NewString(), deadline)
	cmd.GetTerminalConfig().Operation = &v1.TerminalConfigCommand_Inspect{Inspect: proto.CloneOf(inspect)}
	if err := validateTerminalConfigCommand(cmd, deviceID, action, time.Now()); err != nil {
		return nil, err
	}
	read := &terminalConfigRead{
		ctx: short, lease: lease, command: cmd, action: action, authorize: authorize,
		result: make(chan terminalConfigReadResult, 1),
	}
	if err := c.registerRead(read); err != nil {
		return nil, err
	}
	defer c.removeRead(read)
	select {
	case lease.reads <- read:
	case <-short.Done():
		return nil, short.Err()
	}
	select {
	case result := <-read.result:
		return result.receipt, result.err
	case <-short.Done():
		return nil, short.Err()
	}
}

func configCommandEnvelope(deviceID, commandID, taskID, attemptID string, deadline time.Time) *v1.Command {
	now := time.Now()
	ends := now.Add(terminalConfigMaxWireLifetime)
	if deadline.Before(ends) {
		ends = deadline
	}
	return &v1.Command{DeviceId: deviceID, CommandId: commandID, CommandType: TerminalConfigCommandType,
		IssuedAt: now.UnixMilli(), TerminalConfig: &v1.TerminalConfigCommand{
			Version: TerminalConfigVersion, TaskId: taskID, AttemptId: attemptID, DeadlineUnixMs: ends.UnixMilli(),
		}}
}

func (c *TerminalConfigCarrier) registerRead(read *terminalConfigRead) error {
	id, key := read.command.GetDeviceId(), read.command.GetCommandId()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.streams[id] != read.lease || read.lease.ctx.Err() != nil {
		return errTerminalConfigLease
	}
	if len(c.reads) >= terminalConfigReadTotal || read.lease.readCount >= terminalConfigReadPerDevice || c.reads[key] != nil {
		return status.Error(codes.ResourceExhausted, "terminal config observation capacity reached")
	}
	c.reads[key] = read
	read.lease.readCount++
	return nil
}

func (c *TerminalConfigCarrier) removeRead(read *terminalConfigRead) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := read.command.GetCommandId()
	if c.reads[key] == read {
		delete(c.reads, key)
		read.lease.readCount--
	}
}

func (c *TerminalConfigCarrier) sendRead(stream grpc.ServerStreamingServer[v1.Command], read *terminalConfigRead) error {
	if read.ctx.Err() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(read.ctx, terminalConfigSendTimeout)
	defer cancel()
	id := read.command.GetDeviceId()
	attempted := false
	err := c.withAuthority(ctx, func(held context.Context) error {
		dev, err := c.authorizeLease(held, id, read.lease, read.action)
		if err != nil {
			return err
		}
		if err = validateTerminalConfigCommand(read.command, id, read.action, time.Now()); err != nil {
			return err
		}
		if binding := terminalConfigCommandBinding(read.command.GetTerminalConfig()); binding != nil &&
			capability.NormalizePlatform(dev.Platform) != capability.Platform(binding.GetPlatform()) {
			return status.Error(codes.PermissionDenied, "terminal config platform mismatch")
		}
		if read.authorize != nil {
			if err = read.authorize(held); err != nil {
				return err
			}
		}
		c.mu.Lock()
		read.sent = held.Err() == nil && !c.closed && c.streams[id] == read.lease && c.reads[read.command.GetCommandId()] == read
		attempted = read.sent
		c.mu.Unlock()
		if !attempted {
			return errTerminalConfigLease
		}
		return c.sendFrame(held, stream, id, read.lease, read.command, read.action)
	})
	if err != nil {
		select {
		case read.result <- terminalConfigReadResult{err: err}:
		default:
		}
		if attempted { // End the stream to release a potentially blocked writer.
			return err
		}
	}
	return nil
}

func (c *TerminalConfigCarrier) reportRead(ctx context.Context, lease *terminalConfigLease, result *v1.CommandResult, digest [32]byte) (bool, error) {
	c.mu.Lock()
	read := c.reads[result.GetCommandId()]
	ready := read != nil && read.sent && read.lease == lease && read.ctx.Err() == nil
	c.mu.Unlock()
	if read == nil {
		return false, nil
	}
	if !ready {
		return true, errTerminalConfigLease
	}
	command, receipt := read.command.GetTerminalConfig(), result.GetTerminalConfig()
	if result.GetDeviceId() != read.command.GetDeviceId() || receipt.GetTaskId() != command.GetTaskId() ||
		receipt.GetAttemptId() != command.GetAttemptId() || receipt.GetSeq() != 1 {
		return true, errTerminalConfigEnvelope
	}
	if inspect := command.GetInspect(); inspect != nil && !configInspectReceiptMatches(inspect, receipt) {
		return true, errTerminalConfigEnvelope
	}
	read.mu.Lock()
	defer read.mu.Unlock()
	if read.answered {
		if read.digest != digest {
			return true, status.Error(codes.FailedPrecondition, "terminal config observation conflict")
		}
		return true, nil
	}
	if err := read.ctx.Err(); err != nil {
		return true, err
	}
	if _, err := c.authorizeLease(ctx, result.GetDeviceId(), lease, read.action); err != nil {
		return true, err
	}
	if read.commit != nil {
		if err := read.commit(ctx, receipt, digest); err != nil {
			return true, err
		}
	}
	read.answered, read.digest = true, digest
	select {
	case read.result <- terminalConfigReadResult{receipt: proto.CloneOf(receipt)}:
	default:
	}
	return true, nil
}

func configInspectReceiptMatches(inspect *v1.ConfigInspect, receipt *v1.TerminalConfigReceipt) bool {
	obs := receipt.GetObservation()
	if receipt.GetPhase() != v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED {
		return obs == nil && (receipt.GetPhase() == v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_FAILED_BEFORE_WRITE ||
			receipt.GetPhase() == v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_UNKNOWN)
	}
	if len(receipt.GetBackupSha256()) != 0 || len(receipt.GetTargetSha256()) != 0 {
		return false
	}
	if inspect.GetBinding() != nil {
		file := obs.GetFile()
		return file != nil && bytes.Equal(file.GetSha256(), receipt.GetObservedSha256())
	}
	if len(receipt.GetObservedSha256()) != 0 {
		return false
	}
	want := append([]string(nil), inspect.GetParameters().GetKeys()...)
	values := obs.GetParameters().GetValues()
	if len(values) != len(want) {
		return false
	}
	got := make([]string, 0, len(values))
	for _, value := range values {
		got = append(got, value.GetKey())
	}
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(want, got)
}

type terminalConfigDispatchStore interface {
	store.ScopeAuthority
	ReserveTerminalConfigAttempt(context.Context, string, string, bool, store.TerminalConfigDispatchValidation) (*store.TerminalConfigDispatch, error)
	FinishTerminalConfigAttempt(context.Context, string, string, string, string) error
	RecordTerminalConfigAttemptReceipt(context.Context, string, string, *v1.CommandResult, [32]byte) error
	NextTerminalConfigReconcile(context.Context, string) (*store.TerminalConfigDispatch, error)
	RecordTerminalConfigReconcile(context.Context, string, store.TerminalConfigDispatch, *v1.TerminalConfigReceipt, [32]byte) error
}

type pgTerminalConfigBackend struct {
	store      terminalConfigDispatchStore
	server     *Server
	allowApply bool
}

func (srv *Server) NewManagedTerminalConfigCarrier(enableNew bool) (*TerminalConfigCarrier, error) {
	st, ok := srv.store.(terminalConfigDispatchStore)
	if !ok {
		return nil, errors.New("terminal config requires PostgreSQL dispatch authority")
	}
	backend := &pgTerminalConfigBackend{store: st, server: srv, allowApply: enableNew}
	return NewTerminalConfigCarrier(TerminalConfigCarrierConfig{
		Enrollment: srv.store, Backend: backend, Authority: st, RecoveryOnly: !enableNew,
	})
}

func (b *pgTerminalConfigBackend) ReserveTerminalConfigCommand(ctx context.Context, deviceID, generation string) (*v1.Command, capability.Action, error) {
	var command *v1.Command
	var action capability.Action
	reserved, err := b.store.ReserveTerminalConfigAttempt(ctx, deviceID, generation, b.allowApply,
		func(ctx context.Context, _ *sql.Tx, row store.TerminalConfigDispatch) error {
			// The reservation transaction has already rechecked the rollback
			// session, target and binding. Only apply needs to rehash a server file.
			if row.Attempt.Op == "apply" {
				if err := b.server.authorizeTerminalConfigApply(ctx, row); err != nil {
					return err
				}
			}
			var materializeErr error
			command, action, materializeErr = b.command(ctx, row)
			return materializeErr
		})
	if err != nil || reserved == nil {
		return nil, "", err
	}
	if command == nil || command.GetCommandId() != reserved.Attempt.CommandID {
		return nil, "", store.ErrTerminalConfigConflict
	}
	return command, action, nil
}

func (b *pgTerminalConfigBackend) command(ctx context.Context, row store.TerminalConfigDispatch) (*v1.Command, capability.Action, error) {
	a, target, spec := row.Attempt, row.Target, row.Task.Spec
	command := configCommandEnvelope(a.DeviceID, a.CommandID, a.TaskID, a.ID, a.DeadlineAt)
	change := command.GetTerminalConfig()
	var action capability.Action
	switch {
	case row.Task.Kind == store.TerminalConfigRuntimeKind && a.Op == "apply":
		action = capability.ActionConfigRuntime
		values := make([]*v1.ParameterPatch, 0, len(target.Spec.Parameters))
		for _, value := range target.Spec.Parameters {
			values = append(values, value.Wire())
		}
		change.Operation = &v1.TerminalConfigCommand_RuntimeApply{RuntimeApply: &v1.RuntimeApply{
			TemplateId: spec.TemplateID, TemplateRevision: spec.TemplateRevision, Values: values,
			ExpectedProjectionSha256: target.BaselineSHA256, TargetProjectionSha256: target.TargetSHA256,
		}}
	case row.Task.Kind == store.TerminalConfigBusinessKind:
		action = capability.ActionConfigBusinessFile
		if spec.Binding == nil {
			return nil, "", store.ErrTerminalConfigConflict
		}
		binding := configWireBinding(spec.Binding)
		switch a.Op {
		case "apply":
			file, err := b.configFile(ctx, spec.ArtifactID)
			if err != nil {
				return nil, "", err
			}
			content, err := readConfigArtifact(file, binding.GetRelativePath())
			if err != nil {
				return nil, "", store.ErrTerminalConfigConflict
			}
			digest := sha256.Sum256(content)
			if !bytes.Equal(digest[:], spec.ArtifactSHA256) || !bytes.Equal(digest[:], target.TargetSHA256) {
				return nil, "", store.ErrTerminalConfigConflict
			}
			change.Operation = &v1.TerminalConfigCommand_FileApply{FileApply: &v1.FileApply{
				Binding: binding, Content: content, ExpectedCurrentSha256: target.BaselineSHA256, TargetSha256: digest[:],
			}}
		case "rollback":
			change.Operation = &v1.TerminalConfigCommand_FileRollback{FileRollback: &v1.FileRollback{
				Binding: binding, OriginalCommandId: a.OriginalCommandID, BackupSha256: target.BackupSHA256,
				ExpectedCurrentSha256: target.TargetSHA256, TargetSha256: target.BackupSHA256,
			}}
		}
	}
	if err := validateTerminalConfigCommand(command, a.DeviceID, action, time.Now()); err != nil {
		return nil, "", store.ErrTerminalConfigConflict
	}
	return command, action, nil
}

func (b *pgTerminalConfigBackend) configFile(ctx context.Context, id string) (*store.File, error) {
	st, ok := b.server.store.(interface {
		GetFileByIDContext(context.Context, string) (*store.File, error)
	})
	if !ok {
		return nil, store.ErrTerminalConfigForbidden
	}
	file, err := st.GetFileByIDContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (file == nil || file.Purpose != store.FilePurposeBusinessConfig || file.SetupOnly)) {
		return nil, store.ErrTerminalConfigForbidden
	}
	return file, err
}

func (b *pgTerminalConfigBackend) FinishTerminalConfigDelivery(ctx context.Context, deviceID, generation, commandID string, outcome TerminalConfigDeliveryState) error {
	return b.store.FinishTerminalConfigAttempt(ctx, deviceID, generation, commandID, string(outcome))
}

func (b *pgTerminalConfigBackend) RecordTerminalConfigReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error {
	return b.store.RecordTerminalConfigAttemptReceipt(ctx, deviceID, generation, result, digest)
}

func (c *TerminalConfigCarrier) reconcile(stream grpc.ServerStreamingServer[v1.Command], id string, lease *terminalConfigLease) error {
	backend, ok := c.backend.(*pgTerminalConfigBackend)
	if !ok {
		return nil
	}
	short, stop := context.WithTimeout(lease.ctx, terminalFileIOTimeout)
	defer stop()
	row, err := backend.store.NextTerminalConfigReconcile(short, id)
	if err != nil {
		if errors.Is(err, store.ErrTerminalConfigNotFound) {
			return nil
		}
		return terminalConfigBackendError(short, err)
	}
	if row == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(lease.ctx, terminalConfigReadTimeout)
	deadline, _ := ctx.Deadline()
	cmd := configCommandEnvelope(id, uuid.NewString(), row.Task.ID, uuid.NewString(), deadline)
	cmd.GetTerminalConfig().Operation = &v1.TerminalConfigCommand_Reconcile{Reconcile: &v1.ConfigReconcile{
		OriginalCommandId: row.Attempt.CommandID, OriginalAttemptId: row.Attempt.ID,
	}}
	action := capability.ActionConfigRuntime
	if row.Task.Kind == store.TerminalConfigBusinessKind {
		action = capability.ActionConfigBusinessFile
	}
	read := &terminalConfigRead{ctx: ctx, lease: lease, command: cmd, action: action, result: make(chan terminalConfigReadResult, 1),
		commit: func(ctx context.Context, receipt *v1.TerminalConfigReceipt, digest [32]byte) error {
			return backend.store.RecordTerminalConfigReconcile(ctx, id, *row, receipt, digest)
		}}
	if err := c.registerRead(read); err != nil {
		cancel()
		return nil
	}
	context.AfterFunc(ctx, func() { c.removeRead(read) })
	if err := c.sendRead(stream, read); err != nil {
		cancel()
		return err
	}
	return nil
}
