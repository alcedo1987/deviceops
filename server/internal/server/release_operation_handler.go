package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
)

func (srv *Server) handleReviewedReleasePlan(w http.ResponseWriter, r *http.Request, verb store.OperationVerb) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	taskID := r.PathValue("task_id")
	var in struct {
		ConfirmTaskName string          `json:"confirm_task_name,omitempty"`
		SkipCanary      bool            `json:"skip_canary,omitempty"`
		MaintenanceEnd  *time.Time      `json:"maintenance_end,omitempty"`
		Proof           json.RawMessage `json:"preview_proof,omitempty"`
		PreviewSHA      string          `json:"preview_sha256,omitempty"`
		PolicyVersion   string          `json:"expected_policy_version,omitempty"`
		AuthzVersion    string          `json:"expected_authz_version,omitempty"`
	}
	if r.Body != nil && r.Body != http.NoBody && !readOperationJSON(w, r, &in) {
		return
	}
	op := store.OperationInput{Verb: verb, ObjectID: taskID}
	if len(in.Proof) != 0 {
		if in.ConfirmTaskName != "" || in.SkipCanary || in.MaintenanceEnd != nil {
			writeReleaseOperationError(w, store.ErrOperationInvalid)
			return
		}
		srv.submitReleaseOperationProof(w, r, op, in.Proof, in.PreviewSHA, in.PolicyVersion, in.AuthzVersion)
		return
	}
	if in.PreviewSHA != "" || in.PolicyVersion != "" || in.AuthzVersion != "" {
		writeReleaseOperationError(w, store.ErrOperationInvalid)
		return
	}
	if in.ConfirmTaskName == "" {
		// The retained 4C start button sent no body. It can ask the server to
		// freeze the plan. The resulting work order still requires confirmation
		// or separate approval whenever configured for this plan.
		if task, err := srv.store.GetReleaseTask(taskID); err == nil && task.InstallArgs != "" {
			in.ConfirmTaskName = task.Name
		}
	}
	op.Input, _ = json.Marshal(store.ReleaseOperationInput{ConfirmTaskName: in.ConfirmTaskName, SkipCanary: in.SkipCanary, MaintenanceEnd: in.MaintenanceEnd})
	srv.submitNativeOperationIntent(w, r, actor, op)
}

func (srv *Server) handleReviewedReleasePush(w http.ResponseWriter, r *http.Request, pg *store.PGStore) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var in pushBatchRequest
	if r.Body != nil && r.Body != http.NoBody && !readOperationJSON(w, r, &in) {
		return
	}
	result, err := pg.PushReleaseOperationBatch(r.Context(), actor, r.PathValue("task_id"), store.ReleasePlanPush{
		BatchID: r.PathValue("batch_id"), ConfirmTaskName: in.ConfirmTaskName, SkipCanary: in.SkipCanary,
	})
	if err != nil {
		writeReleaseOperationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"batch_id": r.PathValue("batch_id"), "total_devices": result.Queued, "success_count": result.Queued,
		"fail_count": 0, "skipped_count": 0, "replayed": result.Replayed,
	})
}

func (srv *Server) handleReviewedReleaseAttendance(w http.ResponseWriter, r *http.Request) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var in struct {
		attendInstallRequest
		Proof         json.RawMessage `json:"preview_proof,omitempty"`
		PreviewSHA    string          `json:"preview_sha256,omitempty"`
		PolicyVersion string          `json:"expected_policy_version,omitempty"`
		AuthzVersion  string          `json:"expected_authz_version,omitempty"`
	}
	if !readOperationJSON(w, r, &in) {
		return
	}
	deviceID := r.PathValue("device_id")
	batchID := r.PathValue("batch_id")
	op := store.OperationInput{Verb: store.OperationReleaseAttend, ObjectID: r.PathValue("task_id"), DeviceIDs: []string{deviceID}}
	var revision *time.Time
	if json.Unmarshal(in.Revision, &revision) != nil || revision == nil || in.AttendedTimeoutSeconds != 0 && in.AttendedTimeoutSeconds != 3600 {
		writeReleaseOperationError(w, store.ErrOperationInvalid)
		return
	}
	normalizedRevision := revision.UTC()
	op.Input, _ = json.Marshal(store.ReleaseOperationInput{DeviceID: deviceID, BatchID: batchID, Revision: &normalizedRevision})
	if len(in.Proof) != 0 {
		srv.submitReleaseOperationProof(w, r, op, in.Proof, in.PreviewSHA, in.PolicyVersion, in.AuthzVersion)
		return
	}
	if in.PreviewSHA != "" || in.PolicyVersion != "" || in.AuthzVersion != "" {
		writeReleaseOperationError(w, store.ErrOperationInvalid)
		return
	}
	if srv.connMgr == nil || !srv.connMgr.IsDeviceOnline(deviceID) {
		writeError(w, http.StatusConflict, "DEVICE_OFFLINE", "设备未连接到指令流")
		return
	}
	srv.submitNativeOperationIntent(w, r, actor, op)
}

func (srv *Server) submitReleaseOperationProof(w http.ResponseWriter, r *http.Request, in store.OperationInput,
	proof json.RawMessage, sha, policy, authz string) {
	body, _ := json.Marshal(map[string]any{"preview_proof": proof, "preview_sha256": sha,
		"expected_policy_version": policy, "expected_authz_version": authz})
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	srv.submitNativeOperation(w, r, in)
}

func writeReleaseOperationError(w http.ResponseWriter, err error) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case errors.Is(err, store.ErrOperationInvalid):
		writeError(w, http.StatusBadRequest, "OPERATION_INVALID", "无效的发布操作")
	case errors.Is(err, store.ErrOperationDenied), errors.Is(err, store.ErrCommandAuthorityDenied):
		writeError(w, http.StatusForbidden, "OPERATION_FORBIDDEN", "没有执行发布操作的权限")
	case errors.Is(err, store.ErrOperationTarget):
		writeError(w, http.StatusNotFound, "OPERATION_NOT_FOUND", "发布操作不可用")
	case errors.Is(err, store.ErrOperationConflict), errors.Is(err, store.ErrReleaseAttendanceBusy),
		errors.Is(err, store.ErrReleaseAttendanceDeliveryUnknown), errors.Is(err, store.ErrOTADeviceBusy):
		writeError(w, http.StatusConflict, "OPERATION_CONFLICT", "发布计划或设备状态已变化，请刷新后重试")
	default:
		log.Printf("[Release] operation unavailable: %v", err)
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "发布操作暂不可验证")
	}
}

func (s *CommandGRPCServer) sendReleaseOperationAttendance(deviceID string, stream grpc.ServerStreamingServer[v1.Command]) error {
	pg, ok := s.store.(*store.PGStore)
	if !ok || strictCommandStream(stream) != nil || device.IsTaskLabDevice(deviceID) {
		return nil
	}
	ctx := stream.Context()
	delivery, err := pg.ClaimReleaseAttendanceForStream(ctx, deviceID, setupGRPCMetadata(ctx, deviceID))
	if errors.Is(err, store.ErrStrictEnrollmentInactive) {
		return err
	}
	if err != nil {
		log.Printf("[Release] stream attendance claim unavailable: %v", err)
	}
	if err != nil || delivery == nil {
		return nil
	}
	sendErr := stream.Send(commandFrame(delivery.Command))
	state, reason := store.ReleaseAttendanceAttending, ""
	if sendErr != nil {
		state, reason = store.ReleaseAttendanceDeliveryUnknown, "ATTEND_DELIVERY_UNKNOWN"
	}
	resultCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := pg.FinalizeReleaseAttendance(resultCtx, delivery.AttemptID, state, reason); err != nil {
		log.Printf("[Release] attendance outcome unavailable: %v", err)
	}
	return sendErr
}
