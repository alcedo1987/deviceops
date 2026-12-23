package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type terminalConfigManagement struct {
	db        *store.PGStore
	carrier   *TerminalConfigCarrier
	enableNew bool
}

func (srv *Server) BindTerminalConfigManagement(carrier *TerminalConfigCarrier, enableNew bool) {
	db, ok := srv.store.(*store.PGStore)
	if ok {
		srv.terminalConfig = &terminalConfigManagement{db: db, carrier: carrier, enableNew: enableNew}
	}
}

func (m *terminalConfigManagement) canStart() bool {
	return m != nil && m.enableNew && m.carrier.Available()
}

func (m *terminalConfigManagement) readCapabilities(ctx context.Context, p principal) (canWrite, allowPreviews bool, err error) {
	if p.explicit == nil {
		return p.canWrite(), p.canWrite() && m.canStart(), nil
	}
	actions, err := m.db.ReadRBACNodeProjections(ctx, p.id, "config.preview", "config.confirm", "config.rollback")
	if err != nil {
		return false, false, err
	}
	preview := actions["config.preview"].Allowed()
	return preview || actions["config.confirm"].Allowed() || actions["config.rollback"].Allowed(), preview && m.canStart(), nil
}

func (srv *Server) registerTerminalConfigManagement(mux *http.ServeMux) {
	// The namespace guard has already parsed the exact shape and method.
	// A single subtree matches preview and task subresources without overlap.
	mux.HandleFunc(terminalConfigPath, srv.handleTerminalConfig)
	mux.HandleFunc(terminalConfigPath+"/", srv.handleTerminalConfig)
}

func configActor(r *http.Request) store.TerminalConfigActor {
	if u := UserFromContext(r); u != nil {
		return store.TerminalConfigActor{UserID: u.ID, SessionDigest: decodeConfigSHA(credentialDigest(r))}
	}
	return store.TerminalConfigActor{}
}

func configListQuery(r *http.Request, list bool) (store.TerminalConfigListQuery, bool) {
	q := store.TerminalConfigListQuery{Page: 1, PageSize: 20}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return q, false
	}
	for key, items := range values {
		if len(items) != 1 {
			return q, false
		}
		raw := items[0]
		switch key {
		case "page", "page_size":
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 10000 || strconv.Itoa(n) != raw || key == "page_size" && n != 10 && n != 20 && n != 50 {
				return q, false
			}
			if key == "page" {
				q.Page = n
			} else {
				q.PageSize = n
			}
		case "kind":
			if !list || !oneOfConsoleTabs(raw, configKindRuntime, configKindBusiness) {
				return q, false
			}
			q.Kind = raw
		case "state":
			if !list || len(raw) == 0 || len(raw) > 32 || strings.ContainsFunc(raw, func(r rune) bool {
				return r != '_' && (r < 'A' || r > 'Z')
			}) {
				return q, false
			}
			q.State = raw
		default:
			return q, false
		}
	}
	return q, true
}

func (srv *Server) handleTerminalConfig(w http.ResponseWriter, r *http.Request) {
	input, ok := r.Context().Value(terminalConfigHTTPKey{}).(terminalConfigHTTP)
	actor := configActor(r)
	if !ok || actor.UserID == "" || input.credential != credentialDigest(r) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用控制台人工登录会话")
		return
	}
	m := srv.terminalConfig
	if m == nil {
		writeConfigError(w, errConfigUnavailable)
		return
	}
	taskID, deviceID, previewID := input.taskID, input.deviceID, input.previewID
	p := principalFromRequest(r)
	ctx := r.Context()
	switch {
	case r.URL.Path == terminalConfigPath+"/options":
		srv.handleConfigOptions(w, r)
	case r.URL.Path == terminalConfigPath+"/previews":
		srv.handleConfigCreatePreview(w, r, input.body)
	case previewID != "":
		if r.URL.RawQuery != "" {
			writeConfigError(w, errConfigRequest)
			return
		}
		preview, err := m.db.GetTerminalConfigPreview(ctx, actor, previewID)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, srv.configPreviewView(ctx, actor, p, preview))
	case r.Method == http.MethodPost && deviceID != "":
		srv.handleConfigRollback(w, r, input.body, taskID, deviceID)
	case r.Method == http.MethodPost:
		srv.handleConfigConfirm(w, r, input.body)
	case taskID == "":
		q, valid := configListQuery(r, true)
		if !valid {
			writeConfigError(w, errConfigRequest)
			return
		}
		page, err := m.db.ListTerminalConfigTasks(ctx, actor, q)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		canWrite, allowPreviews, err := m.readCapabilities(ctx, p)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		items := make([]map[string]any, 0, len(page.Items))
		for _, task := range page.Items {
			items = append(items, configTaskView(task, canWrite))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items": items, "page": q.Page, "page_size": q.PageSize, "total": page.Total,
			"can_write": canWrite, "allow_previews": allowPreviews,
		})
	case strings.HasSuffix(r.URL.Path, "/targets"):
		q, valid := configListQuery(r, false)
		if !valid {
			writeConfigError(w, errConfigRequest)
			return
		}
		page, err := m.db.ListTerminalConfigTargets(ctx, actor, taskID, q)
		// The store checks config.rollback and device.read on each target.
		writeConfigTargets(w, page, m.carrier.Available(), q, err)
	case strings.HasSuffix(r.URL.Path, "/audit"):
		q, valid := configListQuery(r, false)
		if !valid {
			writeConfigError(w, errConfigRequest)
			return
		}
		page, err := m.db.ListTerminalConfigAudit(ctx, actor, taskID, q)
		writeConfigAudit(w, page, q, err)
	default:
		if r.URL.RawQuery != "" {
			writeConfigError(w, errConfigRequest)
			return
		}
		task, err := m.db.GetTerminalConfigTask(ctx, actor, taskID)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		canWrite, _, err := m.readCapabilities(ctx, p)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, configTaskView(task, canWrite))
	}
}

func configTaskView(t store.TerminalConfigTask, canWrite bool) map[string]any {
	return map[string]any{
		"task_id": t.ID, "kind": t.Kind, "reason": t.Reason, "state": t.State, "created_at": t.CreatedAt,
		"counts": t.Counts, "total_targets": t.TotalTargets, "can_write": canWrite,
	}
}

func writeConfigError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errConfigSize):
		writeError(w, http.StatusRequestEntityTooLarge, "CONFIG_TOO_LARGE", "配置原件不能超过 256 KiB")
	case errors.Is(err, errConfigRequest), errors.Is(err, errConfigFormat), errors.Is(err, store.ErrTerminalConfigInvalid):
		writeError(w, http.StatusBadRequest, "CONFIG_INVALID", "配置请求或原件格式无效")
	case errors.Is(err, errConfigInvisible), errors.Is(err, errConfigArtifactHidden),
		errors.Is(err, sql.ErrNoRows), errors.Is(err, store.ErrTerminalConfigNotFound),
		errors.Is(err, store.ErrTerminalPolicyNotFound), errors.Is(err, store.ErrTerminalPolicyDeviceNotFound):
		writeError(w, http.StatusNotFound, "CONFIG_NOT_FOUND", "配置记录不存在")
	case errors.Is(err, store.ErrTerminalConfigForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前会话无配置操作权限")
	case errors.Is(err, errConfigChanged), errors.Is(err, errConfigDigest), errors.Is(err, store.ErrTerminalConfigConflict),
		status.Code(err) == codes.FailedPrecondition, status.Code(err) == codes.Aborted:
		writeError(w, http.StatusConflict, "CONFIG_CHANGED", "配置档案、基线或确认状态已变化")
	default:
		writeError(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "配置服务或设备载体暂不可用")
	}
}

type configConfirmInput struct {
	PreviewID   string `json:"preview_id"`
	PreviewSHA  string `json:"preview_sha256"`
	Idempotency string `json:"idempotency_key"`
	Reason      string `json:"reason"`
}

func (srv *Server) handleConfigConfirm(w http.ResponseWriter, r *http.Request, raw []byte) {
	m := srv.terminalConfig
	if !m.canStart() {
		writeConfigError(w, errConfigUnavailable)
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		writeConfigError(w, errConfigRequest)
		return
	}
	if _, hasProof := fields["preview_proof"]; hasProof {
		srv.handleConfigOperationProof(w, r, raw)
		return
	}
	var in configConfirmInput
	if !configJSON(raw, &in) || !validTerminalFileUUID(in.PreviewID) || decodeConfigSHA(in.PreviewSHA) == nil ||
		!validTerminalFileUUID(in.Idempotency) || !configReason(in.Reason) {
		writeConfigError(w, errConfigRequest)
		return
	}
	input := store.TerminalConfigConfirmInput{
		PreviewID: in.PreviewID, PreviewSHA256: decodeConfigSHA(in.PreviewSHA),
		IdempotencyKey: in.Idempotency, Reason: in.Reason,
		ValidateArtifact: func(file *store.File, targetPath string) error {
			_, err := readConfigArtifact(file, targetPath)
			return err
		},
	}
	preview, err := m.db.GetTerminalConfigPreview(r.Context(), configActor(r), in.PreviewID)
	if err != nil {
		writeConfigError(w, err)
		return
	}
	if preview.Spec.Kind == store.TerminalConfigBusinessKind {
		actor, ok := srv.operationBrowserActor(w, r)
		if !ok {
			return
		}
		if keys := r.Header.Values("Idempotency-Key"); len(keys) != 0 && (len(keys) != 1 || keys[0] != input.IdempotencyKey) {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		ctx, err := srv.withTerminalConfigReviewEvidence(r.Context(), actor, preview.ID, "")
		if err != nil {
			writeOperationError(w, err)
			return
		}
		out, err := m.db.SubmitTerminalConfigNativeGesture(ctx, actor, input)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		if out.State == "queued" || out.State == "in_progress" {
			if task, err := m.db.TerminalConfigTaskForReview(r.Context(), configActor(r), out.ID); err == nil {
				view := configTaskView(task, true)
				view["request_id"] = out.ID
				view["operation_state"] = out.State
				w.Header().Set("Location", operationRequestPath+"/"+out.ID)
				writeJSON(w, http.StatusAccepted, view)
				return
			}
		}
		writeOperationReceipt(w, out)
		return
	}
	task, err := m.db.ConfirmTerminalConfigPreview(r.Context(), configActor(r), input)
	if err != nil {
		if errors.Is(err, store.ErrOperationDenied) {
			writeOperationError(w, err)
		} else {
			writeConfigError(w, err)
		}
		return
	}
	writeJSON(w, http.StatusAccepted, configTaskView(task, true))
}

func (srv *Server) handleConfigOperationProof(w http.ResponseWriter, r *http.Request, raw []byte) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var body operationSubmitInput
	if !readOperationJSON(w, r, &body) {
		return
	}
	key, ok := operationIdempotencyKey(w, r, false)
	if !ok {
		return
	}
	p, ok := decodeOperationProof(actor, body.Proof)
	if !ok || hex.EncodeToString(p.CandidateSHA[:]) != body.PreviewSHA ||
		strconv.FormatInt(p.PolicyVersion, 10) != body.PolicyVersion || strconv.FormatInt(p.AuthzVersion, 10) != body.AuthzVersion {
		writeOperationError(w, store.ErrOperationConflict)
		return
	}
	alias := store.OperationInput{Verb: store.OperationConfigConfirm, ObjectID: p.Input.ObjectID}
	if body.Verb != "" || body.Kind != "" || body.ObjectID != "" || body.Source != "" || body.DraftID != "" ||
		body.ThreadID != "" || body.SourceOrdinal != 0 || len(body.DeviceIDs) != 0 || len(body.Input) != 0 ||
		!alias.MatchesProofInput(p.Input) {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	srv.submitOperationWithProof(w, r, actor, alias, p, key)
}

type configRollbackInput struct {
	RowVersion        configRevision `json:"row_version"`
	OriginalCommandID string         `json:"original_command_id"`
	BackupSHA         string         `json:"backup_sha256"`
	Idempotency       string         `json:"idempotency_key"`
	Reason            string         `json:"reason"`
}

func (srv *Server) handleConfigRollback(w http.ResponseWriter, r *http.Request, raw []byte, taskID, deviceID string) {
	m := srv.terminalConfig
	if !m.carrier.Available() {
		writeConfigError(w, errConfigUnavailable)
		return
	}
	var in configRollbackInput
	if !configJSON(raw, &in) || in.RowVersion == 0 || !validTerminalFileUUID(in.OriginalCommandID) ||
		decodeConfigSHA(in.BackupSHA) == nil || !validTerminalFileUUID(in.Idempotency) || !configReason(in.Reason) {
		writeConfigError(w, errConfigRequest)
		return
	}
	actor := configActor(r)
	_, err := m.db.QueueTerminalConfigRollback(r.Context(), actor, store.TerminalConfigRollbackInput{
		TaskID: taskID, DeviceID: deviceID, OriginalCommandID: in.OriginalCommandID, ExpectedVersion: uint64(in.RowVersion),
		BackupSHA256: decodeConfigSHA(in.BackupSHA), IdempotencyKey: in.Idempotency, Reason: in.Reason,
	})
	if err != nil {
		writeConfigError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": taskID, "device_id": deviceID})
}

type configDeviceFact struct {
	device *device.Device
	labels map[string]string
}

func (srv *Server) configDevice(ctx context.Context, p principal, id string) (configDeviceFact, error) {
	d, err := deviceCarrierGetDevice(ctx, srv.store, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && d == nil {
		return configDeviceFact{}, errConfigInvisible
	}
	if err != nil {
		return configDeviceFact{}, err
	}
	labels, err := srv.labelsForDeviceAuth(ctx, d)
	if err != nil {
		return configDeviceFact{}, err
	}
	allowed, err := srv.deviceAllowed(ctx, p, d)
	if err != nil {
		return configDeviceFact{}, err
	}
	if !allowed {
		return configDeviceFact{}, errConfigInvisible
	}
	if pg, ok := srv.store.(*store.PGStore); ok {
		inventory, err := pg.ReadScopedRBACAction(ctx, p.id, "device.read", []string{id})
		if err != nil {
			return configDeviceFact{}, err
		}
		if !inventory.Allowed {
			return configDeviceFact{}, errConfigInvisible
		}
	}
	set := make(map[string]string, len(labels))
	for _, label := range labels {
		set[label.Key] = label.Value
	}
	return configDeviceFact{device: d, labels: set}, nil
}

func configCanDevice(d *device.Device, action capability.Action) bool {
	result := capability.MustNewEvaluator(capability.DefaultMaxAge).Evaluate(action, deviceCapabilityFacts(d), time.Now())
	return result.Eligible && result.ManifestMode == capability.ManifestAuthoritative
}
