package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type recoveryJobs interface {
	List(context.Context, labrecovery.Scope, string) ([]labrecovery.Job, error)
	Get(context.Context, labrecovery.Scope, string) (labrecovery.Job, error)
	Approve(context.Context, labrecovery.Approval) (labrecovery.Job, error)
}

type recoveryPreviewNavKey struct{}

// WithRecoveryNavigation places explicitly enabled module capabilities in the request.
func (srv *Server) WithRecoveryNavigation(inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isReleaseReviewPath(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			sites := r.Header.Values("Sec-Fetch-Site")
			if !srv.releaseReviewEnabled() || r.Method != http.MethodGet || r.URL.RawPath != "" ||
				r.URL.Path != path.Clean(r.URL.Path) ||
				(len(sites) != 0 && (len(sites) != 1 || sites[0] != "same-origin")) ||
				(len(r.Header.Values("Origin")) != 0 && !sameOriginDashboardWrite(r)) {
				http.NotFound(w, r)
				return
			}
		}
		if isMultiEntryPath(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			formalPage := r.URL.Path == multiEntryPage && srv.businessJarvis().pg != nil
			if (!formalPage && !srv.multiEntryEnabled()) || r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) {
				http.NotFound(w, r)
				return
			}
		}
		if isShadowOncallPath(r.URL.Path) && !srv.shadowRequestAllowed(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		if casePath(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			if srv.recovery == nil || srv.cases == nil || r.Method != http.MethodGet || r.URL.RawPath != "" ||
				!(eventCasePath(r.URL.Path, browserCasesPrefix) || eventCasePath(r.URL.Path, intelligenceCasesPrefix)) {
				http.NotFound(w, r)
				return
			}
		}
		if isRecoveryPreviewPath(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			if !srv.consoleEnabled() || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				http.NotFound(w, r)
				return
			}
		}

		if srv.consoleEnabled() {
			r = r.WithContext(context.WithValue(r.Context(), recoveryPreviewNavKey{}, true))
		}
		if srv.unifiedDashboard {
			if isDashboardPath(r.URL.Path) {
				w.Header().Set("Cache-Control", "no-store")
			}
			r = r.WithContext(context.WithValue(r.Context(), unifiedDashboardKey{}, true))
			if srv.moleHTTP != nil {
				r = r.WithContext(context.WithValue(r.Context(), moleHTTPKey{}, srv.moleHTTP))
			}
			if srv.ota != nil && srv.ota.read {
				r = r.WithContext(context.WithValue(r.Context(), otaManagementKey{}, srv.ota))
			}
			if srv.rbacManagement {
				r = r.WithContext(context.WithValue(r.Context(), rbacManagementEnabledKey{}, true))
			}
		}
		inner.ServeHTTP(w, r)
	})
}

func isRecoveryRead(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	if p == "/api/v1/ops/recovery" || eventCasePath(p, browserCasesPrefix) {
		return true
	}
	id, ok := strings.CutPrefix(p, "/api/v1/ops/recovery/")
	return ok && labrecovery.ValidEvent(strings.TrimSuffix(id, "/proposal"))
}

var recoveryStates = []string{"PROPOSED", "APPROVED", "DISPATCHED", "HEALTHY", "HOLD", "EXPIRED"}

func (srv *Server) recoveryReadScope(w http.ResponseWriter, r *http.Request) (labrecovery.Scope, bool) {
	w.Header().Set("Cache-Control", "no-store")
	u := UserFromContext(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard 或打开有效分享链接")
		return labrecovery.Scope{}, false
	}
	if _, pg := srv.store.(*store.PGStore); pg && u.PrincipalKind == store.PrincipalHuman {
		scope, ok := requestNodeScope(r)
		if isShare(r) && u.ShareScope != nil {
			scope = store.RBACNodeProjection{Global: u.ShareScope.Global, Nodes: u.ShareScope.Nodes}
			ok = true
		}
		if !ok || !scope.Allowed() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号没有恢复范围授权")
			return labrecovery.Scope{}, false
		}
		var nodes json.RawMessage
		if len(scope.Nodes) != 0 {
			nodes, _ = json.Marshal(scope.Nodes)
		}
		return labrecovery.Scope{Unrestricted: scope.Global, DeviceNodes: nodes}, true
	}
	p := principalFromRequest(r)
	if !p.hasScope() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号没有恢复范围授权")
		return labrecovery.Scope{}, false
	}
	scope := labrecovery.Scope{Unrestricted: p.global}
	for _, grant := range p.labelGrants {
		scope.Grants = append(scope.Grants, labrecovery.LabelGrant{Key: grant.Key, Value: grant.Value})
	}
	return scope, true
}

func (srv *Server) recoveryList(w http.ResponseWriter, r *http.Request) ([]labrecovery.Job, string, bool) {
	scope, ok := srv.recoveryReadScope(w, r)
	if !ok {
		return nil, "", false
	}
	state := r.URL.Query().Get("state")
	if state != "" {
		valid := false
		for _, s := range recoveryStates {
			if state == s {
				valid = true
				break
			}
		}
		if !valid {
			writeError(w, http.StatusBadRequest, "BAD_STATE", "未知的恢复状态")
			return nil, "", false
		}
	}
	jobs, err := srv.recovery.List(r.Context(), scope, state)
	if err != nil {
		writeRecoveryError(w, err)
		return nil, "", false
	}
	return jobs, state, true
}

func (srv *Server) handleRecoveryDashboard(w http.ResponseWriter, r *http.Request) {
	focus := r.URL.Query().Get("event_id")
	version := r.URL.Query().Get("version")
	var jobs []labrecovery.Job
	var state string
	var stale bool
	if focus == "" && version == "" {
		var ok bool
		jobs, state, ok = srv.recoveryList(w, r)
		if !ok {
			return
		}
	} else {
		scope, ok := srv.recoveryReadScope(w, r)
		if !ok {
			return
		}
		if !labrecovery.ValidEvent(focus) || (version != "" && !labrecovery.ValidDigest(version)) {
			writeError(w, http.StatusBadRequest, "BAD_EVENT_LINK", "事件或提案版本无效")
			return
		}
		job, err := srv.recovery.Get(r.Context(), scope, focus)
		if err != nil {
			writeRecoveryError(w, err)
			return
		}
		stale = version != "" && version != job.ProposalSHA256
		jobs = []labrecovery.Job{job}
	}
	entries := make([]recoveryJobResponse, 0, len(jobs))
	for _, job := range jobs {
		entries = append(entries, recoveryResponse(job))
	}
	serveBoard(w, r, "故障恢复", "recovery", map[string]any{"Jobs": entries, "Selected": state, "Stale": stale,
		"CanWrite": !stale && srv.dashboardExactWriteCapability(r, nil, "governance.recovery.write")})
}

type recoveryJobResponse struct {
	ID               string           `json:"id"`
	DeviceID         string           `json:"device_id"`
	TargetGeneration int              `json:"target_generation"`
	State            string           `json:"state"`
	Recommendation   string           `json:"recommendation"`
	Diagnosis        string           `json:"diagnosis,omitempty"`
	Rationale        string           `json:"rationale,omitempty"`
	EvidenceRefs     []string         `json:"evidenceRefs,omitempty"`
	ProposalState    string           `json:"proposal_state,omitempty"`
	ProposalSHA      string           `json:"proposal_sha"`
	Expires          time.Time        `json:"expires"`
	DispatchExpires  *time.Time       `json:"dispatch_expires,omitempty"`
	ApprovedAt       *time.Time       `json:"approved_at,omitempty"`
	ApprovedBy       string           `json:"approved_by,omitempty"`
	ApproverID       string           `json:"approver_id,omitempty"`
	TaskID           string           `json:"task_id,omitempty"`
	ReceiptSHA       string           `json:"receipt_sha,omitempty"`
	HealthSHA        string           `json:"health_sha,omitempty"`
	HealthAt         *time.Time       `json:"health_at,omitempty"`
	Timeline         recoveryTimeline `json:"timeline"`
}

func recoveryResponse(j labrecovery.Job) recoveryJobResponse {
	result := recoveryJobResponse{
		ID: j.ID, DeviceID: j.Target, TargetGeneration: labrecovery.TargetGeneration, State: j.State, Recommendation: j.Recommendation,
		ProposalSHA: j.ProposalSHA256, Expires: j.ProposalExpires, ApprovedAt: j.ApprovedAt,
		ApprovedBy: j.ApprovedBy, ApproverID: j.ApproverID, TaskID: j.Task,
		ReceiptSHA: j.ReceiptSHA256, HealthSHA: j.HealthSHA256, HealthAt: j.HealthAt, Timeline: projectRecovery(j),
	}
	if j.ApprovedAt != nil {
		result.DispatchExpires = &j.Expires
	}
	if p := j.Proposal; p != nil {
		result.Diagnosis, result.Rationale, result.EvidenceRefs, result.ProposalState = p.Diagnosis, p.Rationale, p.EvidenceRefs, p.State
	}
	return result
}

func (srv *Server) handleRecoveryList(w http.ResponseWriter, r *http.Request) {
	jobs, _, ok := srv.recoveryList(w, r)
	if ok {
		rows := make([]recoveryJobResponse, 0, len(jobs))
		for _, job := range jobs {
			rows = append(rows, recoveryResponse(job))
		}
		writeJSON(w, http.StatusOK, map[string]any{"jobs": rows, "limit": 100})
	}
}

func (srv *Server) handleRecoveryDetail(w http.ResponseWriter, r *http.Request) {
	scope, ok := srv.recoveryReadScope(w, r)
	if !ok {
		return
	}
	id := r.PathValue("event_id")
	if !labrecovery.ValidEvent(id) {
		writeRecoveryError(w, labrecovery.ErrNotFound)
		return
	}
	job, err := srv.recovery.Get(r.Context(), scope, id)
	if err != nil {
		writeRecoveryError(w, err)
		return
	}
	if srv.recoveryPreview && job.Proposal != nil && principalFromRequest(r).canWrite() {
		w.Header().Set(recoveryPreviewOriginalHeader, "1")
	}
	if srv.cases != nil && srv.recoveryPreview && !isShare(r) && bearerToken(r) == "" {
		w.Header().Set("X-DeviceOps-Scoped-Cases", "1")
	}
	writeJSON(w, http.StatusOK, recoveryResponse(job))
}

func (srv *Server) handleRecoveryOriginal(w http.ResponseWriter, r *http.Request) {
	scope, ok := srv.recoveryReadScope(w, r)
	if !ok {
		return
	}
	if !srv.dashboardExactWriteCapability(r, nil, "governance.recovery.write") {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号无恢复提案原文权限")
		return
	}
	id, version := r.PathValue("event_id"), r.URL.Query().Get("version")
	if !labrecovery.ValidEvent(id) || !labrecovery.ValidDigest(version) {
		writeError(w, http.StatusBadRequest, "BAD_EVENT_LINK", "需要事件与完整提案摘要")
		return
	}
	job, err := srv.recovery.Get(r.Context(), scope, id)
	if err != nil {
		writeRecoveryError(w, err)
		return
	}
	if version != job.ProposalSHA256 {
		writeRecoveryError(w, labrecovery.ErrDigest)
		return
	}
	if err := checkProposal(job.OriginalProposal, id, job.Recommendation, version); err != nil {
		writeRecoveryError(w, labrecovery.ErrEvidence)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(job.OriginalProposal)
}

func (srv *Server) handleRecoveryApproval(w http.ResponseWriter, r *http.Request) {
	scope, ok := srv.recoveryReadScope(w, r)
	if !ok || !requireWrite(w, principalFromRequest(r)) {
		return
	}
	// This write contract intentionally accepts exactly two string fields.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	open, err := dec.Token()
	values := map[string]string{}
	if err == nil && open == json.Delim('{') {
		for dec.More() {
			field, e := dec.Token()
			key, valid := field.(string)
			if e != nil || !valid || (key != "event_id" && key != "proposal_sha") || values[key] != "" {
				break
			}
			var value string
			if dec.Decode(&value) != nil || value == "" {
				break
			}
			values[key] = value
		}
	}
	close, closeErr := dec.Token()
	_, end := dec.Token()
	if err != nil || open != json.Delim('{') || closeErr != nil || close != json.Delim('}') || end != io.EOF ||
		!labrecovery.ValidEvent(values["event_id"]) || !labrecovery.ValidDigest(values["proposal_sha"]) {
		writeError(w, http.StatusBadRequest, "APPROVAL_INVALID", "需要唯一的 event_id 和 proposal_sha")
		return
	}
	u := UserFromContext(r)
	job, err := srv.recovery.Approve(r.Context(), labrecovery.Approval{
		EventID: values["event_id"], Digest: values["proposal_sha"], Scope: scope, RequireOriginal: true,
		CredentialDigest: credentialDigest(r),
		ActorID:          u.ID, ActorName: u.Username,
	})
	if err != nil {
		writeRecoveryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, recoveryResponse(job))
}

func writeRecoveryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, labrecovery.ErrNotFound):
		writeError(w, http.StatusNotFound, "UNKNOWN_PROPOSAL", "提案不存在或不在当前设备范围内")
	case errors.Is(err, labrecovery.ErrDigest):
		writeError(w, http.StatusConflict, "PROPOSAL_DIGEST_MISMATCH", "提案摘要不符，请刷新后重新核对")
	case errors.Is(err, labrecovery.ErrExpiredOrBusy):
		writeError(w, http.StatusConflict, "APPROVAL_EXPIRED_OR_BUSY", "提案已过期、已审批，或目标有尚未处理的恢复任务")
	case errors.Is(err, labrecovery.ErrTargetUnavailable):
		writeError(w, http.StatusConflict, "TARGET_UNAVAILABLE", "目标不在线、心跳已过期或注册已失效")
	case errors.Is(err, labrecovery.ErrEvidence):
		writeError(w, http.StatusConflict, "PROPOSAL_EVIDENCE_UNAVAILABLE", "当前记录缺少可验证的提案原文")
	case errors.Is(err, labrecovery.ErrDenied):
		writeError(w, http.StatusConflict, "APPROVAL_DENIED", "该提案不允许恢复操作")
	case errors.Is(err, labrecovery.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "RECOVERY_NOT_READY", "请先启动隔离恢复控制器")
	default:
		writeError(w, http.StatusServiceUnavailable, "RECOVERY_UNAVAILABLE", "暂时无法访问恢复账本")
	}
}
