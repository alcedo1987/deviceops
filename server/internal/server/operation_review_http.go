package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const operationRequestPath = "/api/v1/ops/operation-requests"
const operationPolicyPath = "/api/v1/ops/operation-review/policy"

func operationReviewNamespace(p string) bool {
	p = path.Clean(p)
	return p == operationRequestPath || strings.HasPrefix(p, operationRequestPath+"/") || p == operationPolicyPath || strings.HasPrefix(p, operationPolicyPath+"/")
}
func (s *Server) registerOperationReview(m *http.ServeMux) {
	m.HandleFunc("POST "+operationRequestPath+"/preview", s.handleOperationPreview)
	m.HandleFunc("POST "+operationRequestPath, func(w http.ResponseWriter, r *http.Request) { s.submitNativeOperation(w, r, store.OperationInput{}) })
	m.HandleFunc("GET "+operationRequestPath, func(w http.ResponseWriter, r *http.Request) { s.handleOperationRead(w, r, "", "", false) })
	m.HandleFunc("GET "+operationRequestPath+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.handleOperationRead(w, r, r.PathValue("id"), "", false)
	})
	m.HandleFunc("GET "+operationRequestPath+"/{id}/targets", func(w http.ResponseWriter, r *http.Request) { s.handleOperationRead(w, r, r.PathValue("id"), "", true) })
	for _, a := range []string{"confirm", "decision", "withdraw"} {
		m.HandleFunc("POST "+operationRequestPath+"/{id}/"+a, func(w http.ResponseWriter, r *http.Request) {
			s.handleOperationMutation(w, r, r.PathValue("id"), a, "")
		})
	}
	s.registerOperationPolicy(m)
}
func (s *Server) operationBrowserActor(w http.ResponseWriter, r *http.Request) (store.RBACManagementActor, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var actor store.RBACManagementActor
	if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
		http.NotFound(w, r)
		return actor, false
	}
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	if write && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		writeOperationError(w, store.ErrOperationInvalid)
		return actor, false
	}
	digest := accountCookieDigest(r)
	if digest == "" || r.TLS != nil && len(r.TLS.PeerCertificates) != 0 || len(r.Header.Values("X-Device-ID")) != 0 ||
		len(r.Header.Values("X-Device-Token")) != 0 || len(r.Header.Values("X-API-Key")) != 0 || len(r.Header.Values("X-Share-Token")) != 0 {
		writeRBACManagementError(w, store.ErrAuthTokenNotFound)
		return actor, false
	}
	if !s.unifiedDashboard {
		http.NotFound(w, r)
		return actor, false
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || len(sites) > 1 || write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, 403, "CROSS_ORIGIN", "操作复核需要同源浏览器")
		return actor, false
	}
	pg, ok := s.store.(*store.PGStore)
	if !ok {
		writeOperationError(w, store.ErrRBACPolicyUnavailable)
		return actor, false
	}
	id, err := pg.ReadRBACManagementSession(r.Context(), digest)
	if err != nil {
		writeRBACManagementError(w, err)
		return actor, false
	}
	raw, _ := hex.DecodeString(digest)
	copy(actor.SessionDigest[:], raw)
	actor.ActorUserID = id
	return actor, true
}
func readOperationJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	body, err := readTerminalPolicyBody(w, r)
	if errors.Is(err, errTerminalPolicyBodyTooLarge) {
		writeError(w, 413, "REQUEST_TOO_LARGE", "操作请求超过 64 KiB")
		return false
	}
	body = bytes.TrimSpace(body)
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err != nil || len(body) == 0 || body[0] != '{' || !strictPolicyJSON(body) || !validRBACJSONFields(body) || d.Decode(out) != nil {
		writeOperationError(w, store.ErrOperationInvalid)
		return false
	}
	return true
}
func operationIdempotencyKey(w http.ResponseWriter, r *http.Request, legacy bool) (string, bool) {
	keys := r.Header.Values("Idempotency-Key")
	if legacy && len(keys) == 0 {
		return uuid.NewString(), true
	}
	if len(keys) != 1 || !validTerminalFileUUID(keys[0]) {
		writeOperationError(w, store.ErrOperationInvalid)
		return "", false
	}
	return keys[0], true
}
func writeOperationError(w http.ResponseWriter, err error) {
	if writeOperationReviewError(w, err) {
		return
	}
	switch {
	case errors.Is(err, store.ErrAuthTokenNotFound):
		writeRBACManagementError(w, err)
	case errors.Is(err, store.ErrOperationInvalid):
		writeError(w, 400, "INVALID_OPERATION_REQUEST", "操作申请格式无效")
	case errors.Is(err, store.ErrOperationDenied), errors.Is(err, store.ErrRBACMutationForbidden):
		writeError(w, 403, "OPERATION_FORBIDDEN", "没有该操作权限或入口已被限制")
	case errors.Is(err, store.ErrOperationTarget):
		writeError(w, 404, "OPERATION_NOT_FOUND", "操作申请或范围不可见")
	case errors.Is(err, store.ErrOperationConflict):
		writeError(w, 409, "OPERATION_CONFLICT", "操作申请或权威版本已变化")
	default:
		writeError(w, 503, "OPERATION_AUTHORITY_UNAVAILABLE", "操作复核暂不可用")
	}
}

type operationDecisionBody struct {
	Revision string `json:"expected_revision"`
	Snapshot string `json:"snapshot_sha256"`
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (s *Server) handleOperationMutation(w http.ResponseWriter, r *http.Request, id, action, source string) {
	s.handleOperationVerbMutation(w, r, id, action, source, "")
}
func (s *Server) handleOperationVerbMutation(w http.ResponseWriter, r *http.Request, id, action, source string, verb store.OperationVerb) {
	actor, ok := s.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var in operationDecisionBody
	if !readOperationJSON(w, r, &in) {
		return
	}
	key, ok := operationIdempotencyKey(w, r, false)
	if !ok {
		return
	}
	revision, err := strconv.ParseInt(in.Revision, 10, 64)
	if err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != in.Revision {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	var hash [32]byte
	raw, err := hex.DecodeString(in.Snapshot)
	if !(action == "withdraw" && in.Snapshot == "") && (len(raw) != 32 || err != nil || strings.ToLower(in.Snapshot) != in.Snapshot) {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	copy(hash[:], raw)
	if action == "decision" {
		if in.Decision != "approve" && in.Decision != "reject" {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		action = in.Decision
	} else if in.Decision != "" {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	ctx := store.WithOperationHTTPFeatures(r.Context(), s.ota != nil && s.ota.accept, s.jarvisRebootEnabled)
	if action == "confirm" || action == "approve" {
		ctx, err = s.withTerminalConfigReviewEvidence(ctx, actor, "", id)
		if err != nil {
			writeOperationError(w, err)
			return
		}
	}
	out, err := s.store.(*store.PGStore).MutateOperation(ctx, actor, id, action, store.OperationMutation{
		ExpectedRevision: revision, SnapshotSHA256: hash, IdempotencyKey: key, Reason: in.Reason, Source: source, Verb: verb,
	})
	if err != nil {
		writeOperationError(w, err)
		return
	}
	writeOperationReceipt(w, out)
}
func operationReceiptJSON(out store.OperationReceipt) map[string]any {
	return map[string]any{"request_id": out.ID, "state": out.State, "revision": strconv.FormatInt(out.Revision, 10),
		"snapshot_sha256": hex.EncodeToString(out.SnapshotSHA256[:]), "review_expires_at": out.ReviewExpiresAt.UTC(),
		"dispatch_expires_at": out.DispatchExpiresAt.UTC(), "reason_code": out.ReasonCode}
}
func writeOperationReceipt(w http.ResponseWriter, out store.OperationReceipt) {
	w.Header().Set("Location", operationRequestPath+"/"+out.ID)
	body := operationReceiptJSON(out)
	if out.State == "expired" || out.State == "invalidated" {
		body["error"] = "OPERATION_CONFLICT"
		writeJSON(w, http.StatusConflict, body)
		return
	}
	writeJSON(w, http.StatusAccepted, body)
}
