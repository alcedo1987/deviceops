package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/device"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

type jarvisActionDraftFeature struct {
	planner *jarvisquery.DraftPlanner
	key     [32]byte
}

// EnableJarvisActionDraftPreview provisions or hot-swaps the planner and signing key.
// PostgreSQL controls whether preview and handoff are enabled.
func (srv *Server) EnableJarvisActionDraftPreview(planner *jarvisquery.DraftPlanner, key [32]byte) error {
	if planner == nil {
		return jarvisquery.ErrDraftPlannerUnavailable
	}
	if key == [32]byte{} {
		return errors.New("invalid Jarvis Draft preview proof key")
	}
	srv.jarvisRuntimeMu.Lock()
	srv.jarvisActionDraft = &jarvisActionDraftFeature{planner: planner, key: key}
	srv.jarvisRuntimeMu.Unlock()
	return nil
}

// DisableJarvisActionDraftPreview clears the active draft planner when no LLM is enabled.
func (srv *Server) DisableJarvisActionDraftPreview() {
	srv.jarvisRuntimeMu.Lock()
	srv.jarvisActionDraft = nil
	srv.jarvisRuntimeMu.Unlock()
}

func (srv *Server) currentJarvisActionDraft() *jarvisActionDraftFeature {
	srv.jarvisRuntimeMu.RLock()
	f := srv.jarvisActionDraft
	srv.jarvisRuntimeMu.RUnlock()
	return f
}

func (f *jarvisActionDraftFeature) access(actor store.JarvisAgentActor, action string) store.JarvisActionDraftAccess {
	return store.JarvisActionDraftAccess{
		Actor:          actor,
		RequirePreview: action == store.RBACActionDraftCreate,
		Admit: func(ctx context.Context, tx *sql.Tx, p store.JarvisActionDraftPrincipal) error {
			return store.AdmitJarvisActionDraftTx(ctx, tx, p, action)
		},
		Authorize: func(ctx context.Context, tx *sql.Tx, p store.JarvisActionDraftPrincipal, id string) (store.JarvisActionDraftTarget, [32]byte, error) {
			return store.AuthorizeJarvisActionDraftTx(ctx, tx, p, id, action, draftOrdinaryPreflight)
		},
	}
}

var (
	errJarvisDraftProof = errors.New("draft preview proof invalid")
)

func writeJarvisActionDraftError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrJarvisDraftDisabled):
		writeError(w, http.StatusServiceUnavailable, "DRAFT_DISABLED", "草稿功能或确认交接未启用")
	case errors.Is(err, errJarvisAgentLogin), errors.Is(err, store.ErrJarvisDraftSession):
		writeError(w, http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED", "草稿操作需要当前控制台会话")
	case errors.Is(err, store.ErrJarvisAgentForbidden), errors.Is(err, store.ErrOperationDenied), errors.Is(err, jarvisquery.ErrForbidden), errors.Is(err, errJarvisDraftProof):
		writeError(w, http.StatusForbidden, "DRAFT_FORBIDDEN", "无法证明当前草稿操作的授权")
	case errors.Is(err, store.ErrJarvisAgentNotFound):
		writeError(w, http.StatusNotFound, "DRAFT_NOT_FOUND", "草稿或线程不可见")
	case errors.Is(err, store.ErrJarvisDraftExpired):
		writeError(w, http.StatusGone, "DRAFT_EXPIRED", "草稿已过期")
	case errors.Is(err, store.ErrJarvisDraftStale), errors.Is(err, store.ErrOperationConflict):
		writeError(w, http.StatusConflict, "DRAFT_STALE", "草稿已变更，请重新起草")
	case errors.Is(err, store.ErrJarvisDraftUsed):
		writeError(w, http.StatusConflict, "DRAFT_USED", "草稿已消费")
	case errors.Is(err, store.ErrJarvisDraftIdempotency):
		writeError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "请求键已绑定其他请求")
	case errors.Is(err, store.ErrJarvisConflict):
		writeError(w, http.StatusConflict, "DEVICE_EFFECT_BUSY", "设备已有进行中的互斥操作")
	case errors.Is(err, store.ErrJarvisDraftDeviceNotReady), errors.Is(err, store.ErrOperationTarget):
		writeError(w, http.StatusConflict, "DEVICE_NOT_READY", "设备缺少受控恢复就绪证明")
	case errors.Is(err, store.ErrJarvisAgentInvalid), errors.Is(err, errJarvisAgentSize), errors.Is(err, errJarvisAgentReadTimeout),
		errors.Is(err, jarvisquery.ErrInvalidDraftInput), errors.Is(err, jarvisquery.ErrInvalidDraftPlan):
		writeError(w, http.StatusBadRequest, "INVALID_DRAFT_REQUEST", "请明确选择一台设备并重新起草")
	default:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "当前无法核验草稿权限或完成规划")
	}
}

func (srv *Server) handleJarvisActionDraft(w http.ResponseWriter, r *http.Request, route jarvisDraftRoute) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !jarvisDraftRouteRegistered(r, route) {
		writeJarvisActionDraftError(w, store.ErrRBACRouteUnregistered)
		return
	}
	if route.review {
		if route.operation == "decision" {
			srv.handleOperationMutation(w, r, route.id, "decision", "agent_draft")
		} else {
			srv.handleOperationRead(w, r, route.id, "agent_draft", false)
		}
		return
	}
	if !jarvisDraftSameOrigin(r) {
		writeJarvisActionDraftError(w, store.ErrJarvisAgentForbidden)
		return
	}
	if len(r.Header.Values("Cookie")) != 1 || accountCookieDigest(r) == "" || len(r.Header.Values("Authorization")) != 0 || isShare(r) ||
		r.TLS != nil && len(r.TLS.PeerCertificates) != 0 ||
		len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 ||
		len(r.Header.Values("X-API-Key")) != 0 || len(r.Header.Values("X-Share-Token")) != 0 {
		writeJarvisActionDraftError(w, errJarvisAgentLogin)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeJarvisActionDraftError(w, store.ErrJarvisAgentInvalid)
		return
	}
	feature := srv.currentJarvisActionDraft()
	pg, ok := srv.jarvisAgentStore().(*store.PGStore)
	if feature == nil || !ok {
		writeJarvisActionDraftError(w, store.ErrJarvisDraftDisabled)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	request := r.WithContext(ctx)
	_, actor, err := jarvisAgentBrowserIdentity(request, srv.store)
	if err != nil {
		writeJarvisActionDraftError(w, err)
		return
	}
	if jarvisDraftMethod(r.Method) == http.MethodGet {
		var serveErr error
		err := pg.WithScopeAuthorityContext(ctx, false, func(held context.Context) {
			serveErr = feature.serve(w, request.WithContext(held), pg, actor, route)
		})
		if err := errors.Join(err, serveErr); err != nil {
			writeJarvisActionDraftError(w, err)
		}
		return
	}
	if err := feature.serve(w, request, pg, actor, route); err != nil {
		writeJarvisActionDraftError(w, err)
	}
}

func draftOrdinaryPreflight(dev *device.Device) error {
	return preflightOrdinaryCommand(dev, device.CommandTypeReboot)
}

type jarvisActionDraftCreateBody struct {
	RequestID         string `json:"request_id"`
	Input             string `json:"input"`
	TargetID          string `json:"target_id,omitempty"`
	TargetName        string `json:"target_name,omitempty"`
	SourceOrdinal     *int64 `json:"source_ordinal,omitempty"`
	SupersedesDraftID string `json:"supersedes_draft_id,omitempty"`
}

func jarvisDraftSameOrigin(r *http.Request) bool {
	check := *r
	check.Method = jarvisDraftMethod(r.Method)
	if !jarvisAgentSameOrigin(&check) {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return check.Method == http.MethodGet
	}
	scheme := "http://"
	if dashboardRequestSecure(r) {
		scheme = "https://"
	}
	return len(origins) == 1 && origins[0] == scheme+r.Host
}

type jarvisActionDraftConfirmBody struct {
	DraftID        string `json:"draft_id"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
	ProposalSHA256 string `json:"proposal_sha256"`
	PreviewProof   string `json:"preview_proof,omitempty"`
	PolicyVersion  string `json:"expected_policy_version,omitempty"`
	AuthzVersion   string `json:"expected_authz_version,omitempty"`
	Reason         string `json:"reason"`
	Confirmed      bool   `json:"confirmed"`
}

type jarvisActionDraftCancelBody struct {
	ExpectedRevision int64 `json:"expected_revision"`
}

var jarvisDraftKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func jarvisDraftIdempotencyKey(r *http.Request) string {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !jarvisDraftKeyPattern.MatchString(keys[0]) {
		return ""
	}
	return keys[0]
}

func readJarvisDraftBody(w http.ResponseWriter, r *http.Request, out any) error {
	content := r.Header.Values("Content-Type")
	if len(content) != 1 || !jarvisAgentJSONContentType(content[0]) {
		return store.ErrJarvisAgentInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	return decodeJarvisAgentBrowser(ctx, w, r, 8<<10, out)
}

func (f *jarvisActionDraftFeature) serve(w http.ResponseWriter, r *http.Request, pg *store.PGStore, actor store.JarvisAgentActor, route jarvisDraftRoute) error {
	ctx := r.Context()
	access := f.access(actor, route.action)
	switch route.operation {
	case "create":
		return f.create(w, r, pg, access, route.thread)
	case "list":
		drafts, err := pg.ListJarvisActionDrafts(ctx, access, route.thread)
		if err != nil {
			return err
		}
		caps, now, err := pg.JarvisDraftCapabilities(ctx, access, route.thread)
		if err != nil {
			return err
		}
		views := make([]jarvisActionDraftView, 0, len(drafts))
		for _, draft := range drafts {
			views = append(views, jarvisDraftViewWithCapabilities(draft, caps))
		}
		writeJSON(w, http.StatusOK, jarvisActionDraftCollection{views, caps, now})
	case "get":
		draft, err := pg.GetJarvisActionDraft(ctx, access, route.thread, route.id)
		if err != nil {
			return err
		}
		caps, now, err := pg.JarvisDraftCapabilities(ctx, access, route.thread)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, jarvisActionDraftDetail{jarvisDraftViewWithCapabilities(draft, caps), now})
	case "preview":
		access.RequirePreview = true
		var proof string
		draft, err := pg.VerifyJarvisActionDraft(ctx, access, route.thread, route.id, func(d store.JarvisActionDraft, dbNow time.Time) error {
			if r.Method != http.MethodHead {
				proof = f.issuePreviewProof(actor, d, dbNow)
			}
			return nil
		})
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Jarvis-Snapshot-SHA256", draft.SnapshotSHA256)
		w.Header().Set("X-Jarvis-Proposal-SHA256", draft.ProposalSHA256)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return nil
		}
		w.Header().Set("X-Jarvis-Preview-Proof", proof)
		if preview, err := pg.PreviewJarvisDraftOperation(ctx, actor, draft); err == nil {
			w.Header().Set("X-Jarvis-Operation-Mode", string(preview.Policy.EffectiveMode))
			w.Header().Set("X-Jarvis-Policy-Version", strconv.FormatInt(preview.Proof.PolicyVersion, 10))
			w.Header().Set("X-Jarvis-Authz-Version", strconv.FormatInt(preview.Proof.AuthzVersion, 10))
		}
		_, _ = w.Write(draft.Snapshot)
	case "confirm":
		var body jarvisActionDraftConfirmBody
		if err := readJarvisDraftBody(w, r, &body); err != nil {
			return err
		}
		body.Reason = strings.TrimSpace(body.Reason)
		key := jarvisDraftIdempotencyKey(r)
		if key == "" || body.DraftID != route.id || !jarvisDraftDigest(body.SnapshotSHA256) ||
			!jarvisDraftDigest(body.ProposalSHA256) || !body.Confirmed || !validJarvisDraftReason(body.Reason) {
			return store.ErrJarvisAgentInvalid
		}
		policy, authz := int64(0), int64(0)
		if body.PolicyVersion != "" || body.AuthzVersion != "" {
			var valid bool
			policy, valid = draftOperationVersion(body.PolicyVersion)
			if !valid {
				return store.ErrJarvisAgentInvalid
			}
			authz, valid = draftOperationVersion(body.AuthzVersion)
			if !valid {
				return store.ErrJarvisAgentInvalid
			}
		}
		receipt, err := pg.ConfirmJarvisActionDraft(ctx, access, f.access(actor, store.RBACActionDraftRead),
			route.thread, route.id, store.JarvisDraftConfirmation{
				Key: key, SnapshotSHA256: body.SnapshotSHA256, ProposalSHA256: body.ProposalSHA256,
				RequestSHA256:         jarvisDraftConfirmationDigest(body),
				ExpectedPolicyVersion: policy, ExpectedAuthzVersion: authz,
				VerifyPreview: func(d store.JarvisActionDraft, dbNow time.Time) error {
					if !f.checkPreviewProof(actor, d, dbNow, body.PreviewProof) {
						return errJarvisDraftProof
					}
					return nil
				},
			})
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusAccepted, receipt)
	case "cancel":
		var body jarvisActionDraftCancelBody
		if err := readJarvisDraftBody(w, r, &body); err != nil {
			return err
		}
		key := jarvisDraftIdempotencyKey(r)
		if key == "" || body.ExpectedRevision < 1 || body.ExpectedRevision > jarvisAgentMaxSafeInt {
			return store.ErrJarvisAgentInvalid
		}
		draft, err := pg.CancelJarvisActionDraft(ctx, access, route.thread, route.id, key, body.ExpectedRevision)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, jarvisDraftView(draft))
	}
	return nil
}

func (f *jarvisActionDraftFeature) create(w http.ResponseWriter, r *http.Request, pg *store.PGStore, access store.JarvisActionDraftAccess, thread string) error {
	ctx := r.Context()
	var body jarvisActionDraftCreateBody
	if err := readJarvisDraftBody(w, r, &body); err != nil {
		return err
	}
	if !jarvisUUID(body.RequestID) || (body.TargetID == "") == (body.TargetName == "") ||
		body.TargetID != "" && !validManagementDeviceID(body.TargetID) ||
		body.TargetName != "" && (len(body.TargetName) > 200 || strings.TrimSpace(body.TargetName) != body.TargetName || !configText([]byte(body.TargetName))) ||
		body.SourceOrdinal != nil && (*body.SourceOrdinal < 1 || *body.SourceOrdinal > jarvisAgentMaxSafeInt) ||
		body.SupersedesDraftID != "" && !jarvisUUID(body.SupersedesDraftID) {
		return store.ErrJarvisAgentInvalid
	}
	body.Input = strings.TrimSpace(body.Input)
	target := body.TargetID
	if target == "" {
		var err error
		target, err = pg.ResolveJarvisActionDraftName(ctx, access, body.TargetName)
		if err != nil {
			return err
		}
	}
	displayName := body.TargetName
	if displayName == "" {
		var err error
		displayName, err = pg.JarvisDraftTargetName(ctx, access, thread, target)
		if err != nil {
			return err
		}
	}
	if err := jarvisquery.ValidateDraftInput(body.Input, target, displayName); err != nil {
		return err
	}
	canonical, err := json.Marshal(body)
	if err != nil {
		return err
	}
	draft, created, err := pg.ReserveJarvisActionDraft(ctx, access, thread, store.JarvisActionDraftRequest{
		RequestID: body.RequestID, TargetID: target, TargetName: displayName, SourceOrdinal: body.SourceOrdinal,
		SupersedesDraftID: body.SupersedesDraftID, RequestSHA256: sha256.Sum256(canonical),
	})
	if err != nil {
		return err
	}
	if !created {
		if draft.State == "REJECTED" && draft.ReasonCode == "DEVICE_NOT_READY" {
			return store.ErrJarvisDraftDeviceNotReady
		}
		status := http.StatusOK
		if draft.State == "PLANNING" {
			status = http.StatusAccepted
		}
		writeJSON(w, status, jarvisDraftView(draft))
		return nil
	}
	handle, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	planningAccess := access
	planningAccess.ExpectedReservationAuthority = &draft.ReservationAuthority
	plan, err := f.planner.Plan(ctx, jarvisquery.DraftPlanInput{
		Input: body.Input, TargetID: draft.Target.DeviceID, TargetName: draft.Target.DisplayName, CandidateHandle: handle.String(),
		Authorize: func(modelCtx context.Context) error {
			return pg.CheckJarvisActionDraftPlanning(modelCtx, planningAccess, thread, draft.ID)
		},
	})
	if err != nil {
		state, reason := jarvisDraftPlanningFailure(err)
		// A preview switch-off must not discard the planning failure audit.
		access.RequirePreview = false
		if _, finishErr := pg.RejectJarvisActionDraft(ctx, access, thread, draft.ID, state, reason); finishErr != nil {
			if errors.Is(finishErr, store.ErrJarvisDraftStale) || errors.Is(finishErr, store.ErrJarvisDraftExpired) {
				return err
			}
			return finishErr
		}
		return err
	}
	if plan.Decision != jarvisquery.DraftProposeAction {
		draft, err = pg.RejectJarvisActionDraft(ctx, access, thread, draft.ID, "REJECTED", "SELECT_DEVICE_AGAIN")
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusAccepted, jarvisDraftView(draft))
		return nil
	}
	draft, err = pg.FreezeJarvisActionDraft(ctx, planningAccess, thread, draft.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, jarvisDraftView(draft))
	return nil
}

type jarvisActionDraftTargetView struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
}

type jarvisActionDraftCollection struct {
	Drafts       []jarvisActionDraftView `json:"drafts"`
	Capabilities map[string]bool         `json:"capabilities"`
	ServerTime   time.Time               `json:"server_time"`
}

type jarvisActionDraftDetail struct {
	jarvisActionDraftView
	ServerTime time.Time `json:"server_time"`
}

type jarvisActionDraftView struct {
	DraftID            string                       `json:"draft_id"`
	Action             string                       `json:"action"`
	Risk               string                       `json:"risk"`
	State              string                       `json:"state"`
	Revision           int64                        `json:"revision"`
	Target             *jarvisActionDraftTargetView `json:"target,omitempty"`
	ExpiresAt          *time.Time                   `json:"expires_at,omitempty"`
	ProposalExpiresAt  *time.Time                   `json:"proposal_expires_at,omitempty"`
	SnapshotSHA256     string                       `json:"snapshot_sha256,omitempty"`
	ProposalSHA256     string                       `json:"proposal_sha256,omitempty"`
	ReasonCode         string                       `json:"reason_code,omitempty"`
	RecoveryJobID      string                       `json:"recovery_job_id,omitempty"`
	CommandID          string                       `json:"command_id,omitempty"`
	DispatchState      string                       `json:"dispatch_state,omitempty"`
	QueuedAt           *time.Time                   `json:"queued_at,omitempty"`
	DispatchExpiresAt  *time.Time                   `json:"dispatch_expires_at,omitempty"`
	AllowedActions     []string                     `json:"allowed_actions"`
	OperationRequestID string                       `json:"operation_request_id,omitempty"`
}

func jarvisDraftView(d store.JarvisActionDraft) jarvisActionDraftView {
	out := jarvisActionDraftView{DraftID: d.ID, State: d.State, Revision: d.Revision, Action: d.Action,
		Risk: d.Risk, ReasonCode: d.ReasonCode, OperationRequestID: d.OperationRequestID, AllowedActions: append([]string{}, d.AllowedActions...)}
	if d.Receipt != nil {
		out.RecoveryJobID, out.CommandID = d.Receipt.RecoveryJobID, d.Receipt.CommandID
		out.QueuedAt = &d.Receipt.QueuedAt
		out.DispatchExpiresAt, out.DispatchState = &d.Receipt.DispatchExpiresAt, d.DispatchState
	}
	if d.Target.DeviceID != "" {
		out.Target = &jarvisActionDraftTargetView{d.Target.DeviceID, d.Target.DisplayName, d.Target.Platform}
	}
	if !d.ExpiresAt.IsZero() {
		expires := d.ExpiresAt.UTC()
		out.ExpiresAt = &expires
	}
	if !d.ProposalExpiresAt.IsZero() {
		expires := d.ProposalExpiresAt.UTC()
		out.ProposalExpiresAt = &expires
	}
	if d.State == "DRAFTED" && d.SameSession {
		out.SnapshotSHA256, out.ProposalSHA256 = d.SnapshotSHA256, d.ProposalSHA256
	}
	return out
}

func jarvisDraftDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func jarvisDraftViewWithCapabilities(d store.JarvisActionDraft, caps map[string]bool) jarvisActionDraftView {
	out := jarvisDraftView(d)
	out.AllowedActions = slices.DeleteFunc(out.AllowedActions, func(action string) bool { return !caps[action] || action == "confirm" && !caps["preview"] })
	return out
}

func validJarvisDraftReason(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) > 0 && len(s) <= 240*utf8.UTFMax && utf8.ValidString(s) &&
		utf8.RuneCountInString(s) <= 240 && !strings.ContainsFunc(s, unicode.IsControl)
}

func draftOperationVersion(value string) (int64, bool) {
	parsed, err := strconv.ParseInt(value, 10, 64)
	return parsed, err == nil && parsed > 0 && strconv.FormatInt(parsed, 10) == value
}

func jarvisDraftConfirmationDigest(body jarvisActionDraftConfirmBody) [32]byte {
	body.PreviewProof = ""
	body.Reason = strings.TrimSpace(body.Reason)
	raw, _ := json.Marshal(struct {
		Operation string `json:"operation"`
		jarvisActionDraftConfirmBody
	}{"confirm", body})
	return sha256.Sum256(raw)
}

func jarvisDraftPlanningFailure(err error) (state, reason string) {
	switch {
	case errors.Is(err, store.ErrJarvisAgentForbidden), errors.Is(err, jarvisquery.ErrForbidden):
		return "REJECTED", "DRAFT_FORBIDDEN"
	case errors.Is(err, store.ErrJarvisDraftStale):
		return "REJECTED", "DRAFT_STALE"
	case errors.Is(err, store.ErrJarvisDraftDeviceNotReady):
		return "REJECTED", "DEVICE_NOT_READY"
	case errors.Is(err, jarvisquery.ErrInvalidDraftPlan), errors.Is(err, jarvisquery.ErrInvalidDraftInput):
		return "REJECTED", "INVALID_DRAFT_PLAN"
	default:
		return "FAILED", "PLANNER_UNAVAILABLE"
	}
}

const jarvisDraftProofTTL = 45 * time.Second

func (f *jarvisActionDraftFeature) issuePreviewProof(actor store.JarvisAgentActor, d store.JarvisActionDraft, now time.Time) string {
	until := now.Add(jarvisDraftProofTTL)
	if d.ExpiresAt.Before(until) {
		until = d.ExpiresAt
	}
	if !d.SessionExpiresAt.IsZero() && d.SessionExpiresAt.Before(until) {
		until = d.SessionExpiresAt
	}
	var expires [8]byte
	binary.BigEndian.PutUint64(expires[:], uint64(until.UnixMicro()))
	return base64.RawURLEncoding.EncodeToString(append(expires[:], f.previewProofMAC(actor, d, expires[:])...))
}

func (f *jarvisActionDraftFeature) previewProofMAC(actor store.JarvisAgentActor, d store.JarvisActionDraft, expires []byte) []byte {
	mac := hmac.New(sha256.New, f.key[:])
	_, _ = mac.Write([]byte(strings.Join([]string{"jarvis-preview-proof-v2", actor.UserID, actor.SessionSHA, d.ThreadID,
		d.ID, d.SnapshotSHA256, d.ProposalSHA256, d.AuthoritySHA256, ""}, "\x00")))
	_, _ = mac.Write(expires)
	return mac.Sum(nil)
}

func (f *jarvisActionDraftFeature) checkPreviewProof(actor store.JarvisAgentActor, d store.JarvisActionDraft, now time.Time, value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(8+sha256.Size) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 8+sha256.Size {
		return false
	}
	until := time.UnixMicro(int64(binary.BigEndian.Uint64(raw[:8])))
	return now.Before(until) && !until.After(d.ExpiresAt) && !until.After(now.Add(jarvisDraftProofTTL)) &&
		hmac.Equal(raw[8:], f.previewProofMAC(actor, d, raw[:8]))
}
