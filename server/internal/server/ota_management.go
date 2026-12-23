package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const otaManagementPath = "/api/v1/ops/ota"

type otaManagementKey struct{}
type otaManagementRequestKey struct{}

type otaManagementRequest struct {
	operation string
	id        string
	child     string
	userID    string
	idemKey   string
	limit     int
	after     string
}

func otaManagementNamespace(raw string) bool {
	for _, candidate := range []string{raw, path.Clean(raw)} {
		if candidate == otaManagementPath || strings.HasPrefix(candidate, otaManagementPath+"/") {
			return true
		}
	}
	return false
}

func parseOTAManagementRoute(r *http.Request) (otaManagementRequest, string) {
	var input otaManagementRequest
	if r.URL.Path != path.Clean(r.URL.Path) {
		return input, ""
	}
	rest, ok := strings.CutPrefix(r.URL.Path, otaManagementPath+"/")
	if !ok {
		return input, ""
	}
	parts := strings.Split(rest, "/")
	escape := r.URL.EscapedPath()
	if r.URL.RawPath != "" && !(len(parts) == 4 && parts[0] == "jobs" && parts[2] == "targets" &&
		escape == otaManagementPath+"/jobs/"+parts[1]+"/targets/"+url.PathEscape(parts[3])) {
		return input, ""
	}
	if len(parts) == 1 {
		switch parts[0] {
		case "artifacts":
			if r.Method == http.MethodPost {
				input.operation = "publish"
			} else {
				input.operation = "artifacts"
			}
			return input, "GET, POST"
		case "jobs":
			if r.Method == http.MethodPost {
				input.operation = "create"
			} else {
				input.operation = "jobs"
			}
			return input, "GET, POST"
		}
	}
	if len(parts) == 2 && parts[0] == "jobs" && parts[1] == "preview" {
		input.operation = "preview"
		return input, "POST"
	}
	if len(parts) < 2 || !validTerminalFileUUID(parts[1]) {
		return input, ""
	}
	input.id = parts[1]
	switch parts[0] {
	case "artifacts":
		switch {
		case len(parts) == 2:
			input.operation = "artifact"
			return input, "GET"
		case len(parts) == 3 && parts[2] == "revoke":
			input.operation = "revoke"
			return input, "POST"
		}
	case "jobs":
		switch {
		case len(parts) == 2:
			input.operation = "job"
			return input, "GET"
		case len(parts) == 3 && parts[2] == "stop":
			input.operation = "stop"
			return input, "POST"
		case len(parts) == 3 && parts[2] == "phase-requests":
			input.operation = "request"
			return input, "POST"
		case len(parts) == 4 && parts[2] == "targets" && len(parts[3]) <= 100 && validManagementDeviceID(parts[3]):
			input.operation, input.child = "target", parts[3]
			return input, "GET"
		case len(parts) == 5 && parts[2] == "phase-requests" && validTerminalFileUUID(parts[3]) && parts[4] == "approve":
			input.operation, input.child = "approve", parts[3]
			return input, "POST"
		}
	}
	return input, ""
}

func otaPageInput(r *http.Request, input *otaManagementRequest) bool {
	if input.operation != "artifacts" && input.operation != "jobs" {
		return r.URL.RawQuery == "" && !r.URL.ForceQuery
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery {
		return false
	}
	input.limit = 20
	for key, list := range values {
		if len(list) != 1 {
			return false
		}
		switch key {
		case "limit":
			n, err := strconv.Atoi(list[0])
			if err != nil || n < 1 || n > 50 || strconv.Itoa(n) != list[0] {
				return false
			}
			input.limit = n
		case "after":
			if !validTerminalFileUUID(list[0]) {
				return false
			}
			input.after = list[0]
		default:
			return false
		}
	}
	return true
}

func otaRequiresAccept(operation string) bool {
	switch operation {
	case "publish", "preview", "create", "request", "approve":
		return true
	default:
		return false
	}
}

func dispatchOTAManagement(w http.ResponseWriter, r *http.Request, next http.Handler, st store.Store) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	enabled, _ := r.Context().Value(otaManagementKey{}).(*otaFeature)
	input, methods := parseOTAManagementRoute(r)
	if enabled == nil || !enabled.read || methods == "" {
		http.NotFound(w, r)
		return
	}
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	if !oneOfConsoleTabs(method, strings.Split(methods, ", ")...) {
		w.Header().Set("Allow", methods)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此 OTA 操作")
		return
	}
	write := r.Method == http.MethodPost
	digest := accountCookieDigest(r)
	if digest == "" || len(r.Header.Values("X-Device-ID")) != 0 ||
		len(r.Header.Values("X-Device-Token")) != 0 {
		writeOTAError(w, store.ErrOTAUnauthenticated)
		return
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeOTAError(w, store.ErrOTAForbidden)
		return
	}
	if !otaPageInput(r, &input) {
		writeOTAError(w, store.ErrOTAInvalid)
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if write && input.operation != "preview" {
		if len(keys) != 1 || !validTerminalFileUUID(keys[0]) {
			writeOTAError(w, store.ErrOTAInvalid)
			return
		}
		input.idemKey = keys[0]
	} else if len(keys) != 0 {
		writeOTAError(w, store.ErrOTAInvalid)
		return
	}
	actor := dashboardAuthCookieUser(r, st)
	if actor == nil || actor.ShareScope != nil {
		writeOTAError(w, store.ErrOTAUnauthenticated)
		return
	}
	if !enabled.accept && otaRequiresAccept(input.operation) {
		writeOTAError(w, store.ErrOTAUnavailable)
		return
	}
	input.userID = actor.ID
	ctx := store.WithOTADashboardSession(r.Context(), digest)
	ctx = context.WithValue(ctx, otaManagementRequestKey{}, input)
	next.ServeHTTP(w, r.WithContext(ctx))
}

func (srv *Server) registerOTAManagement(mux *http.ServeMux) {
	mux.HandleFunc(otaManagementPath, srv.serveOTAManagement)
	mux.HandleFunc(otaManagementPath+"/", srv.serveOTAManagement)
}

func writeOTAError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrOTAUnauthenticated), errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用控制台人工登录会话")
	case errors.Is(err, store.ErrOTAForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前会话无此 OTA 操作权限")
	case errors.Is(err, store.ErrOTANotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "当前 OTA 对象不可见或不存在")
	case errors.Is(err, store.ErrOTAInvalid):
		writeError(w, http.StatusBadRequest, "OTA_INVALID", "OTA 请求无效")
	case errors.Is(err, store.ErrOTAConflict), errors.Is(err, store.ErrOTADeviceBusy):
		writeError(w, http.StatusConflict, "OTA_CONFLICT", "OTA 状态、版本或请求已变化")
	default:
		writeError(w, http.StatusServiceUnavailable, "OTA_UNAVAILABLE", "OTA 的信任、时间或存储暂不可用")
	}
}

func readOTAJSON[T any](w http.ResponseWriter, r *http.Request, fields ...string) (T, error) {
	var result T
	media, args, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(args) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return result, store.ErrOTAInvalid
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	if err != nil || !strictPolicyJSON(raw) {
		return result, store.ErrOTAInvalid
	}
	var shape map[string]json.RawMessage
	if json.Unmarshal(raw, &shape) != nil || len(shape) != len(fields) {
		return result, store.ErrOTAInvalid
	}
	for _, name := range fields {
		if value, exists := shape[name]; !exists || string(value) == "null" {
			return result, store.ErrOTAInvalid
		}
	}
	if json.Unmarshal(raw, &result) != nil {
		return result, store.ErrOTAInvalid
	}
	return result, nil
}

func otaRowVersion(raw string) (int64, bool) {
	v, err := strconv.ParseInt(raw, 10, 64)
	return v, err == nil && v > 0 && strconv.FormatInt(v, 10) == raw
}

var otaLocalStamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$`)
var otaZoneName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*$`)

type otaJobWire struct {
	FileID        string   `json:"file_id"`
	Devices       []string `json:"device_ids"`
	WindowStart   string   `json:"window_start"`
	WindowEnd     string   `json:"window_end"`
	Zone          string   `json:"iana_zone"`
	BatchSize     int      `json:"batch_size"`
	PreviewDigest string   `json:"preview_digest"`
}

func (wire otaJobWire) input() (store.OTAJobInput, error) {
	if len(wire.Zone) > 128 || wire.Zone == "Local" || !otaZoneName.MatchString(wire.Zone) || !validTerminalFileUUID(wire.FileID) ||
		wire.BatchSize < 1 || wire.BatchSize > 5 || len(wire.Devices) < 1 || len(wire.Devices) > 100 {
		return store.OTAJobInput{}, store.ErrOTAInvalid
	}
	zone, err := time.LoadLocation(wire.Zone)
	if err != nil {
		return store.OTAJobInput{}, store.ErrOTAInvalid
	}
	parse := func(raw string) (time.Time, bool) {
		t, err := time.Parse(time.RFC3339, raw)
		return t, err == nil && otaLocalStamp.MatchString(raw) &&
			t.In(zone).Format("2006-01-02T15:04:05-07:00") == raw
	}
	start, startOK := parse(wire.WindowStart)
	end, endOK := parse(wire.WindowEnd)
	if !startOK || !endOK || !start.Before(end) {
		return store.OTAJobInput{}, store.ErrOTAInvalid
	}
	seen := make(map[string]bool, len(wire.Devices))
	for _, id := range wire.Devices {
		if seen[id] || len(id) > 100 || !validManagementDeviceID(id) {
			return store.OTAJobInput{}, store.ErrOTAInvalid
		}
		seen[id] = true
	}
	return store.OTAJobInput{ArtifactID: wire.FileID, DeviceIDs: wire.Devices, WindowStart: start,
		WindowEnd: end, IANATimeZone: wire.Zone, BatchSize: wire.BatchSize}, nil
}

func otaDigest(raw string) ([32]byte, bool) {
	var result [32]byte
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != len(result) || hex.EncodeToString(decoded) != raw {
		return result, false
	}
	copy(result[:], decoded)
	return result, true
}

func (srv *Server) serveOTAManagement(w http.ResponseWriter, r *http.Request) {
	input, ok := r.Context().Value(otaManagementRequestKey{}).(otaManagementRequest)
	if !ok {
		http.NotFound(w, r)
		return
	}
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		writeOTAError(w, store.ErrOTAUnavailable)
		return
	}
	if input.operation == "publish" {
		srv.handleOTAPublish(w, r, pg, input.userID, input.idemKey)
		return
	}
	if input.operation == "create" || input.operation == "request" {
		srv.submitNativeOTAOperation(w, r, input)
		return
	}
	if input.operation == "approve" {
		actor, ok := srv.operationBrowserActor(w, r)
		if !ok {
			return
		}
		id, verb, err := pg.OTAOperationRequestForApproval(r.Context(), actor, input.id, input.child)
		if err != nil {
			if errors.Is(err, store.ErrOTANotFound) {
				writeOTAError(w, err)
			} else {
				writeOperationError(w, err)
			}
			return
		}
		srv.handleOperationVerbMutation(w, r, id, "approve", "native", verb)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	value, status, err := runOTAManagement(w, r.WithContext(ctx), pg, input, srv.ota.accept)
	if err != nil {
		writeOTAError(w, err)
		return
	}
	writeJSON(w, status, value)
}

var otaJobFields = []string{"file_id", "device_ids", "window_start", "window_end", "iana_zone", "batch_size"}

type otaMutationWire struct {
	Version         string `json:"expected_job_version"`
	ArtifactVersion string `json:"expected_row_version"`
	Reason          string `json:"reason_code"`
	Phase           string `json:"phase"`
	AttemptID       string `json:"attempt_id"`
}

func runOTAManagement(w http.ResponseWriter, r *http.Request, pg *store.PGStore, input otaManagementRequest, accept bool) (any, int, error) {
	ctx := r.Context()
	switch input.operation {
	case "artifacts":
		rows, err := pg.ListOTAArtifacts(ctx, input.userID, input.limit+1, input.after)
		if err != nil {
			return nil, 0, err
		}
		capabilities, err := pg.ReadOTAActionCapabilities(ctx, input.userID)
		if err != nil {
			return nil, 0, err
		}
		list, cursor := otaListPage(rows, input.limit, func(row store.OTAArtifact) string { return row.ID },
			func(row store.OTAArtifact) otaArtifactView { return otaViewArtifact(row, accept) })
		return map[string]any{"items": list, "next_after": cursor, "can_publish": accept && capabilities.CanPublish}, http.StatusOK, nil
	case "artifact":
		row, err := pg.ReadOTAArtifact(ctx, input.userID, input.id)
		return otaViewArtifact(row, accept), http.StatusOK, err
	case "jobs":
		rows, err := pg.ListOTAJobs(ctx, input.userID, input.limit+1, input.after)
		if err != nil {
			return nil, 0, err
		}
		capabilities, err := pg.ReadOTAActionCapabilities(ctx, input.userID)
		if err != nil {
			return nil, 0, err
		}
		list, cursor := otaListPage(rows, input.limit, func(row store.OTAJob) string { return row.ID }, otaViewJob)
		return map[string]any{"items": list, "next_after": cursor, "can_create": accept && capabilities.CanCreate}, http.StatusOK, nil
	case "job":
		row, err := pg.ReadOTAJob(ctx, input.userID, input.id)
		view := otaViewJobDetail(row, accept)
		if err != nil {
			return view, http.StatusOK, err
		}
		digest, err := hex.DecodeString(accountCookieDigest(r))
		if err != nil || len(digest) != 32 {
			return view, http.StatusOK, nil
		}
		credential := store.RBACManagementActor{ActorUserID: input.userID}
		copy(credential.SessionDigest[:], digest)
		for i := range view.Approvals {
			if view.Approvals[i].CanApprove {
				id, _ := pg.ReadOTAPhaseReviewLink(ctx, credential, view.Approvals[i].ID)
				view.Approvals[i].OperationRequestID = id
				view.Approvals[i].CanApprove = id != ""
			}
		}
		return view, http.StatusOK, nil
	case "target":
		row, err := pg.ReadOTATarget(ctx, input.userID, input.id, input.child)
		return otaViewTargetDetail(row, accept), http.StatusOK, err
	case "preview":
		return runOTAJobInput(w, r, pg, input)
	case "revoke", "stop":
		return runOTAMutation(w, r, pg, input, accept)
	default:
		return nil, 0, store.ErrOTANotFound
	}
}

func runOTAJobInput(w http.ResponseWriter, r *http.Request, pg *store.PGStore, input otaManagementRequest) (any, int, error) {
	wire, err := readOTAJSON[otaJobWire](w, r, otaJobFields...)
	if err != nil {
		return nil, 0, err
	}
	draft, err := wire.input()
	if err != nil {
		return nil, 0, err
	}
	row, err := pg.PreviewOTAJob(r.Context(), input.userID, draft)
	if err != nil {
		return nil, 0, err
	}
	capabilities, err := pg.ReadOTAActionCapabilities(r.Context(), input.userID)
	return otaViewPreview(row, capabilities.CanCreate), http.StatusOK, err
}

func (srv *Server) submitNativeOTAOperation(w http.ResponseWriter, r *http.Request, route otaManagementRequest) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var body operationSubmitInput
	if !readOperationJSON(w, r, &body) {
		return
	}
	proof, ok := decodeOperationProof(actor, body.Proof)
	if !ok || hex.EncodeToString(proof.CandidateSHA[:]) != body.PreviewSHA ||
		strconv.FormatInt(proof.PolicyVersion, 10) != body.PolicyVersion || strconv.FormatInt(proof.AuthzVersion, 10) != body.AuthzVersion {
		writeOperationError(w, store.ErrOperationConflict)
		return
	}
	in := proof.Input
	if body.Verb != "" || body.Kind != "" || body.ObjectID != "" || body.Source != "" || body.DraftID != "" ||
		body.ThreadID != "" || body.SourceOrdinal != 0 || len(body.DeviceIDs) != 0 || len(body.Input) != 0 ||
		in.Source != "native" || store.OperationVerbKind(in.Verb) != store.OperationOTA {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	if route.operation == "create" && in.Verb != store.OperationOTAStage ||
		route.operation == "request" && (in.Verb == store.OperationOTAStage || in.ObjectID != route.id) {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	srv.submitOperationWithProof(w, r, actor, in, proof, route.idemKey)
}

func runOTAMutation(w http.ResponseWriter, r *http.Request, pg *store.PGStore, input otaManagementRequest, accept bool) (any, int, error) {
	if input.operation == "revoke" {
		wire, err := readOTAJSON[otaMutationWire](w, r, "expected_row_version", "reason_code")
		version, valid := otaRowVersion(wire.ArtifactVersion)
		if err != nil || !valid || wire.Reason != "TRUST_REVOKED" {
			return nil, 0, store.ErrOTAInvalid
		}
		row, err := pg.RevokeOTAArtifact(r.Context(), input.userID, input.id, version, wire.Reason, input.idemKey)
		return otaViewArtifact(row, accept), http.StatusOK, err
	}
	if input.operation == "stop" {
		wire, err := readOTAJSON[otaMutationWire](w, r, "expected_job_version", "reason_code")
		version, valid := otaRowVersion(wire.Version)
		if err != nil || !valid || wire.Reason != "OPERATOR_STOP" {
			return nil, 0, store.ErrOTAInvalid
		}
		row, err := pg.StopOTAJob(r.Context(), input.userID, input.id, store.OTAStopInput{
			ExpectedJobVersion: version, Reason: wire.Reason, IdempotencyKey: input.idemKey})
		return otaViewJob(row), http.StatusOK, err
	}
	return nil, 0, store.ErrOTANotFound
}
