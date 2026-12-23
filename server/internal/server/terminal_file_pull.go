package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type terminalFileManagement struct {
	store   store.TerminalFileStore
	files   *TerminalFilePullStorage
	carrier *TerminalFilePullCarrier
}

type terminalFileStoreCarrier struct {
	authority store.ScopeAuthority
	store     store.TerminalFileStore
}

// EnableTerminalFilePull installs the same authority and carrier for the
// management routes and the independently authenticated device service.
func (srv *Server) EnableTerminalFilePull(files *TerminalFilePullStorage) (*TerminalFilePullCarrier, error) {
	db, supported := srv.store.(store.TerminalFileStore)
	authority, scoped := srv.store.(store.ScopeAuthority)
	if files == nil || !supported || !scoped || !srv.unifiedDashboard {
		return nil, errors.New("terminal file pull requires private storage and the unified scoped dashboard")
	}
	carrier, err := NewTerminalFilePullCarrier(TerminalFilePullCarrierConfig{
		Enrollment: srv.store, Backend: terminalFileStoreCarrier{authority, db},
	})
	if err != nil {
		return nil, err
	}
	srv.terminalFiles = &terminalFileManagement{store: db, files: files, carrier: carrier}
	return carrier, nil
}

func (b terminalFileStoreCarrier) ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error) {
	var command *v1.Command
	var reserveErr error
	err := b.authority.WithScopeAuthority(ctx, false, func() {
		command, reserveErr = b.store.ReserveTerminalFileCommand(ctx, deviceID, generation)
	})
	if err != nil {
		return nil, err
	}
	return command, terminalFileCarrierError(reserveErr)
}

func (b terminalFileStoreCarrier) FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID string, state TerminalFileDeliveryState) error {
	return terminalFileCarrierError(b.store.FinishTerminalFileDelivery(ctx, deviceID, generation, commandID, string(state)))
}

func (b terminalFileStoreCarrier) RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error {
	var recordErr error
	err := b.authority.WithScopeAuthority(ctx, false, func() {
		recordErr = b.store.RecordTerminalFileReceipt(ctx, deviceID, generation, result, digest, ValidateTerminalFileReceipt)
	})
	if err != nil {
		return err
	}
	return terminalFileCarrierError(recordErr)
}

func (srv *Server) registerTerminalFileManagement(mux *http.ServeMux) {
	devices := dashboardDevicesPath + "/{device_id}/"
	for _, pattern := range []string{
		"POST " + devices + terminalFileListingsResource,
		"GET " + devices + terminalFileListingsResource + "/{listing_id}",
		"POST " + devices + terminalFilePullsResource,
		"GET " + terminalFilePullManagementPath,
		"GET " + terminalFilePullManagementPath + "/{pull_id}",
		"GET " + terminalFilePullManagementPath + "/{pull_id}/audit",
		"GET " + terminalFilePullManagementPath + "/{pull_id}/preview",
		"DELETE " + terminalFilePullManagementPath + "/{pull_id}",
	} {
		mux.HandleFunc(pattern, srv.handleTerminalFileManagement)
	}
	mux.HandleFunc("GET "+terminalFilePullManagementPath+"/{pull_id}/download", srv.handleTerminalFileDownload)
}

func terminalFilePullStage(v string) bool {
	return oneOfConsoleTabs(v, "sent", "packing", "uploading", "ready", "failed", "expired")
}

func terminalFileManagementEnabled(w http.ResponseWriter, m *terminalFileManagement) bool {
	if m == nil || m.carrier == nil || !m.carrier.available() {
		writeError(w, http.StatusServiceUnavailable, "TERMINAL_FILE_PULL_DISABLED", "终端文件暂未启用")
		return false
	}
	return true
}

func (srv *Server) handleTerminalFileManagement(w http.ResponseWriter, r *http.Request) {
	input, ok := r.Context().Value(terminalFileHTTPKey{}).(terminalFileHTTP)
	if !ok || r.Context().Value(managementCookieKey{}) != true || UserFromContext(r) == nil || input.digest != credentialDigest(r) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return
	}
	m := srv.terminalFiles
	if !terminalFileManagementEnabled(w, m) {
		return
	}
	actor, deviceID, pullID := UserFromContext(r).ID, r.PathValue("device_id"), r.PathValue("pull_id")
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	switch input.op {
	case filePullCreateListing:
		srv.createTerminalFileListing(w, r.WithContext(ctx), actor, deviceID, input.body)
	case filePullReadListing:
		listing, err := m.store.GetTerminalFileListing(ctx, actor, deviceID, r.PathValue("listing_id"))
		if listing.Entries == nil {
			listing.Entries = []store.TerminalFileEntry{}
		}
		writeTerminalFileResult(w, http.StatusOK, listing, err)
	case filePullCreate:
		srv.createTerminalFilePull(w, r.WithContext(ctx), actor, deviceID, input.body)
	case filePullList:
		q, ok := parseTerminalFilePullQuery(r, false)
		if !ok {
			invalidTerminalFileTarget(w)
			return
		}
		page, err := m.store.ListTerminalFilePulls(ctx, actor, q)
		items := make([]terminalFileWebJob, 0, len(page.Items))
		for _, job := range page.Items {
			items = append(items, terminalFileWebJobFor(job))
		}
		writeTerminalFileResult(w, http.StatusOK, struct {
			store.TerminalFilePullPage
			Items []terminalFileWebJob `json:"items"`
		}{page, items}, err)
	case filePullDetail:
		job, err := m.store.GetTerminalFilePull(ctx, actor, pullID)
		writeTerminalFileResult(w, http.StatusOK, terminalFileWebJobFor(job), err)
	case filePullAudit:
		q, ok := parseTerminalFilePullQuery(r, true)
		if !ok {
			invalidTerminalFileTarget(w)
			return
		}
		page, err := m.store.ListTerminalFilePullAudit(ctx, actor, pullID, q.Page, q.PageSize)
		if page.Items == nil {
			page.Items = []store.TerminalFileAuditEvent{}
		}
		writeTerminalFileResult(w, http.StatusOK, page, err)
	case filePullPreview:
		srv.handleTerminalFilePreview(w, r.WithContext(ctx), actor, pullID)
	case filePullDelete:
		err := m.store.DeleteTerminalFilePull(ctx, actor, pullID)
		writeTerminalFileResult(w, http.StatusAccepted, map[string]any{"pull_id": pullID, "cleanup_pending": true}, err)
	}
}

type terminalFileWebJob struct {
	store.TerminalFilePullJob
	FileName string `json:"file_name,omitempty"`
}

func terminalFileWebJobFor(job store.TerminalFilePullJob) terminalFileWebJob {
	item := terminalFileWebJob{TerminalFilePullJob: job}
	if job.PreviewAllowed && len(job.Manifest) > 0 {
		item.FileName = terminalFileDownloadName(job)
	}
	return item
}

func terminalFileRequestFields(body []byte, out any, allowed ...string) bool {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil || raw == nil {
		return false
	}
	for key, value := range raw {
		if !oneOfConsoleTabs(key, allowed...) || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	return json.Unmarshal(body, out) == nil
}

func terminalFileIdempotency(r *http.Request, required bool) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) == 0 {
		return "", !required
	}
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 128 ||
		strings.IndexFunc(values[0], func(r rune) bool { return r < 0x21 || r > 0x7e || r == ',' }) >= 0 {
		return "", false
	}
	return values[0], true
}

func (srv *Server) createTerminalFileListing(w http.ResponseWriter, r *http.Request, actor, deviceID string, raw []byte) {
	input := struct {
		PolicyID string `json:"policy_id"`
		Query    string `json:"q"`
	}{}
	key, ok := terminalFileIdempotency(r, false)
	if !ok || !terminalFileRequestFields(raw, &input, "policy_id", "q") ||
		!validTerminalFileUUID(input.PolicyID) || !validTerminalFileQuery(input.Query) {
		invalidTerminalFileTarget(w)
		return
	}
	if _, allowed := srv.scopedDevice(w, r, deviceID); !allowed {
		return
	}
	m := srv.terminalFiles
	preflight := m.carrier.Preflight(r.Context(), deviceID)
	listing, err := m.store.CreateTerminalFileListing(r.Context(), store.TerminalFileListingRequest{
		ActorID: actor, DeviceID: deviceID, PolicyID: input.PolicyID, Query: input.Query, IdempotencyKey: key,
		Preflight: func() error { return preflight },
	})
	writeTerminalFileResult(w, http.StatusAccepted, map[string]any{
		"listing_id": listing.ListingID, "status": listing.Status, "deadline_at": listing.DeadlineAt,
	}, err)
}

func (srv *Server) createTerminalFilePull(w http.ResponseWriter, r *http.Request, actor, deviceID string, raw []byte) {
	input := struct {
		PolicyID  string   `json:"policy_id"`
		ListingID string   `json:"listing_id"`
		EntryIDs  []string `json:"entry_ids"`
		ZIP       *bool    `json:"zip"`
		Reason    string   `json:"reason"`
	}{}
	key, ok := terminalFileIdempotency(r, true)
	if !ok || !terminalFileRequestFields(raw, &input, "policy_id", "listing_id", "entry_ids", "zip", "reason") ||
		!validTerminalFileUUID(input.PolicyID) || !validTerminalFileUUID(input.ListingID) {
		invalidTerminalFileTarget(w)
		return
	}
	reason := strings.TrimSpace(input.Reason)
	if n := utf8.RuneCountInString(reason); n < 1 || n > 240 ||
		strings.IndexFunc(input.Reason, unicode.IsControl) >= 0 {
		writeError(w, http.StatusBadRequest, "INVALID_REASON", "请填写 1–240 字符的拉取原因")
		return
	}
	if input.ZIP == nil || len(input.EntryIDs) == 0 || len(input.EntryIDs) > terminalFileMaxSelected ||
		len(input.EntryIDs) > 1 && !*input.ZIP {
		writeError(w, http.StatusBadRequest, "INVALID_SELECTION", "文件选择或归档方式无效")
		return
	}
	seen := make(map[string]bool, len(input.EntryIDs))
	for _, id := range input.EntryIDs {
		if !validTerminalFileUUID(id) || seen[id] {
			writeError(w, http.StatusBadRequest, "INVALID_SELECTION", "文件选择无效")
			return
		}
		seen[id] = true
	}
	if _, allowed := srv.scopedDevice(w, r, deviceID); !allowed {
		return
	}
	m := srv.terminalFiles
	preflight := m.carrier.Preflight(r.Context(), deviceID)
	job, err := m.store.CreateTerminalFilePull(r.Context(), store.TerminalFilePullRequest{
		ActorID: actor, DeviceID: deviceID, PolicyID: input.PolicyID, ListingID: input.ListingID,
		Reason: reason, IdempotencyKey: key, EntryIDs: input.EntryIDs, ZIP: *input.ZIP,
		Preflight: func() error { return preflight },
	})
	writeTerminalFileResult(w, http.StatusAccepted, map[string]any{
		"pull_id": job.PullID, "stage": job.Stage, "stage_version": strconv.FormatInt(job.StageVersion, 10), "created_at": job.CreatedAt,
	}, err)
}

func parseTerminalFilePullQuery(r *http.Request, auditOnly bool) (store.TerminalFilePullQuery, bool) {
	if len(r.URL.RawQuery) > 2048 || r.URL.ForceQuery {
		return store.TerminalFilePullQuery{}, false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return store.TerminalFilePullQuery{}, false
	}
	for key, entries := range values {
		if len(entries) != 1 || key != "page" && key != "page_size" &&
			(auditOnly || !oneOfConsoleTabs(key, "device_id", "org_node_id", "q", "stage")) {
			return store.TerminalFilePullQuery{}, false
		}
	}
	page, size, ok := organizationPagination(values)
	if values.Has("page") && values.Get("page") != strconv.Itoa(page) ||
		values.Has("page_size") && values.Get("page_size") != strconv.Itoa(size) {
		return store.TerminalFilePullQuery{}, false
	}
	q := store.TerminalFilePullQuery{
		DeviceID: values.Get("device_id"), OrgNodeID: values.Get("org_node_id"),
		Search: strings.TrimSpace(values.Get("q")), Stage: values.Get("stage"), Page: page, PageSize: size,
	}
	valid := ok && page <= 1000000 && (!values.Has("device_id") || validManagementDeviceID(q.DeviceID)) &&
		(!values.Has("org_node_id") || validOrganizationNodeID(q.OrgNodeID)) && validOrganizationSearch(values.Get("q")) &&
		(!values.Has("stage") || terminalFilePullStage(q.Stage))
	return q, valid
}

func invalidTerminalFileTarget(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "INVALID_TARGET", "终端文件请求或标识无效")
}

func writeTerminalFileResult(w http.ResponseWriter, status int, body any, err error) {
	if err != nil {
		writeTerminalFileError(w, err)
		return
	}
	writeJSON(w, status, body)
}
