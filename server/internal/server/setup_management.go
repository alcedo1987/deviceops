package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type setupCodeView struct {
	store.SetupCode
	Organization string `json:"organization"`
}

type setupKitView struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func setupKitProjection(kit *store.SetupArtifact) *setupKitView {
	if kit == nil {
		return nil
	}
	return &setupKitView{Name: kit.Name, Version: kit.ArtifactVersion, SHA256: kit.SHA256, Size: kit.Size}
}

func setupOrgLabel(path []store.LabelValue) string {
	labels := make([]string, 0, len(path))
	for _, label := range path {
		labels = append(labels, label.Value)
	}
	return strings.Join(labels, " / ")
}

type setupSessionView struct {
	SessionID         string        `json:"install_session_id"`
	Platform          string        `json:"platform"`
	Stage             string        `json:"stage"`
	Version           int64         `json:"version"`
	UpdatedAt         time.Time     `json:"updated_at"`
	ExpiresAt         time.Time     `json:"expires_at"`
	ApprovedAt        *time.Time    `json:"approved_at,omitempty"`
	FirstHeartbeatAt  *time.Time    `json:"first_heartbeat_at,omitempty"`
	FailureCode       string        `json:"failure_code,omitempty"`
	CodeID            string        `json:"code_id,omitempty"`
	OrgNodeID         string        `json:"org_node_id,omitempty"`
	Organization      string        `json:"organization,omitempty"`
	DeviceID          string        `json:"device_id,omitempty"`
	Kit               *setupKitView `json:"kit,omitempty"`
	RequiresShortCode bool          `json:"requires_short_code,omitempty"`
}

func setupSessionProjection(row store.SetupSession, management bool) setupSessionView {
	view := setupSessionView{
		SessionID: row.SessionID, Platform: row.Platform, Stage: row.Stage, Version: row.Version,
		UpdatedAt: row.UpdatedAt, ExpiresAt: row.ExpiresAt, ApprovedAt: row.ApprovedAt,
		FirstHeartbeatAt: row.FirstHeartbeatAt, FailureCode: row.FailureCode,
	}
	if management {
		view.CodeID = row.CodeID
		view.OrgNodeID = row.OrgNodeID
		view.Organization = setupOrgLabel(row.OrgPath)
		view.DeviceID = row.DeviceID
		view.Kit = setupKitProjection(row.Kit)
		view.RequiresShortCode = row.Stage == "pending" && row.ApprovedAt == nil
	}
	return view
}

func setupKitCatalogProjection(kit store.SetupArtifact) map[string]any {
	return map[string]any{
		"file_id": kit.FileID, "file_name": kit.Name, "file_size": kit.Size, "sha256": kit.SHA256,
		"artifact_version": kit.ArtifactVersion, "platform": kit.Platform, "purpose": "installer_bundle",
		"updated_at": kit.UpdatedAt, "setup_only": true, "purpose_source": "explicit",
	}
}

func (srv *Server) setupManagementAction(w http.ResponseWriter, r *http.Request, actor string, parts []string) {
	if parts[0] == "kits" && r.Method == http.MethodPost {
		if _, ok := setupQuery(r); !ok {
			setupError(w, store.ErrSetupInvalid, false)
			return
		}
		srv.uploadSetupFile(w, r)
		return
	}
	if r.Method == http.MethodGet {
		srv.setup.managementRead(w, r, actor, parts)
		return
	}
	if _, ok := setupQuery(r); !ok {
		setupError(w, store.ErrSetupInvalid, false)
		return
	}
	switch parts[0] {
	case "codes":
		if len(parts) == 1 {
			var in store.SetupIssue
			if !setupJSON(w, r, &in) {
				return
			}
			code, err := srv.setup.store.Issue(r.Context(), actor, in)
			setupResponse(w, http.StatusCreated, setupCodeView{code, setupOrgLabel(code.OrgPath)}, err, false)
			return
		}
		var in struct {
			ExpectedVersion int64 `json:"expected_version"`
		}
		if !setupJSON(w, r, &in) {
			return
		}
		err := srv.setup.store.Revoke(r.Context(), actor, parts[1], in.ExpectedVersion)
		setupResponse(w, http.StatusOK, map[string]bool{"revoked": true}, err, false)
	case "sessions":
		var in store.SetupApproval
		if !setupJSON(w, r, &in) {
			return
		}
		n, err := srv.setup.store.Approve(r.Context(), actor, in)
		setupResponse(w, http.StatusOK, map[string]int{"approved": n}, err, false)
	}
}

func setupListWindow(q url.Values) (int, int, bool) {
	page, pageOK := setupPage(q, "page", 1)
	size, sizeOK := setupPage(q, "page_size", 20)
	return page, size, pageOK && sizeOK && (size == 10 || size == 20 || size == 50)
}

func setupSlice[T any](items []T, page, size int) []T {
	start := min((page-1)*size, len(items))
	return items[start:min(start+size, len(items))]
}

func setupEventProjection(events []store.SetupEvent) []store.SetupEvent {
	if events == nil {
		return []store.SetupEvent{}
	}
	return events
}

func (s *setupHTTP) managementRead(w http.ResponseWriter, r *http.Request, actor string, parts []string) {
	ctx := r.Context()
	switch parts[0] {
	case "codes":
		q, ok := setupQuery(r, "page", "page_size")
		page, size, windowOK := setupListWindow(q)
		if !ok || !windowOK {
			setupError(w, store.ErrSetupInvalid, false)
			return
		}
		items, err := s.store.ListCodes(ctx, actor)
		views := make([]setupCodeView, 0, len(items))
		for _, code := range items {
			views = append(views, setupCodeView{code, setupOrgLabel(code.OrgPath)})
		}
		setupResponse(w, http.StatusOK, map[string]any{"items": setupSlice(views, page, size), "total": len(views), "page": page, "page_size": size}, err, false)
	case "kits":
		q, ok := setupQuery(r, "org_node_id", "platform", "page", "page_size")
		page, size, windowOK := setupListWindow(q)
		if !ok || !windowOK || !setupValidSHA(q.Get("org_node_id")) {
			setupError(w, store.ErrSetupInvalid, false)
			return
		}
		items, err := s.store.ListKits(ctx, actor, q.Get("org_node_id"))
		views := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if p := q.Get("platform"); p == "" || p == item.Platform {
				views = append(views, setupKitCatalogProjection(item))
			}
		}
		setupResponse(w, http.StatusOK, map[string]any{"items": setupSlice(views, page, size), "total": len(views), "page": page, "page_size": size}, err, false)
	case "sessions":
		if len(parts) == 2 {
			q, valid := setupQuery(r, "after")
			after, afterOK := setupAfter(q)
			if !valid || !afterOK {
				setupError(w, store.ErrSetupInvalid, false)
				return
			}
			item, err := s.store.Session(ctx, actor, parts[1], after)
			setupResponse(w, http.StatusOK, map[string]any{
				"session": setupSessionProjection(item, true), "events": setupEventProjection(item.Events),
			}, err, false)
			return
		}
		q, valid := setupQuery(r, "stage", "org_node_id", "code_id", "platform", "q", "page", "page_size")
		page, size, windowOK := setupListWindow(q)
		if !valid || !windowOK {
			setupError(w, store.ErrSetupInvalid, false)
			return
		}
		result, err := s.store.ListSessions(ctx, actor, store.SetupSessionFilter{
			Stage: q.Get("stage"), OrgNodeID: q.Get("org_node_id"), CodeID: q.Get("code_id"),
			Platform: q.Get("platform"), Query: q.Get("q"), Page: page, PageSize: size,
		})
		views := make([]setupSessionView, 0, len(result.Sessions))
		for _, item := range result.Sessions {
			views = append(views, setupSessionProjection(item, true))
		}
		setupResponse(w, http.StatusOK, map[string]any{
			"items": views, "total": result.Total, "counts": result.Counts, "page": page, "page_size": size,
		}, err, false)
	}
}
