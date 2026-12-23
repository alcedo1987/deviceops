package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const draftTestThread = "3796c91b-508a-40be-96bb-5177fc210fa7"
const draftTestID = "bfc62580-5383-45a5-846c-e10c1c676630"

func TestJarvisActionDraftPreviewCapabilities(t *testing.T) {
	draft := store.JarvisActionDraft{ID: draftTestID, State: "DRAFTED", SameSession: true, AllowedActions: []string{"preview", "cancel", "confirm"}}
	for _, tc := range []struct {
		name string
		caps map[string]bool
		want []string
	}{
		{"closed preview", map[string]bool{"cancel": true, "confirm": true}, []string{"cancel"}},
		{"read only", map[string]bool{"read": true}, []string{}},
		{"preview only", map[string]bool{"preview": true, "cancel": true}, []string{"preview", "cancel"}},
		{"handoff", map[string]bool{"preview": true, "cancel": true, "confirm": true}, []string{"preview", "cancel", "confirm"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := jarvisDraftViewWithCapabilities(draft, tc.caps)
			if !slices.Equal(view.AllowedActions, tc.want) {
				t.Fatalf("actions = %v, want %v", view.AllowedActions, tc.want)
			}
		})
	}
}

func TestJarvisActionDraftRoutes(t *testing.T) {
	root := jarvisAgentRoot + "/threads/" + draftTestThread + "/action-drafts"
	review := jarvisAgentRoot + "/action-draft-reviews"
	table := []struct {
		method, path, action string
		review, collection   bool
	}{
		{"POST", root, store.RBACActionDraftCreate, false, false},
		{"GET", root, store.RBACActionDraftRead, false, true},
		{"GET", root + "/" + draftTestID, store.RBACActionDraftRead, false, false},
		{"GET", root + "/" + draftTestID + "/preview", store.RBACActionDraftRead, false, false},
		{"POST", root + "/" + draftTestID + "/confirm", store.RBACActionDraftConfirm, false, false},
		{"POST", root + "/" + draftTestID + "/cancel", store.RBACActionDraftCancel, false, false},
		{"GET", review, store.RBACActionDraftApprove, true, true},
		{"GET", review + "/" + draftTestID + "/preview", store.RBACActionDraftApprove, true, false},
		{"POST", review + "/" + draftTestID + "/decision", store.RBACActionDraftApprove, true, false},
	}
	for _, item := range table {
		methods := []string{item.method}
		if item.method == http.MethodGet {
			methods = append(methods, http.MethodHead)
		}
		for _, method := range methods {
			r := httptest.NewRequest(method, item.path, nil)
			parsed, ok := parseJarvisAgentRoute(r)
			if !ok || parsed.draft.action != item.action || parsed.draft.review != item.review ||
				(parsed.draft.resolver == store.RBACResolveCollection) != item.collection || !jarvisDraftRouteRegistered(r, parsed.draft) {
				t.Fatalf("%s %s did not align with the registry", method, item.path)
			}
			mutant := parsed.draft
			mutant.action = "agent.thread.write"
			if jarvisDraftRouteRegistered(r, mutant) {
				t.Fatal("accepted a mismatched parser action")
			}
		}
	}
	var entries int
	for _, route := range store.RBACRoutes() {
		if route.Family != store.RBACFamilyActionDraft && route.Family != store.RBACFamilyDraftReview {
			continue
		}
		entries++
		if route.CustomAssignable != (route.Family == store.RBACFamilyActionDraft) || route.AllowDelegatedRead ||
			route.Family == store.RBACFamilyDraftReview && len(route.Roles) != 0 ||
			route.Family == store.RBACFamilyActionDraft && strings.Join(route.Roles, ",") != "admin,operator" {
			t.Fatalf("unexpected draft registry grants: %+v", route)
		}
	}
	if entries != len(table) {
		t.Fatalf("registry contains %d Draft routes, want %d", entries, len(table))
	}
	for _, item := range []struct{ method, path string }{
		{"HEAD", root + "/" + draftTestID + "/confirm"}, {"DELETE", root + "/" + draftTestID}, {"GET", root + "/invalid"},
		{"GET", root + "/"}, {"GET", root + "/../action-drafts"}, {"GET", root + "//" + draftTestID},
		{"GET", strings.Replace(root, "action-drafts", "action-%64rafts", 1)},
		{"POST", review}, {"GET", review + "/" + draftTestID + "/decision"},
	} {
		r := httptest.NewRequest(item.method, item.path, nil)
		if _, ok := parseJarvisAgentRoute(r); ok {
			t.Fatalf("malformed method or path admitted: %s %s", item.method, item.path)
		}
	}
}

func TestJarvisActionDraftBrowserFence(t *testing.T) {
	srv := NewServer(nil, nil, "")
	srv.EnableUnifiedDashboard()
	root := jarvisAgentRoot + "/threads/" + draftTestThread + "/action-drafts"
	for _, item := range []struct {
		name, site, origin string
		edit               func(*http.Request)
		path               string
		status             int
		code               string
	}{
		{name: "disabled", site: "same-origin", origin: "http://example.com", path: root, status: 503, code: "DRAFT_DISABLED"},
		{name: "missing fetch site", origin: "http://example.com", path: root, status: 403, code: "DRAFT_FORBIDDEN"},
		{name: "cross origin", site: "same-origin", origin: "http://different.example", path: root, status: 403, code: "DRAFT_FORBIDDEN"},
		{name: "missing origin", site: "same-origin", path: root, status: 403, code: "DRAFT_FORBIDDEN"},
		{name: "duplicate origin", site: "same-origin", origin: "http://example.com", path: root, status: 403, code: "DRAFT_FORBIDDEN",
			edit: func(r *http.Request) { r.Header.Add("Origin", "http://example.com") }},
		{name: "bearer and cookie", site: "same-origin", origin: "http://example.com", path: root, status: 401, code: "DRAFT_SESSION_REQUIRED",
			edit: func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }},
		{name: "duplicate cookie header", site: "same-origin", origin: "http://example.com", path: root, status: 401, code: "DRAFT_SESSION_REQUIRED",
			edit: func(r *http.Request) { r.Header.Add("Cookie", "theme=light") }},
		{name: "share", site: "same-origin", origin: "http://example.com", path: root, status: 401, code: "DRAFT_SESSION_REQUIRED",
			edit: func(r *http.Request) { r.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: "synthetic"}) }},
		{name: "review without same-origin headers", path: jarvisAgentRoot + "/action-draft-reviews/" + draftTestID + "/decision", status: 403, code: "CROSS_ORIGIN"},
	} {
		t.Run(item.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, item.path, nil)
			r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: strings.Repeat("a", 64)})
			if item.site != "" {
				r.Header.Set("Sec-Fetch-Site", item.site)
			}
			if item.origin != "" {
				r.Header.Set("Origin", item.origin)
			}
			if item.edit != nil {
				item.edit(r)
			}
			w := httptest.NewRecorder()
			srv.handleJarvisAgent(w, r)
			if w.Code != item.status || !strings.Contains(w.Body.String(), item.code) {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), item.status, item.code)
			}
		})
	}

}

func TestJarvisActionDraftPreviewProof(t *testing.T) {
	f := &jarvisActionDraftFeature{key: [32]byte{7}}
	actor := store.JarvisAgentActor{UserID: "admin", SessionSHA: strings.Repeat("a", 64)}
	now := time.Unix(1800000000, 321000).UTC()
	d := store.JarvisActionDraft{ID: draftTestID, ThreadID: draftTestThread, ExpiresAt: now.Add(15 * time.Second),
		SnapshotSHA256: strings.Repeat("b", 64), ProposalSHA256: strings.Repeat("c", 64), AuthoritySHA256: strings.Repeat("d", 64)}
	proof := f.issuePreviewProof(actor, d, now)
	if !f.checkPreviewProof(actor, d, now.Add(14*time.Second), proof) ||
		f.checkPreviewProof(actor, d, now.Add(15*time.Second), proof) ||
		f.checkPreviewProof(actor, d, now, "") || f.checkPreviewProof(actor, d, now, proof+"=") {
		t.Fatal("proof validity or exact expiry mismatch")
	}
	otherSession := actor
	otherSession.SessionSHA = strings.Repeat("e", 64)
	otherDraft := d
	otherDraft.ProposalSHA256 = strings.Repeat("e", 64)
	otherFeature := &jarvisActionDraftFeature{key: [32]byte{8}}
	if f.checkPreviewProof(otherSession, d, now, proof) || f.checkPreviewProof(actor, otherDraft, now, proof) ||
		otherFeature.checkPreviewProof(actor, d, now, proof) {
		t.Fatal("proof crossed a session, digest, or signer boundary")
	}
}

func TestJarvisActionDraftHandoffInputs(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		valid        bool
	}{
		{"trimmed Unicode", "  " + strings.Repeat("终", 240) + "  ", true},
		{"byte bound handles four-byte runes", strings.Repeat("🔧", 240), true},
		{"too many runes", strings.Repeat("终", 241), false},
		{"empty after trimming", "  ", false},
		{"embedded control", "maintenance\x00check", false},
		{"invalid UTF-8", "\xff", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validJarvisDraftReason(tc.reason); got != tc.valid {
				t.Fatalf("valid reason = %v, want %v", got, tc.valid)
			}
		})
	}
	body := jarvisActionDraftConfirmBody{DraftID: draftTestID, Confirmed: true,
		SnapshotSHA256: strings.Repeat("a", 64), ProposalSHA256: strings.Repeat("b", 64),
		Reason: " change window ", PreviewProof: "first"}
	original := jarvisDraftConfirmationDigest(body)
	body.PreviewProof, body.Reason = "second", "change window"
	if jarvisDraftConfirmationDigest(body) != original {
		t.Fatal("rotating the preview proof or trimming the reason changed the business digest")
	}
	body.Reason = "different reason"
	if jarvisDraftConfirmationDigest(body) == original {
		t.Fatal("changing the reason did not change the business digest")
	}
	for _, tc := range []struct {
		err  error
		code string
	}{
		{store.ErrJarvisAgentForbidden, "DRAFT_FORBIDDEN"},
		{store.ErrJarvisDraftStale, "DRAFT_STALE"},
		{jarvisquery.ErrInvalidDraftPlan, "INVALID_DRAFT_PLAN"},
		{jarvisquery.ErrDraftPlannerUnavailable, "PLANNER_UNAVAILABLE"},
	} {
		if _, code := jarvisDraftPlanningFailure(tc.err); code != tc.code {
			t.Errorf("reason for %v = %s, want %s", tc.err, code, tc.code)
		}
	}
}
