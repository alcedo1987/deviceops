package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type recoveryTestJobs struct {
	job       labrecovery.Job
	err       error
	approvals []labrecovery.Approval
}

func (s *recoveryTestJobs) List(_ context.Context, _ labrecovery.Scope, state string) ([]labrecovery.Job, error) {
	if state != "" && state != s.job.State {
		return []labrecovery.Job{}, nil
	}
	return []labrecovery.Job{s.job}, nil
}
func (s *recoveryTestJobs) Get(_ context.Context, _ labrecovery.Scope, id string) (labrecovery.Job, error) {
	if id != s.job.ID {
		return labrecovery.Job{}, labrecovery.ErrNotFound
	}
	return s.job, nil
}
func (s *recoveryTestJobs) Approve(_ context.Context, a labrecovery.Approval) (labrecovery.Job, error) {
	s.approvals = append(s.approvals, a)
	if s.err != nil {
		return labrecovery.Job{}, s.err
	}
	if a.Digest != s.job.ProposalSHA256 {
		return labrecovery.Job{}, labrecovery.ErrDigest
	}
	j := s.job
	j.State = "APPROVED"
	j.ApprovedBy = a.ActorName
	return j, nil
}

func TestRecoveryDashboardAuthorization(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "192.0.2.0/24")
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	exp := time.Now().Add(time.Hour)
	for _, role := range []string{"admin", "operator", "viewer"} {
		seedTestUser(t, mock, role, "test", role)
		if err := mock.CreateToken(store.AuthToken{UserID: "user-" + role, TokenHash: hashDashboardAuthToken(role), ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tk := range []store.AuthToken{
		{UserID: "user-admin", TokenHash: hashBearerToken("fresh-admin"), ExpiresAt: exp},
		{UserID: "user-admin", TokenHash: hashToken("ambiguous-old"), ExpiresAt: exp},
		{UserID: "user-admin", TokenHash: hashDashboardShareToken("share1_test"), ShareScope: &store.ShareScope{Path: "/dashboard/recovery", Global: true}, ExpiresAt: exp},
	} {
		if err := mock.CreateToken(tk); err != nil {
			t.Fatal(err)
		}
	}
	digest := strings.Repeat("a", 64)
	jobs := &recoveryTestJobs{job: labrecovery.Job{ID: "event-1", State: "PROPOSED", Target: "mac-" + digest,
		Recommendation: labrecovery.Restart, ProposalSHA256: digest, ProposalExpires: exp,
		Proposal: &labrecovery.Proposal{Diagnosis: "<img src=x onerror=alert(1)>", Rationale: "fixture", EvidenceRefs: []string{"fixture-health"}, State: "PROPOSAL_ONLY", RequiresHumanApproval: true}}}
	srv := NewServer(mock, nil, "")
	srv.recovery = jobs
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), mock))
	const base = "http://dashboard.test"
	for _, tc := range []struct {
		name, cookie, value, bearer, origin, code string
		want                                      int
		reject                                    error
		changedDigest                             bool
	}{
		{"admin", dashboardAuthCookieName, "admin", "", base, "", 200, nil, false},
		{"operator", dashboardAuthCookieName, "operator", "", base, "", 200, nil, false},
		{"viewer", dashboardAuthCookieName, "viewer", "", base, "FORBIDDEN", 403, nil, false},
		{"share-cookie", dashboardCookieName, "share1_test", "", base, "UNAUTHORIZED", 401, nil, false},
		{"legacy-share-bearer", "", "", "share1_test", "", "UNAUTHORIZED", 401, nil, false},
		{"ambiguous-old-bearer", "", "", "ambiguous-old", "", "UNAUTHORIZED", 401, nil, false},
		{"anonymous", "", "", "", base, "UNAUTHORIZED", 401, nil, false},
		{"cross-site", dashboardAuthCookieName, "operator", "", "http://elsewhere.test", "CROSS_ORIGIN", 403, nil, false},
		{"bearer", "", "", "fresh-admin", "", "", 200, nil, false},
		{"tampered", dashboardAuthCookieName, "operator", "", base, "PROPOSAL_DIGEST_MISMATCH", 409, nil, true},
		{"expired", dashboardAuthCookieName, "operator", "", base, "APPROVAL_EXPIRED_OR_BUSY", 409, labrecovery.ErrExpiredOrBusy, false},
		{"no-original", dashboardAuthCookieName, "operator", "", base, "PROPOSAL_EVIDENCE_UNAVAILABLE", 409, labrecovery.ErrEvidence, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := digest
			if tc.changedDigest {
				d = strings.Repeat("b", 64)
			}
			req := httptest.NewRequest(http.MethodPost, base+recoveryApprovalPath, strings.NewReader(`{"event_id":"event-1","proposal_sha":"`+d+`"}`))
			req.RemoteAddr = "192.0.2.1:12345"
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.value})
			}
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			req.Header.Set("Origin", tc.origin)
			jobs.err = tc.reject
			before := len(jobs.approvals)
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			if res.Code != tc.want || res.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("response %d %s", res.Code, res.Body)
			}
			if tc.code != "" {
				var body map[string]any
				if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || body["error"] != tc.code {
					t.Fatalf("expected %s: %s", tc.code, res.Body)
				}
			}
			if tc.want == 200 {
				got := jobs.approvals[before]
				name := tc.value
				if tc.bearer != "" {
					name = "admin"
				}
				if !got.RequireOriginal || got.Digest != digest || got.ActorName != name || got.ActorID != "user-"+name {
					t.Fatalf("approval = %+v", got)
				}
			} else if tc.want != 409 && len(jobs.approvals) != before {
				t.Fatal("unauthorized write reached the ledger")
			}
		})
	}
	for _, tc := range []struct {
		name, cookie, value string
		visible             bool
	}{
		{"operator", dashboardAuthCookieName, "operator", true},
		{"viewer", dashboardAuthCookieName, "viewer", false},
	} {
		t.Run("page-"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, base+"/dashboard/recovery?state=PROPOSED", nil)
			req.Header.Set("Accept", boardMedia)
			req.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.value})
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			body := res.Body.String()
			if res.Code != 200 || res.Header().Get("Cache-Control") != "no-store" ||
				strings.Contains(body, `"CanWrite":true`) != tc.visible || !strings.Contains(body, "fixture-health") || !strings.Contains(body, `\u003cimg`) || strings.Contains(body, "<img src=x") || !strings.Contains(body, `"timeline"`) {
				t.Fatalf("incorrect recovery page: HTTP %d", res.Code)
			}
		})
	}
	req := httptest.NewRequest(http.MethodGet, base+"/api/v1/ops/recovery/event-1", nil)
	req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: "viewer"})
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != 200 || !strings.Contains(res.Body.String(), digest) {
		t.Fatalf("detail: %d %s", res.Code, res.Body)
	}
}
