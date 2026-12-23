package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

type previewLedger struct {
	rows   []labrecovery.Job
	region string
}

func (l *previewLedger) List(_ context.Context, scope labrecovery.Scope, state string) ([]labrecovery.Job, error) {
	var jobs []labrecovery.Job
	for i, row := range l.rows {
		allowed := scope.Unrestricted
		for _, grant := range scope.Grants {
			if i == 0 && grant.Key == "region" && grant.Value == l.region {
				allowed = true
			}
		}
		if allowed && (state == "" || state == row.State) {
			jobs = append(jobs, row)
		}
	}
	return jobs, nil
}

func (l *previewLedger) Get(ctx context.Context, scope labrecovery.Scope, id string) (labrecovery.Job, error) {
	rows, _ := l.List(ctx, scope, "")
	for _, row := range rows {
		if row.ID == id {
			return row, nil
		}
	}
	return labrecovery.Job{}, labrecovery.ErrNotFound
}

func (*previewLedger) Approve(context.Context, labrecovery.Approval) (labrecovery.Job, error) {
	panic("read-only fixture reached approval")
}

func previewFixture(t *testing.T) (p001Fixture, *previewLedger, map[string]string) {
	t.Helper()
	f := p001New(t)
	ledger := &previewLedger{region: f.region}
	for i, id := range []string{"scoped-event", "other-event"} {
		raw := []byte(fmt.Sprintf(`{"schema":"deviceops.lab.proposal-receipt.v1","eventId":%q,"status":"PASS","proposal":{"diagnosis":"复核事件","rationale":"合成复核","evidenceRefs":["fixture-health"],"recommendedAction":"restart_demo_after_approval","state":"PROPOSAL_ONLY","requiresHumanApproval":true}}`, id))
		hash := sha256.Sum256(raw)
		digest := hex.EncodeToString(hash[:])
		proposal, err := labrecovery.ReadProposal(raw, id, labrecovery.Restart, digest)
		if err != nil {
			t.Fatal(err)
		}
		ledger.rows = append(ledger.rows, labrecovery.Job{
			ID: id, Target: []string{f.idA, f.idB}[i], State: "PROPOSED", Recommendation: labrecovery.Restart,
			ProposalSHA256: digest, Proposal: proposal, OriginalProposal: raw,
			ProposedAt: time.Now().UTC(), ProposalExpires: time.Now().UTC().Add(time.Minute),
		})
	}
	// A late ledger conflict must appear exactly as the existing Go projection.
	ledger.rows[0].Effect = "unknown"
	ledger.rows[0].Target = "win-" + strings.Repeat("7", 64)
	sessions := map[string]string{}
	for _, role := range []string{"viewer", "operator", "admin", "empty"} {
		raw := "fixture-dashboard-" + role
		if err := f.st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: role, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		sessions[role] = raw
	}
	share := dashboardShareTokenPrefix + "fixture-recovery"
	if err := f.st.CreateToken(store.AuthToken{
		TokenHash: hashDashboardShareToken(share), UserID: "operator", ExpiresAt: time.Now().Add(time.Hour),
		ShareScope: &store.ShareScope{Path: "/dashboard/recovery",
			Grants: []store.UserLabelGrant{{Key: "region", Value: f.region}}},
	}); err != nil {
		t.Fatal(err)
	}
	sessions["share"] = share
	return f, ledger, sessions
}

func previewRequest(h http.Handler, method, path, session string, share bool) *httptest.ResponseRecorder {
	headers := map[string]string{}
	if session != "" {
		name := dashboardAuthCookieName
		if share {
			name = dashboardCookieName
		}
		headers["Cookie"] = name + "=" + session
	}
	return p001Request(h, method, path, "", "", headers)
}

func TestRecoveryPreviewFlagAndAssets(t *testing.T) {
	f, ledger, sessions := previewFixture(t)
	for _, flags := range []struct{ ledger, preview bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		srv := NewServer(f.st, nil, "")
		if flags.ledger {
			srv.recovery = ledger
		}
		if flags.preview {
			srv.EnableLabRecoveryPreview()
		}
		h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
		for _, suffix := range []string{"", "/app.js", "/app.css"} {
			want := 404
			if flags.ledger && flags.preview {
				want = 200
			}
			w := previewRequest(h, "GET", recoveryPreviewPath+suffix, sessions["operator"], false)
			p001Status(t, w, want)
			if want == 200 && (w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") ||
				strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self' 'unsafe-inline'")) {
				t.Fatal("missing preview response restrictions")
			}
		}
		p001Status(t, previewRequest(h, "GET", "/static/recovery_preview/app.js", "", false), 404)
		p001Status(t, previewRequest(h, "GET", recoveryPreviewPath+"/missing.js", sessions["operator"], false), 404)
		p001Status(t, previewRequest(h, "POST", recoveryPreviewPath, sessions["operator"], false), 404)
		want := 404
		if flags.ledger {
			want = 200
			if flags.preview {
				want = http.StatusFound
			}
		}
		p001Status(t, previewRequest(h, "GET", "/dashboard/recovery", sessions["operator"], false), want)
		if !flags.ledger || !flags.preview {
			p001Status(t, previewRequest(h, "GET", recoveryPreviewPath, "", false), 404)
		}
	}
}

func TestRecoveryPreviewEmbedMatchesBuild(t *testing.T) {
	f, ledger, sessions := previewFixture(t)
	srv := NewServer(f.st, nil, "")
	srv.recovery = ledger
	srv.EnableLabRecoveryPreview()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
	outputDir := os.Getenv("DEVICEOPS_RECOVERY_PREVIEW_BUILD_DIR")
	if outputDir == "" {
		outputDir = "../webui/dist/recovery_preview"
	}
	for _, asset := range []struct{ name, suffix, mime string }{
		{"index.html", "", "text/html; charset=utf-8"},
		{"app.js", "/app.js", "text/javascript; charset=utf-8"},
		{"app.css", "/app.css", "text/css; charset=utf-8"},
	} {
		t.Run(asset.name, func(t *testing.T) {
			built, err := os.ReadFile(filepath.Join(outputDir, asset.name))
			if err != nil {
				t.Fatal(err)
			}
			embedded, err := webui.ReadFile("recovery_preview/" + asset.name)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("asset=%s build_sha256=%x embed_sha256=%x bytes=%d", asset.name, sha256.Sum256(built), sha256.Sum256(embedded), len(embedded))
			if !bytes.Equal(built, embedded) {
				t.Fatal("rebuilt output and compiled embed differ")
			}

			const csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := previewRequest(h, method, recoveryPreviewPath+asset.suffix, sessions["operator"], false)
				p001Status(t, w, http.StatusOK)
				for name, want := range map[string]string{
					"Content-Type": asset.mime, "Cache-Control": "no-store", "Content-Security-Policy": csp,
					"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cross-Origin-Resource-Policy": "same-origin",
				} {
					if got := w.Header().Get(name); got != want {
						t.Errorf("%s %s = %q, want %q", method, name, got, want)
					}
				}
				switch {
				case method == http.MethodHead:
					if w.Body.Len() != 0 {
						t.Error("HEAD returned an asset body")
					}
				case asset.suffix == "":
					assertRecoveryPreviewMetaOnly(t, w.Body.Bytes(), "deviceops-management", "deviceops-recovery", "deviceops-recovery-standalone")
				default:
					if !bytes.Equal(w.Body.Bytes(), embedded) {
						t.Error("served asset and compiled embed differ")
					}
				}
			}
		})
	}
}

func TestRecoveryPreviewUsesExistingScopeAndOriginal(t *testing.T) {
	f, ledger, sessions := previewFixture(t)
	t.Setenv(authIPWhitelistEnv, "192.0.2.0/24")
	srv := NewServer(f.st, nil, "")
	srv.recovery = ledger
	srv.EnableLabRecoveryPreview()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
	path := "/api/v1/ops/recovery"
	row := ledger.rows[0]
	originalPath := path + "/" + row.ID + "/proposal?version=" + row.ProposalSHA256
	for _, tc := range []struct {
		role                     string
		page, original, other, n int
	}{{"viewer", 200, 403, 404, 1}, {"operator", 200, 200, 404, 1}, {"admin", 200, 200, 200, 2}, {"empty", 403, 403, 403, 0}} {
		t.Run(tc.role, func(t *testing.T) {
			get := func(p string) *httptest.ResponseRecorder {
				return previewRequest(h, "GET", p, sessions[tc.role], false)
			}
			p001Status(t, get(recoveryPreviewPath), tc.page)
			w := get(path)
			p001Status(t, w, tc.page)
			p001Status(t, get(path+"/other-event"), tc.other)
			p001Status(t, get(originalPath), tc.original)
			if tc.page != 200 {
				return
			}
			var list struct{ Jobs []recoveryJobResponse }
			if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Jobs) != tc.n {
				t.Fatalf("wrong scoped list: %d %v", len(list.Jobs), err)
			}
			detail := get(path + "/" + row.ID)
			p001Status(t, detail, 200)
			if (detail.Header().Get(recoveryPreviewOriginalHeader) == "1") != (tc.original == 200) {
				t.Fatal("original visibility diverged from Go ACL")
			}
			var got recoveryJobResponse
			if err := json.Unmarshal(detail.Body.Bytes(), &got); err != nil ||
				!reflect.DeepEqual(got.Timeline, projectRecovery(row)) {
				t.Fatalf("unexpected timeline projection: %v %v", got.Timeline, err)
			}
		})
	}
	if w := previewRequest(h, "GET", recoveryPreviewPath+"?event_id="+row.ID, "", false); w.Code != 401 ||
		strings.Contains(w.Body.String(), row.ID) || !strings.Contains(w.Body.String(), "/ui/portal.js") {
		t.Fatal("anonymous read must load the local login link without reflecting the event")
	}
	p001Status(t, p001Request(h, "GET", recoveryPreviewPath, f.tokens["service"], "", nil), 403)
	p001Status(t, p001Request(h, "GET", recoveryPreviewPath+"/app.js", f.tokens["operator"], "", nil), 404)
	p001Status(t, previewRequest(h, "GET", "/dashboard/recovery", sessions["share"], true), 401)
	p001Status(t, previewRequest(h, "GET", recoveryPreviewPath, sessions["share"], true), 401)
	for _, suffix := range []string{"/app.js", "/app.css"} {
		p001Status(t, previewRequest(h, "GET", recoveryPreviewPath+suffix, "", false), 404)
		p001Status(t, previewRequest(h, "GET", recoveryPreviewPath+suffix, sessions["share"], true), 401)
	}
	p001Status(t, previewRequest(h, "GET", path, sessions["share"], true), 401)
	p001Status(t, p001Request(h, "POST", recoveryApprovalPath, "", "{}", map[string]string{
		"Origin": "https://unrelated.invalid", "Cookie": dashboardAuthCookieName + "=" + sessions["operator"],
	}), 403)
	w := previewRequest(h, "GET", originalPath, sessions["operator"], false)
	if !reflect.DeepEqual(w.Body.Bytes(), row.OriginalProposal) {
		t.Fatal("original byte response changed")
	}
	p001Status(t, previewRequest(h, "GET", path+"/"+row.ID+"/proposal?version="+strings.Repeat("a", 64), sessions["operator"], false), 409)
	if err := f.st.DeleteToken(hashDashboardAuthToken(sessions["operator"])); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{recoveryPreviewPath, path, path + "/" + row.ID, originalPath} {
		p001Status(t, previewRequest(h, "GET", p, sessions["operator"], false), 401)
	}
}

func TestRecoveryPreviewBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1")
	}
	f, ledger, sessions := previewFixture(t)
	srv := NewServer(f.st, nil, "")
	srv.recovery = ledger
	srv.EnableLabRecoveryPreview()
	server := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st)))
	defer server.Close()
	script := filepath.Join("..", "..", "..", "web", "browser.mjs")
	cmd := exec.CommandContext(t.Context(), "node", script)
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_COOKIE_NAME="+dashboardAuthCookieName,
		"UI_OPERATOR="+sessions["operator"], "UI_VIEWER="+sessions["viewer"], "UI_ADMIN="+sessions["admin"])
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
}
