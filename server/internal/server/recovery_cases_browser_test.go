package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/scopedcases"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const caseDemoControls = "/dashboard/case-preview-fixture"
const caseDemoPassword = "DeviceOps-Demo-1101"

type caseDemoReader struct {
	store     *store.MockStore
	ledger    *previewLedger
	withdrawn atomic.Bool
	denied    atomic.Bool
	drift     atomic.Bool
}

func appendCaseDemoJobs(t *testing.T, ledger *previewLedger) {
	t.Helper()
	rows := []struct{ id, diagnosis string }{
		{"case-applicable", "合成事件 · 演示进程停止"},
		{"case-inspect", "合成事件 · 系统版本存在差异"},
		{"case-empty", "合成事件 · 缺少独立健康观察"},
		{"case-withdraw", "合成事件 · 案例撤回对照"},
		{"case-access", "合成事件 · 案例读取失权对照"},
		{"case-version", "合成事件 · 案例版本漂移对照"},
	}
	now := time.Now().UTC()
	for _, row := range rows {
		p := labrecovery.Proposal{
			Diagnosis: row.diagnosis, Rationale: "合成账本用于核对案例面板与当前证据。",
			EvidenceRefs: []string{"fixture-scope"}, RecommendedAction: labrecovery.Restart,
			State: "PROPOSAL_ONLY", RequiresHumanApproval: true,
		}
		raw, err := json.Marshal(map[string]any{
			"schema": "deviceops.lab.proposal-receipt.v1", "status": "PASS", "eventId": row.id, "proposal": p,
		})
		if err != nil {
			t.Fatal(err)
		}
		version := hashToken(string(raw))
		proposal, err := labrecovery.ReadProposal(raw, row.id, labrecovery.Restart, version)
		if err != nil {
			t.Fatal(err)
		}
		job := labrecovery.Job{ID: row.id, Target: "mac-" + strings.Repeat("e", 64),
			State: "PROPOSED", Recommendation: labrecovery.Restart, Proposal: proposal,
			OriginalProposal: raw, ProposalSHA256: version, ProposedAt: now, ProposalExpires: now.Add(6 * time.Hour)}
		if row.id == "case-empty" {
			job.State, job.EffectAt, job.ReceiptSHA256 = "DISPATCHED", &now, hashToken("synthetic execution receipt")
			job.ApprovedAt, job.ClaimedAt, job.Expires = &now, &now, now.Add(time.Hour)
		}
		ledger.rows = append(ledger.rows, job)
	}
}

func (f *caseDemoReader) ReadEvent(ctx context.Context, q scopedcases.Reading, send func(scopedcases.View, time.Time) error) error {
	u, err := f.store.GetUserByToken(q.Credential)
	if err != nil || u == nil || u.PrincipalKind != store.PrincipalHuman || u.Role != "operator" ||
		u.ScopeMode != store.ScopeGlobal || u.ShareScope != nil || q.Purpose != scopedcases.Browser {
		return scopedcases.ErrMissing
	}
	job, err := f.ledger.Get(ctx, labrecovery.Scope{Unrestricted: true}, q.EventID)
	if err != nil || q.EventID == "case-access" && f.denied.Load() {
		return scopedcases.ErrMissing
	}
	if job.ProposalSHA256 != q.Version || q.EventID == "case-version" && f.drift.Load() {
		return scopedcases.ErrVersion
	}
	observed := scopedcases.Condition{Name: "现场信号", Current: "环回连接被拒，心跳在线", Expected: "环回连接被拒，心跳在线", Matches: true}
	applicable := scopedcases.Card{Rank: 1, Title: "演示进程停止，环回连接被拒", Status: "applicable",
		Evidence: "isolated-loop", Basis: "隔离环境的恢复回执与独立健康观察。",
		Limitation: "仅限演示进程且心跳仍在线。", Counterexample: "若探针已恢复，应先核对故障时间。",
		Conditions: []scopedcases.Condition{
			{Name: "系统与架构", Current: "macOS 27.2.1 · arm64", Expected: "macOS 27.2.1 · arm64", Matches: true},
			observed,
		}}
	inspect := scopedcases.Card{Rank: 1, Title: "应用在线，但环回探针超时", Status: "inspect",
		Evidence: "fixture", Basis: "合成探针复现记录。",
		Limitation: "旧系统的案例仅用于定位差异。", Counterexample: "连接被拒与探针超时属于不同现象。",
		Conditions: []scopedcases.Condition{
			{Name: "系统与架构", Current: "macOS 27.2.1 · arm64", Expected: "macOS 26.6.x · arm64", Matches: false},
			{Name: "现场信号", Current: observed.Current, Expected: "环回探针超时", Matches: false},
		}}
	cards := []scopedcases.Card{}
	switch q.EventID {
	case "case-applicable", "case-access", "case-version":
		cards = append(cards, applicable)
	case "case-inspect":
		cards = append(cards, inspect)
	case "case-withdraw":
		if !f.withdrawn.Load() {
			cards = append(cards, applicable)
			inspect.Rank = 2
		}
		cards = append(cards, inspect)
	}
	return send(scopedcases.View{EventID: q.EventID, Version: q.Version, Cards: cards}, time.Now().Add(time.Minute))
}

// This test-only route changes the in-memory fixture and is absent from the application router.
func (f *caseDemoReader) controls(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != caseDemoControls {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
		// Native form posts must send their same-origin Origin header for the write check.
		w.Header().Set("Referrer-Policy", "same-origin")
		if !recoveryPreviewBrowserSession(r) || !principalFromRequest(r).canWrite() ||
			!principalFromRequest(r).global {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost && sameOriginDashboardWrite(r) {
			r.Body = http.MaxBytesReader(w, r.Body, 256)
			switch r.PostFormValue("action") {
			case "withdraw":
				f.withdrawn.Store(true)
			case "deny":
				f.denied.Store(true)
			case "drift":
				f.drift.Store(true)
			case "reset":
				f.withdrawn.Store(false)
				f.denied.Store(false)
				f.drift.Store(false)
			default:
				http.Error(w, "unknown synthetic action", http.StatusBadRequest)
				return
			}
			http.Redirect(w, r, caseDemoControls, http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>案例合成演示</title>
<h1>案例合成演示</h1><p>将本页留在独立标签页。先在工作台打开相应事件，再模拟变化并返回工作台。</p>
<p>撤回：%t · 读取失权：%t · 版本漂移：%t</p>
<form method="post">
<button name="action" value="withdraw">模拟案例撤回</button>
<button name="action" value="deny">模拟案例读取失权</button>
<button name="action" value="drift">模拟案例版本漂移</button>
<button name="action" value="reset">重置演示</button>
</form></html>`, f.withdrawn.Load(), f.denied.Load(), f.drift.Load())
	})
}

func TestRecoveryCasesBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1")
	}
	f, ledger, _ := previewFixture(t)
	seedTestUser(t, f.st, "demo-operator", caseDemoPassword, "operator")
	appendCaseDemoJobs(t, ledger)
	cases := &caseDemoReader{store: f.st, ledger: ledger}
	srv := NewServer(f.st, nil, "")
	srv.recovery, srv.cases = ledger, cases
	srv.EnableLabRecoveryPreview()
	server := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(cases.controls(SetupRouter(srv)), f.st)))
	defer server.Close()
	script := filepath.Join("..", "..", "..", "web", "cases-browser.mjs")
	cmd := exec.CommandContext(t.Context(), "node", script)
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
}
