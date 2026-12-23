package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const recoveryDemoPassword = "DeviceOps-Review-Stage1"

type approvalPreviewLedger struct {
	mu     sync.Mutex
	rows   []labrecovery.Job
	region string
}

func (l *approvalPreviewLedger) allows(scope labrecovery.Scope) bool {
	if scope.Unrestricted {
		return true
	}
	for _, grant := range scope.Grants {
		if grant.Key == "region" && grant.Value == l.region {
			return true
		}
	}
	return false
}

func (l *approvalPreviewLedger) List(_ context.Context, scope labrecovery.Scope, state string) ([]labrecovery.Job, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var result []labrecovery.Job
	if l.allows(scope) {
		for _, row := range l.rows {
			if state == "" || row.State == state {
				result = append(result, row)
			}
		}
	}
	return result, nil
}

func (l *approvalPreviewLedger) Get(ctx context.Context, scope labrecovery.Scope, id string) (labrecovery.Job, error) {
	rows, err := l.List(ctx, scope, "")
	if err != nil {
		return labrecovery.Job{}, err
	}
	for _, row := range rows {
		if row.ID == id {
			return row, nil
		}
	}
	return labrecovery.Job{}, labrecovery.ErrNotFound
}

func (l *approvalPreviewLedger) Approve(_ context.Context, approval labrecovery.Approval) (labrecovery.Job, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, row := range l.rows {
		if row.ID != approval.EventID || !l.allows(approval.Scope) {
			continue
		}
		if row.ProposalSHA256 != approval.Digest || row.ID == "approval-version-conflict" {
			return labrecovery.Job{}, labrecovery.ErrDigest
		}
		now := time.Now().UTC()
		if row.State != "PROPOSED" || !now.Before(row.ProposalExpires) || row.ID == "approval-busy" {
			return labrecovery.Job{}, labrecovery.ErrExpiredOrBusy
		}
		if _, err := labrecovery.ReadProposal(row.OriginalProposal, row.ID, row.Recommendation, approval.Digest); err != nil {
			return labrecovery.Job{}, labrecovery.ErrEvidence
		}
		if !approval.RequireOriginal || approval.ActorID == "" || approval.CredentialDigest == "" {
			return labrecovery.Job{}, labrecovery.ErrDenied
		}
		row.State = "APPROVED"
		row.ApprovedAt = &now
		row.ApproverID, row.ApprovedBy = approval.ActorID, approval.ActorName
		row.Expires = now.Add(time.Minute)
		l.rows[i] = row
		return row, nil
	}
	return labrecovery.Job{}, labrecovery.ErrNotFound
}

type approvalPreviewNavigation struct{}

func (approvalPreviewNavigation) Read(_ context.Context, q releasereview.Query, emit func(any, time.Time) error) error {
	if q.Kind != "index" {
		return releasereview.ErrHidden
	}
	index := releasereview.Index{Catalog: []releasereview.CatalogEntry{}, Plans: []releasereview.Reference{}}
	return emit(index, time.Now().Add(time.Minute))
}

func recoveryApprovalFixture(t *testing.T, browserTest bool) (p001Fixture, *approvalPreviewLedger, http.Handler) {
	t.Helper()
	f := p001New(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(recoveryDemoPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"operator", "viewer"} {
		id := "review-" + role
		if err := f.st.CreateUser(store.User{ID: id, Username: id, Role: role, Regions: []string{f.region}, PasswordHash: string(hash)}); err != nil {
			t.Fatal(err)
		}
	}
	ledger := &approvalPreviewLedger{region: f.region}
	samples := []struct{ id, title string }{
		{"approval-demo", "可批准 · 合成恢复"},
		{"approval-expired", "已到期 · 截止时间样本"},
		{"approval-busy", "提交冲突 · 目标有在途恢复"},
		{"approval-version-conflict", "版本冲突 · 摘要拒绝"},
	}
	if browserTest {
		samples = append(samples, struct{ id, title string }{"approval-test-mobile", "窄屏测试 · 合成恢复"})
	}
	now := time.Now().UTC()
	for _, sample := range samples {
		raw := []byte(fmt.Sprintf(`{"schema":"deviceops.lab.proposal-receipt.v1","eventId":%q,"status":"PASS","proposal":{"diagnosis":%q,"rationale":"合成事件，仅更新内存账本。","evidenceRefs":["fixture-health"],"recommendedAction":"restart_demo_after_approval","state":"PROPOSAL_ONLY","requiresHumanApproval":true}}`, sample.id, sample.title))
		hash := sha256.Sum256(raw)
		digest := hex.EncodeToString(hash[:])
		proposal, err := labrecovery.ReadProposal(raw, sample.id, labrecovery.Restart, digest)
		if err != nil {
			t.Fatal(err)
		}
		expires := now.Add(8 * time.Hour)
		if sample.id == "approval-expired" {
			expires = now.Add(-time.Minute)
		}
		ledger.rows = append(ledger.rows, labrecovery.Job{
			ID: sample.id, Target: "synthetic-mac", State: "PROPOSED", Recommendation: labrecovery.Restart,
			ProposalSHA256: digest, Proposal: proposal, OriginalProposal: raw, ProposedAt: now, ProposalExpires: expires,
		})
	}
	srv := NewServer(f.st, nil, "")
	srv.recovery = ledger
	srv.EnableLabRecoveryPreview()
	if browserTest {
		srv.releaseReview = approvalPreviewNavigation{}
	}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
	return f, ledger, h
}

func TestRecoveryApprovalConsoleContract(t *testing.T) {
	f, ledger, h := recoveryApprovalFixture(t, false)
	for _, role := range []string{"operator", "viewer"} {
		if err := f.st.CreateToken(store.AuthToken{
			TokenHash: hashDashboardAuthToken(role), UserID: "review-" + role, ExpiresAt: time.Now().Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	row := ledger.rows[0]
	body := fmt.Sprintf(`{"event_id":%q,"proposal_sha":%q}`, row.ID, row.ProposalSHA256)
	send := func(cookie, origin, body string) *httptest.ResponseRecorder {
		return p001Request(h, "POST", recoveryApprovalPath, "", body, map[string]string{
			"Cookie": dashboardAuthCookieName + "=" + cookie, "Origin": origin, "Content-Type": "application/json",
		})
	}
	const origin = "http://dashboard.test"
	p001Status(t, send("viewer", origin, body), 403)
	p001Status(t, send("operator", "", body), 403)
	p001Status(t, send("operator", "http://dashboard.test:9999", body), 403)
	p001Status(t, send("operator", origin, body[:len(body)-1]+`,"extra":true}`), 400)
	p001Status(t, send("missing", origin, body), 401)
	w := send("operator", origin, body)
	p001Status(t, w, 200)
	var result recoveryJobResponse
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.TargetGeneration != labrecovery.TargetGeneration || result.Timeline.State != "APPROVED" ||
		len(result.Timeline.Phases) != 6 || result.Timeline.Phases[2].At == nil || result.Timeline.Phases[3].At != nil {
		t.Fatalf("wrong approved projection: %+v", result)
	}
	p001Status(t, send("operator", origin, body), 409)
}

func TestRecoveryApprovalConsoleBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1")
	}
	f, _, h := recoveryApprovalFixture(t, true)
	fixture := httptest.NewServer(h)
	defer fixture.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../../web/approval-browser.mjs")
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+fixture.URL, "UI_FIXTURE_PASSWORD="+recoveryDemoPassword,
		"UI_SHARE_ISSUER="+f.tokens["operator"])
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryApprovalConsoleManual(t *testing.T) {
	port := os.Getenv("DEVICEOPS_APPROVAL_DEMO_PORT")
	if port == "" {
		t.Skip("set DEVICEOPS_APPROVAL_DEMO_PORT to run the loopback acceptance fixture")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		t.Fatal("invalid preview port")
	}
	_, _, h := recoveryApprovalFixture(t, false)
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Logf("Synthetic preview at http://%s%s", listener.Addr(), recoveryPreviewPath)
	t.Fatal(http.Serve(listener, h))
}
