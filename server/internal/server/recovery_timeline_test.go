package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
)

type timelineJobs struct {
	recoveryTestJobs
	lastScope labrecovery.Scope
}

func (s *timelineJobs) Get(ctx context.Context, scope labrecovery.Scope, id string) (labrecovery.Job, error) {
	s.lastScope = scope
	return s.recoveryTestJobs.Get(ctx, scope, id)
}

func TestP002OriginalDeepLinkAndScopedTimeline(t *testing.T) {
	f := p001New(t)
	raw := []byte(`{"schema":"deviceops.lab.proposal-receipt.v1","eventId":"fixture-p002","status":"PASS","proposal":{"diagnosis":"fixture-diagnosis","rationale":"fixture","evidenceRefs":["fixture-health"],"recommendedAction":"restart_demo_after_approval","state":"PROPOSAL_ONLY","requiresHumanApproval":true}}`)
	hash := sha256.Sum256(raw)
	digest := hex.EncodeToString(hash[:])
	proposal, err := labrecovery.ReadProposal(raw, "fixture-p002", labrecovery.Restart, digest)
	if err != nil {
		t.Fatal(err)
	}
	jobs := &timelineJobs{recoveryTestJobs: recoveryTestJobs{job: labrecovery.Job{
		ID: "fixture-p002", Target: f.idA, State: "PROPOSED", Recommendation: labrecovery.Restart,
		ProposalSHA256: digest, Proposal: proposal, OriginalProposal: raw,
		ProposedAt: time.Now(), ProposalExpires: time.Now().Add(time.Minute),
	}}}
	srv := NewServer(f.st, nil, "")
	srv.recovery = jobs
	mux := AuthMiddleware(SetupRouter(srv), f.st)
	eventPath := "/dashboard/recovery?event_id=fixture-p002&version=" + digest
	t.Run("login-return-preserves-event-and-version", func(t *testing.T) {
		w := p001Request(mux, "GET", eventPath, "", "", map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Accept": "text/html"})
		if w.Code != 302 || w.Header().Get("Location") != "/login?redirect="+url.QueryEscape(eventPath) {
			t.Fatalf("login return lost scoped event: %d %s", w.Code, w.Body)
		}
	})
	t.Run("stale-link-disables-approval", func(t *testing.T) {
		w := p001Request(mux, "GET", strings.Replace(eventPath, digest, strings.Repeat("a", 64), 1), f.tokens["operator"], "", map[string]string{"Accept": boardMedia})
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"Stale":true`) ||
			!strings.Contains(w.Body.String(), `"CanWrite":false`) {
			t.Fatalf("stale link offered approval: %d %s", w.Code, w.Body)
		}
	})
	t.Run("original-is-scoped-for-human-approvers", func(t *testing.T) {
		path := "/api/v1/ops/recovery/fixture-p002/proposal?version=" + digest
		w := p001Request(mux, "GET", path, f.tokens["operator"], "", nil)
		if w.Code != 200 || w.Body.String() != string(raw) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("original: %d %s", w.Code, w.Body)
		}
		for _, role := range []string{"viewer", "service", "empty"} {
			p001Status(t, p001Request(mux, "GET", path, f.tokens[role], "", nil), 403)
		}
		p001Status(t, p001Request(mux, "GET", path, "", "", nil), 401)
		p001Status(t, p001Request(mux, "GET", strings.Replace(path, digest, strings.Repeat("a", 64), 1), f.tokens["operator"], "", nil), 409)
	})
	t.Run("same-six-phase-projection-with-no-raw-or-device-identity", func(t *testing.T) {
		w := p001Request(mux, "GET", intelligenceTimelinePath+"?event_id=fixture-p002", f.tokens["service"], "", nil)
		p001Status(t, w, 200)
		if jobs.lastScope.Target != f.idA || len(jobs.lastScope.Grants) == 0 {
			t.Fatalf("service ledger scope was not constrained: %+v", jobs.lastScope)
		}
		var response recoveryTimeline
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || len(response.Phases) != 6 ||
			response.EventID != "fixture-p002" || response.Version != digest {
			t.Fatal(w.Body.String())
		}
		for _, forbidden := range []string{f.idA, "fixture-diagnosis", "approved_by", "proposal_raw"} {
			if strings.Contains(w.Body.String(), forbidden) {
				t.Fatalf("disclosed %q", forbidden)
			}
		}
		page := p001Request(mux, "GET", eventPath, f.tokens["operator"], "", map[string]string{"Accept": boardMedia})
		p001Status(t, page, 200)
		for _, phase := range response.Phases {
			if !strings.Contains(page.Body.String(), phase.Label) {
				t.Fatal(phase.Label)
			}
		}
		p001Status(t, p001Request(mux, "GET", intelligenceTimelinePath+"?event_id=other", f.tokens["service"], "", nil), 404)
		p001Status(t, p001Request(mux, "GET", intelligenceTimelinePath+"?event_id=fixture-p002&target=other", f.tokens["service"], "", nil), 400)
		p001Status(t, p001Request(mux, "POST", intelligenceTimelinePath, f.tokens["service"], "", nil), 403)
	})
}

func TestP002TimelineDoesNotConflateReceiptAndHealth(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct{ effect, want string }{
		{"verified_success", "DISPATCHED"}, {"unknown", "HOLD"}, {"failed", "HOLD"},
	} {
		t.Run(tc.effect, func(t *testing.T) {
			view := projectRecovery(labrecovery.Job{State: "DISPATCHED", Recommendation: labrecovery.Restart,
				Proposal: new(labrecovery.Proposal), ClaimedAt: &now, EffectAt: &now, Effect: tc.effect})
			if view.State != tc.want || view.Phases[5].At != nil || view.Phases[5].Status != "待完成" {
				t.Fatalf("%+v", view)
			}
		})
	}
	view := projectRecovery(labrecovery.Job{State: "HEALTHY", HealthAt: &now, Effect: "unknown"})
	if view.State != "HOLD" || view.Phases[5].At == nil {
		t.Fatalf("new conflict must stop the run and preserve its original observation: %+v", view)
	}
}

func TestP002TimelineIsAbsentWhenRecoveryIsOff(t *testing.T) {
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	mux := AuthMiddleware(SetupRouter(srv), f.st)
	p001Status(t, p001Request(mux, "GET", intelligenceTimelinePath, f.tokens["service"], "", nil), http.StatusNotFound)
	p001Status(t, p001Request(mux, "GET", "/api/v1/ops/recovery/fixture/proposal", f.tokens["operator"], "", nil), http.StatusNotFound)
}
