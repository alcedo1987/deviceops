//go:build integration

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestOperationReviewStep5CFrozenProjectionPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	instanceA, instanceB := f.handlers[0], f.handlers[1]
	for _, fixture := range []struct {
		name    string
		actions []string
	}{
		{"5b-maker", []string{store.RBACActionOperationReviewPolicyManage, "device.organization.read"}},
		{"5b-hidden", []string{store.RBACActionOperationReviewPolicyManage}},
	} {
		role := uuid.NewString()
		w1aPGExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$1::uuid::text)`, role)
		for _, action := range fixture.actions {
			w1aPGExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
		}
		w1aPGExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, fixture.name, role)
	}
	maker := w1aPGLogin(t, instanceA, "5b-maker", f.password)
	checker := w1aPGLogin(t, instanceB, "5b-checker", f.password)
	hidden := w1aPGLogin(t, instanceB, "5b-hidden", f.password)
	admin := w1aPGLogin(t, instanceA, "admin", f.password)

	t.Run("minimized device and anonymous node catalogs", func(t *testing.T) {
		catalog := operationPolicyPath + "/protection-sets?page=1&device_query=" + url.QueryEscape(f.device)
		w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, catalog, "", hidden), 403)
		page := w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, catalog, "", maker), 200)
		var options struct {
			Items []map[string]any `json:"items"`
		}
		jarvisTestRead(t, page, &options)
		if len(options.Items) != 1 || len(options.Items[0]) != 2 || options.Items[0]["id"] != f.device ||
			options.Items[0]["name"] != f.device {
			t.Fatalf("device picker returned unexpected fields: %+v", options)
		}
		member := operationPolicyPath + "/protection-sets?device_id=" + url.QueryEscape(f.device)
		w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, member, "", hidden), 403)
		w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, member, "", maker), 200)
		for _, tc := range []struct {
			descendants bool
			mode        store.OperationMode
		}{
			{false, store.OperationDirect},
			{true, store.OperationDualReview},
		} {
			raw, err := json.Marshal(operationPolicySimulation{Verb: store.OperationRebootBatch, SyntheticN: 2,
				SyntheticNode: &store.OperationSyntheticNode{Mode: store.OperationDualReview, Threshold: 2, Descendants: 2,
					IncludeDescendants: tc.descendants}})
			if err != nil {
				t.Fatal(err)
			}
			response := w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodPost, operationPolicyPath+"/simulate", string(raw), hidden), 200)
			var simulation struct {
				Mode  store.OperationMode `json:"effective_mode"`
				Count int                 `json:"target_count"`
			}
			jarvisTestRead(t, response, &simulation)
			if simulation.Mode != tc.mode || simulation.Count != 2 || strings.Contains(response.Body.String(), f.device) {
				t.Fatalf("anonymous node result crossed scope or used the wrong descendants: %v", response.Body)
			}
		}
	})

	buildCandidate := func(cookie *http.Cookie, mode store.OperationMode) operationPolicyBody {
		t.Helper()
		var projection struct {
			PolicyVersion string                         `json:"policy_version"`
			AuthzVersion  string                         `json:"authz_version"`
			Defaults      []store.OperationPolicyDefault `json:"defaults"`
			Rules         []store.OperationPolicyRule    `json:"rules"`
			Sets          []store.OperationProtectionSet `json:"protection_sets"`
		}
		jarvisTestRead(t, w1aPGExpect(t, instanceA, w1aPGRequest(http.MethodGet, operationPolicyPath, "", cookie), 200), &projection)
		for i := range projection.Defaults {
			if projection.Defaults[i].Kind == store.OperationReboot {
				projection.Defaults[i].Mode = mode
			}
		}
		if projection.Rules == nil {
			projection.Rules = []store.OperationPolicyRule{}
		}
		if projection.Sets == nil {
			projection.Sets = []store.OperationProtectionSet{}
		}
		return operationPolicyBody{
			Version: projection.PolicyVersion, AuthzVersion: projection.AuthzVersion, Reason: "synthetic default review test",
			Defaults: projection.Defaults, Rules: projection.Rules, Sets: projection.Sets,
		}
	}
	publish := func(mode store.OperationMode) {
		t.Helper()
		payload, err := json.Marshal(buildCandidate(admin, mode))
		if err != nil {
			t.Fatal(err)
		}
		req := w1aPGRequest(http.MethodPut, operationPolicyPath, string(payload), admin)
		req.Header.Set("Idempotency-Key", uuid.NewString())
		w1aPGExpect(t, instanceA, req, 200)
	}
	publish(store.OperationSelfConfirm)
	reboot := w1aPGRequest(http.MethodPost, fmt.Sprintf("/api/v1/ops/devices/%s/reboot", f.device), `{"force":true}`, maker)
	reboot.Header.Set("Idempotency-Key", uuid.NewString())
	var receipt struct {
		RequestID string `json:"request_id"`
	}
	jarvisTestRead(t, w1aPGExpect(t, instanceA, reboot, 202), &receipt)
	path := operationRequestPath + "/" + receipt.RequestID
	full := w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path, "", maker), 200)
	var detail struct {
		ReviewExpiresAt time.Time                         `json:"review_expires_at"`
		State           string                            `json:"state"`
		SnapshotSHA256  string                            `json:"snapshot_sha256"`
		Allowed         []string                          `json:"allowed_actions"`
		Frozen          *store.OperationFrozenView        `json:"frozen"`
		Domain          *store.OperationDomainReceiptView `json:"domain_receipt"`
	}
	jarvisTestRead(t, full, &detail)
	if detail.State != "awaiting_confirmation" || len(detail.SnapshotSHA256) != 64 ||
		detail.Frozen == nil || detail.Frozen.Force == nil || !*detail.Frozen.Force ||
		detail.Domain == nil || detail.Domain.Available != 0 || detail.Domain.Reserved != 0 ||
		len(detail.Allowed) != 2 {
		t.Fatalf("wrong scoped frozen prequeue projection: %+v", detail)
	}
	var created time.Time
	if err := f.db.QueryRowContext(t.Context(), `SELECT created_at FROM ops.operation_requests WHERE id=$1`, receipt.RequestID).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if window := detail.ReviewExpiresAt.Sub(created); window > 5*time.Minute || window < 4*time.Minute {
		t.Fatalf("freeze duration exceeded its review window: %v", window)
	}
	if strings.Contains(full.Body.String(), f.token) || strings.Contains(full.Body.String(), "EnrollmentTokenSHA") {
		t.Fatal("review detail exposed raw dispatch evidence")
	}
	w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path+"/targets", "", hidden), 404)
	w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path+"/targets", "", maker), 200)

	for _, tc := range []struct {
		name          string
		actor         *http.Cookie
		countsVisible bool
	}{
		{"scoped initiator", maker, true},
		{"policy-only manager", hidden, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := buildCandidate(tc.actor, store.OperationDualReview)
			payload, err := json.Marshal(operationPolicySimulation{Candidate: &candidate})
			if err != nil {
				t.Fatal(err)
			}
			response := w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodPost, operationPolicyPath+"/simulate", string(payload), tc.actor), 200)
			var impact store.OperationPolicyImpact
			jarvisTestRead(t, response, &impact)
			if impact.CountsVisible != tc.countsVisible ||
				(tc.countsVisible && impact.ByKind[store.OperationReboot] != 1) || (!tc.countsVisible && len(impact.ByKind) != 0) {
				t.Fatalf("unexpected impact visibility: %+v", impact)
			}
			if strings.Contains(response.Body.String(), f.device) || strings.Contains(response.Body.String(), receipt.RequestID) {
				t.Fatal("policy assessment disclosed operation targets")
			}
		})
	}
	publish(store.OperationDualReview)
	out := w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path, "", maker), 200)
	var stale map[string]any
	jarvisTestRead(t, out, &stale)
	if len(stale) != 3 || stale["request_id"] != receipt.RequestID || stale["redacted"] != true {
		t.Fatalf("tightened policy left frozen data visible: %v", stale)
	}
	w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path+"/targets", "", maker), 404)
	w1aPGExpect(t, instanceB, w1aPGRequest(http.MethodGet, path, "", checker), 404)
	w1aPGAssert(t, f.db, "review projection is a read-only check without manufacturing effects", `SELECT
		(SELECT state='awaiting_confirmation' FROM ops.operation_requests WHERE id=$1)
		AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)
		AND NOT EXISTS(SELECT FROM ops.operation_domain_bindings WHERE request_id=$1)`, receipt.RequestID)
}
