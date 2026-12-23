//go:build integration

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const (
	step5cOtherDevice   = "5c-restricted-device"
	step5cProject       = "5c-operation-policy"
	step5cOrgKey        = "5c-region"
	step5cRestrictedSet = "5C restricted synthetic protection"
)

type step5cPolicy struct {
	PolicyVersion string                         `json:"policy_version"`
	AuthzVersion  string                         `json:"authz_version"`
	Defaults      []store.OperationPolicyDefault `json:"defaults"`
	Rules         []store.OperationPolicyRule    `json:"rules"`
	Sets          []store.OperationProtectionSet `json:"protection_sets"`
	MaskedRules   []string                       `json:"restricted_rules"`
	MaskedSets    []string                       `json:"restricted_protection_sets"`
}

type step5cReceipt struct {
	ID       string `json:"request_id"`
	Revision string `json:"revision"`
	Digest   string `json:"snapshot_sha256"`
	State    string `json:"state"`
}

func step5cJSONRequest(t *testing.T, h http.Handler, cookie *http.Cookie, method, path string, body any, status int) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	r := w1aPGRequest(method, path, string(raw), cookie)
	if body != nil {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	out := w1aPGExpect(t, h, r, status)
	if got := out.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s %s Cache-Control was %q", method, path, got)
	}
	return out
}

func step5cReadPolicy(t *testing.T, h http.Handler, c *http.Cookie) step5cPolicy {
	t.Helper()
	var p step5cPolicy
	jarvisTestRead(t, step5cJSONRequest(t, h, c, http.MethodGet, operationPolicyPath, nil, 200), &p)
	return p
}

func step5cPublishPolicy(t *testing.T, h http.Handler, c *http.Cookie, p step5cPolicy) {
	t.Helper()
	step5cJSONRequest(t, h, c, http.MethodPut, operationPolicyPath, operationPolicyBody{
		Version: p.PolicyVersion, AuthzVersion: p.AuthzVersion, Reason: "isolated operation review fixture",
		Defaults: p.Defaults, Rules: p.Rules, Sets: p.Sets,
	}, 200)
}

func step5cPolicyFixture(t *testing.T, f operationHTMLFixture) (string, store.OperationProtectionSet) {
	t.Helper()
	w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats,capabilities,capabilities_received_at)
		VALUES($1,'5C Synthetic Hidden Device','windows','windows','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}',
		'{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',clock_timestamp())`, step5cOtherDevice)
	w1aPGExec(t, f.db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
		VALUES($1,$1,'5b-browser-key','active','5ctest',clock_timestamp(),$2)`, step5cOtherDevice, uuid.NewString())
	ctx := t.Context()
	for _, err := range []error{
		f.pg.UpsertLabelKey(ctx, store.LabelKey{Key: step5cOrgKey, Kind: store.LabelKindDimension, Controlled: true}),
		f.pg.UpsertLabelValue(ctx, store.LabelValue{Key: step5cOrgKey, Value: "visible"}),
		f.pg.UpsertLabelValue(ctx, store.LabelValue{Key: step5cOrgKey, Value: "restricted"}),
		f.pg.UpsertProject(ctx, store.Project{ID: step5cProject, DisplayName: "5C isolated organization", Dimensions: []string{step5cOrgKey}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	var hiddenNode string
	for i, value := range []string{"visible", "restricted"} {
		path := []store.LabelValue{{Key: step5cOrgKey, Value: value}}
		node, created, err := f.pg.RegisterOrganizationPath(ctx, step5cProject, path)
		if err != nil || !created {
			t.Fatalf("register %s: %v", value, err)
		}
		device := []string{f.device, step5cOtherDevice}[i]
		if err := f.pg.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: device, Key: step5cOrgKey, Value: value, Source: store.LabelSourceManual}); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			hiddenNode = node.ID
		}
	}
	member := store.OperationProtectionMember{DeviceID: step5cOtherDevice}
	if err := f.db.QueryRowContext(ctx, `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, member.DeviceID).Scan(&member.InstanceID); err != nil {
		t.Fatal(err)
	}
	return hiddenNode, store.OperationProtectionSet{ID: uuid.NewString(), Name: step5cRestrictedSet,
		Members: []store.OperationProtectionMember{member}}
}

func step5cSubmitReboot(t *testing.T, h http.Handler, c *http.Cookie, devices ...string) step5cReceipt {
	t.Helper()
	spec := map[string]any{
		"kind": "reboot", "verb": "reboot.batch", "device_ids": devices, "input": map[string]any{},
	}
	var preview struct {
		Proof  string `json:"preview_proof"`
		Digest string `json:"preview_sha256"`
		Policy string `json:"policy_version"`
		Authz  string `json:"authz_version"`
	}
	jarvisTestRead(t, step5cJSONRequest(t, h, c, http.MethodPost, operationRequestPath+"/preview", spec, 200), &preview)
	spec["preview_proof"] = preview.Proof
	spec["preview_sha256"] = preview.Digest
	spec["expected_policy_version"] = preview.Policy
	spec["expected_authz_version"] = preview.Authz
	var result step5cReceipt
	jarvisTestRead(t, step5cJSONRequest(t, h, c, http.MethodPost, operationRequestPath, spec, 202), &result)
	if result.State != "awaiting_review" || !validTerminalFileUUID(result.ID) {
		t.Fatalf("expected a pending synthetic reboot: %+v", result)
	}
	return result
}

func TestOperationReviewStep5CProjectionPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	a, b := f.handlers[0], f.handlers[1]
	hiddenNode, set := step5cPolicyFixture(t, f)
	grantJarvisFixtureRole(t, f.db, "5b-hidden", "", "", store.RBACActionOperationReviewPolicyManage)
	admin := w1aPGLogin(t, a, "admin", f.password)
	manager := w1aPGLogin(t, a, "5b-hidden", f.password)
	maker := w1aPGLogin(t, a, "5b-maker", f.password)
	checker := w1aPGLogin(t, a, "5b-checker", f.password)
	policy := step5cReadPolicy(t, a, admin)
	for i := range policy.Defaults {
		if policy.Defaults[i].Kind == store.OperationReboot {
			policy.Defaults[i].Mode = store.OperationDualReview
		}
	}
	policy.Sets = []store.OperationProtectionSet{set}
	rule := store.OperationPolicyRule{ID: uuid.NewString(), Kind: store.OperationReboot,
		Mode: store.OperationDualReview, Threshold: 1, Scope: store.OperationDeviceNode, NodeID: hiddenNode}
	policy.Rules = append(policy.Rules, rule)
	step5cPublishPolicy(t, a, admin, policy)

	t.Run("independent-directory-authority-and-simulation", func(t *testing.T) {
		projected := step5cReadPolicy(t, b, manager)
		if !slices.Contains(projected.MaskedRules, rule.ID) || !slices.Contains(projected.MaskedSets, set.ID) {
			t.Fatalf("missing restricted references: %+v", projected)
		}
		for _, suffix := range []string{"", "/versions/" + projected.PolicyVersion, "/protection-sets", "/audit"} {
			out := step5cJSONRequest(t, b, manager, http.MethodGet, operationPolicyPath+suffix, nil, 200)
			for _, denied := range []string{step5cOtherDevice, hiddenNode, set.Name, set.Members[0].InstanceID} {
				if strings.Contains(out.Body.String(), denied) {
					t.Fatalf("restricted scalar was exposed via policy %s", suffix)
				}
			}
		}
		var simulation struct {
			Count int    `json:"target_count"`
			Mode  string `json:"effective_mode"`
		}
		jarvisTestRead(t, step5cJSONRequest(t, b, manager, http.MethodPost, operationPolicyPath+"/simulate", map[string]any{
			"verb": "reboot.batch", "synthetic_count": 5,
		}, 200), &simulation)
		if simulation.Count != 5 || simulation.Mode != "dual_review" {
			t.Fatalf("unexpected synthetic simulation: %+v", simulation)
		}
		probe := func(device string, status int) string {
			t.Helper()
			return step5cJSONRequest(t, b, manager, http.MethodPost, operationPolicyPath+"/simulate", map[string]any{
				"verb": "reboot.batch", "device_ids": []string{device},
			}, status).Body.String()
		}
		if probe(step5cOtherDevice, 403) != probe("5c-unknown-device", 403) {
			t.Fatal("restricted simulation can distinguish unknown and unreadable devices")
		}
		grantJarvisFixtureRole(t, f.db, "5b-hidden", "", "", "device.read")
		projected = step5cReadPolicy(t, b, manager)
		if slices.Contains(projected.MaskedSets, set.ID) || !slices.Contains(projected.MaskedRules, rule.ID) {
			t.Fatalf("device read must reveal only the protected device reference: %+v", projected)
		}
		grantJarvisFixtureRole(t, f.db, "5b-hidden", "", "", "device.organization.read")
		projected = step5cReadPolicy(t, b, manager)
		if slices.Contains(projected.MaskedRules, rule.ID) {
			t.Fatalf("organization read did not reveal the authorized node: %+v", projected)
		}
		probe(step5cOtherDevice, 200)
	})

	t.Run("cross-instance-page-rechecks-entire-target-range", func(t *testing.T) {
		full := step5cSubmitReboot(t, a, maker, f.device, step5cOtherDevice)
		single := step5cSubmitReboot(t, a, maker, f.device)
		type targetPage struct {
			IDs  []string `json:"device_ids"`
			Next string   `json:"next_cursor"`
		}
		var first, second targetPage
		path := operationRequestPath + "/" + full.ID + "/targets?limit=1"
		jarvisTestRead(t, step5cJSONRequest(t, a, checker, http.MethodGet, path, nil, 200), &first)
		if !slices.Equal(first.IDs, []string{f.device}) || first.Next == "" {
			t.Fatalf("unexpected first page: %+v", first)
		}
		next := path + "&cursor=" + url.QueryEscape(first.Next)
		jarvisTestRead(t, step5cJSONRequest(t, b, checker, http.MethodGet, next, nil, 200), &second)
		if !slices.Equal(second.IDs, []string{step5cOtherDevice}) || second.Next != "" {
			t.Fatalf("unexpected second page: %+v", second)
		}
		w1aPGExec(t, f.db, `DELETE FROM iam.rbac_bindings WHERE user_id='5b-checker'`)
		node := store.OrganizationNodeID(step5cProject, []store.LabelValue{{Key: step5cOrgKey, Value: "visible"}})
		grantJarvisFixtureRole(t, f.db, "5b-checker", step5cProject, node, "device.read", "operation.reboot.review.decide")
		hidden := step5cJSONRequest(t, b, checker, http.MethodGet, next, nil, 404)
		absent := step5cJSONRequest(t, b, checker, http.MethodGet, operationRequestPath+"/"+uuid.NewString()+"/targets?limit=1", nil, 404)
		if hidden.Body.String() != absent.Body.String() {
			t.Fatal("restricted page exposes existence of a request")
		}
		var list struct {
			Items []step5cReceipt `json:"items"`
			Next  string          `json:"next_cursor"`
		}
		jarvisTestRead(t, step5cJSONRequest(t, b, checker, http.MethodGet, operationRequestPath+"?view=assigned_to_me&limit=1", nil, 200), &list)
		if len(list.Items) != 1 || list.Items[0].ID != single.ID || list.Next != "" {
			t.Fatalf("hidden request changes the list or cursor: %+v", list)
		}
		w1aPGAssert(t, f.db, "read and pending requests cannot enqueue", `SELECT
			(SELECT count(*) FROM ops.operation_requests)=2
			AND NOT EXISTS (SELECT FROM ops.operation_permits)
			AND NOT EXISTS (SELECT FROM ops.commands)`)
	})
}

func TestOperationReviewStep5CVersionReconnectPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	a := httptest.NewServer(f.handlers[0])
	b := httptest.NewServer(f.handlers[1])
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	cookie := w1aPGLogin(t, f.handlers[0], "admin", f.password)
	ctx, end := context.WithTimeout(t.Context(), 14*time.Second)
	defer end()

	subscribe := func(t *testing.T, server *httptest.Server) (*bufio.Scanner, io.Closer) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+authorityEventsPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(cookie)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" {
			t.Fatalf("unexpected SSE response %s", resp.Status)
		}
		return bufio.NewScanner(resp.Body), resp.Body
	}
	read := func(t *testing.T, stream *bufio.Scanner, event, key string) int64 {
		t.Helper()
		for stream.Scan() {
			if stream.Text() != "event: "+event {
				continue
			}
			if !stream.Scan() {
				t.Fatal("SSE data missing", stream.Err())
			}
			value, ok := strings.CutPrefix(stream.Text(), "data: ")
			var data map[string]string
			if !ok || json.Unmarshal([]byte(value), &data) != nil || len(data) != 1 {
				t.Fatalf("SSE contains fields beyond its single decimal version: %q", value)
			}
			version, err := strconv.ParseInt(data[key], 10, 64)
			if err != nil || version <= 0 || strconv.FormatInt(version, 10) != data[key] {
				t.Fatalf("invalid %s version: %q", event, value)
			}
			return version
		}
		t.Fatal("SSE stream ended", stream.Err())
		return 0
	}
	aStream, closeA := subscribe(t, a)
	bStream, _ := subscribe(t, b)
	auth := read(t, aStream, "authority", "authz_version")
	op := read(t, aStream, "operation", "operation_event_version")
	if read(t, bStream, "authority", "authz_version") != auth || read(t, bStream, "operation", "operation_event_version") != op {
		t.Fatal("initial instance versions differ")
	}
	closeA.Close()
	for range 100 {
		w1aPGExec(t, f.db, `UPDATE ops.operation_event_head SET operation_event_version=operation_event_version+1 WHERE id=1`)
	}
	for previous := op; previous < op+100; {
		got := read(t, bStream, "operation", "operation_event_version")
		if got <= previous || got > op+100 {
			t.Fatalf("version event storm violated monotonicity: previous=%d current=%d ceiling=%d", previous, got, op+100)
		}
		previous = got
	}
	reconnected, closer := subscribe(t, a)
	defer closer.Close()
	gotAuth := read(t, reconnected, "authority", "authz_version")
	gotOp := read(t, reconnected, "operation", "operation_event_version")
	if gotAuth != auth || gotOp < op || gotOp > op+100 {
		t.Fatalf("reconnected stream showed an invalid snapshot: %d/%d", gotAuth, gotOp)
	}
	// Reconnect can open immediately before the other instance's next poll.
	for gotOp < op+100 {
		next := read(t, reconnected, "operation", "operation_event_version")
		if next <= gotOp || next > op+100 {
			t.Fatal("reconnected stream did not advance toward the operation high watermark")
		}
		gotOp = next
	}
}
