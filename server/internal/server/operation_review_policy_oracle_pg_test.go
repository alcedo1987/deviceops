//go:build integration

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestOperationReviewPolicyRestrictedPublishPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	handler := f.handlers[0]
	role := uuid.NewString()
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic policy manager')`, role)
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, store.RBACActionOperationReviewPolicyManage)
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES('5b-hidden',$1,'global')`, role)
	admin := w1aPGLogin(t, handler, "admin", f.password)
	manager := w1aPGLogin(t, handler, "5b-hidden", f.password)

	const otherDevice = "5b-unreadable-unprotected-device"
	w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,$1,'windows','windows','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, otherDevice)
	member := func(device string) store.OperationProtectionMember {
		t.Helper()
		m := store.OperationProtectionMember{DeviceID: device}
		if err := f.db.QueryRowContext(t.Context(), `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, device).Scan(&m.InstanceID); err != nil {
			t.Fatal(err)
		}
		return m
	}
	const name = "Synthetic confidential protection set"
	setID := uuid.NewString()
	hidden, other := member(f.device), member(otherDevice)
	read := func(cookie *http.Cookie) operationPolicyBody {
		t.Helper()
		var view struct {
			Version      string                         `json:"policy_version"`
			AuthzVersion string                         `json:"authz_version"`
			Defaults     []store.OperationPolicyDefault `json:"defaults"`
			Rules        []store.OperationPolicyRule    `json:"rules"`
			Sets         []store.OperationProtectionSet `json:"protection_sets"`
		}
		jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, operationPolicyPath, "", cookie), http.StatusOK), &view)
		return operationPolicyBody{Version: view.Version, AuthzVersion: view.AuthzVersion, Reason: "Synthetic projected policy update",
			Defaults: view.Defaults, Rules: view.Rules, Sets: view.Sets}
	}
	publish := func(t *testing.T, cookie *http.Cookie, body operationPolicyBody, status int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := w1aPGRequest(http.MethodPut, operationPolicyPath, string(raw), cookie)
		req.Header.Set("Idempotency-Key", uuid.NewString())
		return w1aPGExpect(t, handler, req, status)
	}
	initial := read(admin)
	initial.Sets = []store.OperationProtectionSet{{ID: setID, Name: name, Members: []store.OperationProtectionMember{hidden}}}
	protectedRule := store.OperationPolicyRule{ID: uuid.NewString(), Kind: store.OperationReboot, Mode: store.OperationDualReview,
		Threshold: 1, Scope: store.OperationProtectedSet, ProtectionSetID: setID}
	initial.Rules = append(initial.Rules, protectedRule)
	publish(t, admin, initial, http.StatusOK)
	projected := read(manager)
	if len(projected.Sets) != 1 || projected.Sets[0].ID != setID || projected.Sets[0].Name != "" || len(projected.Sets[0].Members) != 0 {
		t.Fatalf("unexpected projection: %+v", projected.Sets)
	}
	newSet := func(members ...store.OperationProtectionMember) store.OperationProtectionSet {
		if members == nil {
			members = []store.OperationProtectionMember{}
		}
		return store.OperationProtectionSet{ID: setID, Members: members}
	}
	missing := store.OperationProtectionMember{DeviceID: "5b-nonexistent-device", InstanceID: uuid.NewString()}
	wrongHidden := store.OperationProtectionMember{DeviceID: hidden.DeviceID, InstanceID: uuid.NewString()}
	wrongOther := store.OperationProtectionMember{DeviceID: other.DeviceID, InstanceID: uuid.NewString()}
	var denial string
	for _, tc := range []struct {
		name string
		sets []store.OperationProtectionSet
	}{
		{"actual-name", []store.OperationProtectionSet{{ID: setID, Name: name, Members: []store.OperationProtectionMember{}}}},
		{"guessed-name", []store.OperationProtectionSet{{ID: setID, Name: "Wrong set name", Members: []store.OperationProtectionMember{}}}},
		{"actual-hidden-member", []store.OperationProtectionSet{newSet(hidden)}},
		{"conflicting-hidden-member", []store.OperationProtectionSet{newSet(wrongHidden)}},
		{"nonexistent-device", []store.OperationProtectionSet{newSet(missing)}},
		{"unreadable-device", []store.OperationProtectionSet{newSet(other)}},
		{"unreadable-device-wrong-instance", []store.OperationProtectionSet{newSet(wrongOther)}},
		{"hidden-guess-in-repeated-set", []store.OperationProtectionSet{newSet(), newSet(hidden)}},
		{"absent-guess-in-repeated-set", []store.OperationProtectionSet{newSet(), newSet(missing)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := projected
			body.Sets = tc.sets
			response := publish(t, manager, body, http.StatusForbidden)
			if !containsOperationError(response.Body.Bytes(), "OPERATION_FORBIDDEN") {
				t.Fatalf("unexpected policy denial: %s", response.Body)
			}
			if denial == "" {
				denial = response.Body.String()
			}
			if response.Body.String() != denial {
				t.Fatalf("denial response differs: %s", response.Body)
			}
		})
	}
	if actual := read(manager).Version; actual != projected.Version {
		t.Fatalf("a denied guess published a new policy: %s", actual)
	}
	changedSelector := projected
	changedSelector.Rules = append([]store.OperationPolicyRule{}, projected.Rules...)
	for i := range changedSelector.Rules {
		if changedSelector.Rules[i].ID == protectedRule.ID {
			changedSelector.Rules[i].Scope = store.OperationGlobal
			changedSelector.Rules[i].ProtectionSetID = ""
		}
	}
	publish(t, manager, changedSelector, http.StatusForbidden)
	projected.Sets = []store.OperationProtectionSet{newSet()}
	rest := make([]store.OperationPolicyRule, 0, len(projected.Rules))
	for _, rule := range projected.Rules {
		if rule.ID != protectedRule.ID {
			rest = append(rest, rule)
		}
	}
	projected.Rules = rest
	publish(t, manager, projected, http.StatusOK)
	visible := read(admin)
	if len(visible.Sets) != 1 || visible.Sets[0].ID != setID || visible.Sets[0].Name != name ||
		len(visible.Sets[0].Members) != 1 || visible.Sets[0].Members[0] != hidden {
		t.Fatalf("blank projected submission changed hidden policy data: %+v", visible.Sets)
	}
	for _, rule := range visible.Rules {
		if rule == protectedRule {
			return
		}
	}
	t.Fatalf("omitting restricted protection rule must preserve the selector: %+v", visible.Rules)
}
