package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
)

func newTerminalPolicyFixture(t *testing.T) *MockStore {
	t.Helper()
	s := NewMockStore()
	for _, u := range []User{
		{ID: "policy-admin", Username: "admin", Role: "admin", ScopeMode: ScopeGlobal},
		{ID: "policy-viewer", Username: "viewer", Role: "viewer", ScopeMode: ScopeGlobal},
		{ID: "policy-restricted", Username: "restricted", Role: "admin", ScopeMode: ScopeRestricted},
	} {
		if err := s.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestTerminalPolicyMockRevisionAndAudit(t *testing.T) {
	ctx := context.Background()
	s := newTerminalPolicyFixture(t)
	item := &PullPolicyInput{Name: "Logs 100%_", Platform: "windows", OrgNodeID: json.RawMessage("null"),
		Path: `C:\Business\Logs`, Extensions: []string{"*.log"}, MaxMB: 20, Enabled: true}
	m := TerminalPolicyMutation{Item: item, Reason: "  approval  "}
	for _, actor := range []string{"policy-viewer", "policy-restricted", "missing"} {
		if _, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyPull, m); !errors.Is(err, ErrTerminalPolicyForbidden) {
			t.Fatalf("%s: %v", actor, err)
		}
	}
	got, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, m)
	if err != nil {
		t.Fatal(err)
	}
	policy := got.(*TerminalFilePullPolicy)
	m.Key, m.Revision = policy.ID, policy.Revision
	if _, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, m); !errors.Is(err, ErrNoPolicyChange) {
		t.Fatalf("no-op: %v", err)
	}
	item.Enabled = false
	updated, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, m)
	if err != nil || updated.policyMeta().Revision != 2 {
		t.Fatalf("disable result %+v, %v", updated, err)
	}
	item.MaxMB = 21
	if _, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, m); !errors.Is(err, ErrTerminalPolicyRevisionConflict) {
		t.Fatalf("stale write: %v", err)
	}
	duplicate := *item
	duplicate.Path = `c:/BUSINESS/logs`
	if _, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, TerminalPolicyMutation{Item: &duplicate, Reason: "duplicate"}); !errors.Is(err, ErrTerminalPolicyConflict) {
		t.Fatalf("duplicate disabled path: %v", err)
	}
	rows, err := s.ListTerminalPolicies(ctx, TerminalPolicyPull, TerminalPolicyQuery{Search: "100%_"})
	if err != nil || rows.Total != 1 {
		t.Fatalf("literal query: %+v %v", rows, err)
	}
	rows, err = s.ListTerminalPolicies(ctx, TerminalPolicyPull, TerminalPolicyQuery{EnabledOnly: true})
	if err != nil || rows.Total != 0 {
		t.Fatalf("enabled filter: %+v %v", rows, err)
	}
	if _, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, TerminalPolicyMutation{Key: m.Key, Revision: 2, Reason: "retire"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTerminalPolicy(ctx, TerminalPolicyPull, m.Key); !errors.Is(err, ErrTerminalPolicyNotFound) {
		t.Fatalf("deleted record still visible: %v", err)
	}
	if _, err := s.MutateTerminalPolicy(ctx, "policy-admin", TerminalPolicyPull, TerminalPolicyMutation{Item: &duplicate, Reason: "path released"}); err != nil {
		t.Fatal(err)
	}
	audit, err := s.ListTerminalPolicyAudit(ctx, TerminalPolicyPull, TerminalPolicyQuery{})
	if err != nil || audit.Total != 4 {
		t.Fatalf("audit: %+v %v", audit, err)
	}
	if !slices.EqualFunc(audit.Items, []string{"create", "delete", "disable", "create"}, func(e TerminalPolicyAuditEntry, v string) bool { return e.Action == v }) ||
		audit.Items[3].Reason != "approval" || audit.Items[1].Revision != 3 || audit.Items[1].Actor != "admin" {
		t.Fatalf("audit content: %+v", audit.Items)
	}
}

func TestTerminalPolicyMockTemplateDependencies(t *testing.T) {
	ctx := context.Background()
	s := newTerminalPolicyFixture(t)
	actor := "policy-admin"
	defs, err := s.ListTerminalPolicies(ctx, TerminalPolicyParams, TerminalPolicyQuery{})
	if err != nil || defs.Total != 7 {
		t.Fatalf("seed definitions %+v, %v", defs, err)
	}
	templates, err := s.ListTerminalPolicies(ctx, TerminalPolicyTemplates, TerminalPolicyQuery{})
	if err != nil || templates.Total != 0 {
		t.Fatalf("prototype templates entered live store %+v, %v", templates, err)
	}
	candidate := &ParameterTemplateInput{Name: "Fixture", Enabled: false, Values: map[string]json.RawMessage{
		"screen_brightness": json.RawMessage("85"), "heartbeat_interval_sec": json.RawMessage("60"),
	}}
	item, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyTemplates, TerminalPolicyMutation{Item: candidate, Reason: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	template := item.(*TerminalParameterTemplate)
	if len(template.Platforms) != 4 || template.MinAgentVersion != "1.21.0" {
		t.Fatalf("incorrect derived template data %+v", template)
	}
	brightness, err := s.GetTerminalPolicy(ctx, TerminalPolicyParams, "screen_brightness")
	if err != nil {
		t.Fatal(err)
	}
	d := brightness.(*TerminalParameterDefinition)
	minimum := 1.0
	change := &ParameterDefinitionInput{Key: d.Key, Name: d.Name, ControlType: d.ControlType, DefaultValue: d.DefaultValue, MinValue: &minimum,
		MaxValue: d.MaxValue, Platforms: d.Platforms, MinAgentVersion: d.MinAgentVersion, Enabled: true}
	for _, enabled := range []bool{true, false} {
		change.Enabled = enabled
		_, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyParams, TerminalPolicyMutation{Key: d.Key, Revision: d.Revision, Item: change, Reason: "change"})
		if !errors.Is(err, ErrTerminalParameterInUse) {
			t.Fatalf("narrow/disable was not fenced by disabled template: %v", err)
		}
	}
	if _, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyParams, TerminalPolicyMutation{Key: d.Key, Revision: d.Revision, Reason: "retire"}); !errors.Is(err, ErrTerminalParameterInUse) {
		t.Fatalf("in-use delete: %v", err)
	}
	if _, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyTemplates, TerminalPolicyMutation{Key: template.ID, Revision: 1, Reason: "retire template"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyParams, TerminalPolicyMutation{Key: d.Key, Revision: d.Revision, Reason: "retire definition"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MutateTerminalPolicy(ctx, actor, TerminalPolicyParams, TerminalPolicyMutation{Item: change, Reason: "name reuse"}); !errors.Is(err, ErrTerminalPolicyConflict) {
		t.Fatalf("soft-deleted key reused: %v", err)
	}
}

func TestTerminalPolicyMockConcurrentDirectoryUniqueness(t *testing.T) {
	s := newTerminalPolicyFixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := s.MutateTerminalPolicy(context.Background(), "policy-admin", TerminalPolicyPull, TerminalPolicyMutation{Reason: "fixture", Item: &PullPolicyInput{
				Name: "rule", Platform: "linux", OrgNodeID: json.RawMessage("null"), Path: "/opt/fixture/logs", Extensions: []string{"*.log"}, MaxMB: 10, Enabled: true,
			}})
			results <- err
		})
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrTerminalPolicyConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("concurrent result success=%d conflict=%d", success, conflict)
	}
}
