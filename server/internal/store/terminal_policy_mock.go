package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

type mockTerminalPolicy struct {
	item    TerminalPolicyItem
	binding terminalPolicyBinding
	deleted bool
}

func (s *MockStore) mockTerminalPolicyActorLocked(actorID string) (User, error) {
	for _, u := range s.users {
		if u.ID == actorID {
			u.LabelGrants = s.listUserLabelGrantsLocked(u.ID)
			return u, nil
		}
	}
	return User{}, ErrTerminalPolicyForbidden
}

func (s *MockStore) initTerminalPoliciesLocked() {
	if s.terminalPolicies != nil {
		return
	}
	s.terminalPolicies = map[TerminalPolicyModule]map[string]mockTerminalPolicy{
		TerminalPolicyPull: {}, TerminalPolicyApps: {}, TerminalPolicyParams: {}, TerminalPolicyTemplates: {},
	}
	number := func(n float64) *float64 { return &n }
	seeds := []ParameterDefinitionInput{
		{Key: "agent_log_level", Name: "Agent 日志级别", ControlType: "select", DefaultValue: json.RawMessage(`"info"`), Options: []string{"debug", "info", "warn", "error"}, MinAgentVersion: "1.20.0"},
		{Key: "auto_reboot_enabled", Name: "定时自动重启", ControlType: "boolean", DefaultValue: json.RawMessage("false"), MinAgentVersion: "1.16.0"},
		{Key: "auto_reboot_time", Name: "重启时间点", ControlType: "time", DefaultValue: json.RawMessage(`"03:00"`), MinAgentVersion: "1.16.0"},
		{Key: "heartbeat_interval_sec", Name: "心跳上报周期", ControlType: "number", DefaultValue: json.RawMessage("60"), MinValue: number(10), MaxValue: number(600), MinAgentVersion: "1.21.0"},
		{Key: "screen_brightness", Name: "屏幕亮度", ControlType: "range", DefaultValue: json.RawMessage("70"), MinValue: number(0), MaxValue: number(100), MinAgentVersion: "1.16.0"},
		{Key: "screen_timeout_sec", Name: "屏幕休眠时间", ControlType: "number", DefaultValue: json.RawMessage("300"), MinValue: number(15), MaxValue: number(3600), MinAgentVersion: "1.20.0"},
		{Key: "volume_level", Name: "系统音量", ControlType: "range", DefaultValue: json.RawMessage("45"), MinValue: number(0), MaxValue: number(100), MinAgentVersion: "1.16.0"},
	}
	now := time.Now().UTC()
	for _, seed := range seeds {
		key := seed.Key
		seed.Platforms, seed.Enabled = terminalPolicyPlatforms, true
		converted, err := validateTerminalPolicyItem(TerminalPolicyParams, &seed, "")
		if err != nil {
			panic(err) // Bad immutable fixture, not user input.
		}
		def := converted.(*TerminalParameterDefinition)
		def.Builtin, def.Revision = true, 1
		s.terminalPolicies[TerminalPolicyParams][key] = mockTerminalPolicy{item: def}
		s.terminalPolicyAudit = append(s.terminalPolicyAudit, TerminalPolicyAuditEntry{
			ID: int64(len(s.terminalPolicyAudit) + 1), Actor: "系统迁移", Time: now, Module: TerminalPolicyParams,
			Action: "seed", Summary: "初始化参数 · " + def.Name, Reason: "内置基础参数", ObjectKey: key, Revision: 1,
		})
	}
}

func copyTerminalPolicyItem(module TerminalPolicyModule, item TerminalPolicyItem) (TerminalPolicyItem, error) {
	raw, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	return decodeTerminalPolicy(module, raw)
}

func (s *MockStore) mockTerminalDefinitionsLocked() map[string]*TerminalParameterDefinition {
	out := make(map[string]*TerminalParameterDefinition)
	for key, entry := range s.terminalPolicies[TerminalPolicyParams] {
		if !entry.deleted {
			out[key] = entry.item.(*TerminalParameterDefinition)
		}
	}
	return out
}

func (s *MockStore) mockProjectPolicyItemLocked(module TerminalPolicyModule, item TerminalPolicyItem) (TerminalPolicyItem, error) {
	out, err := copyTerminalPolicyItem(module, item)
	if err != nil {
		return nil, err
	}
	if t, ok := out.(*TerminalParameterTemplate); ok {
		if err := validateTerminalTemplate(t, s.mockTerminalDefinitionsLocked()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *MockStore) ListTerminalPolicies(ctx context.Context, module TerminalPolicyModule, q TerminalPolicyQuery) (TerminalPolicyPage, error) {
	if _, err := terminalPolicyTable(module); err != nil {
		return TerminalPolicyPage{}, err
	}
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return TerminalPolicyPage{}, err
	}
	out := TerminalPolicyPage{Items: []TerminalPolicyItem{}, Page: q.Page, PageSize: q.PageSize}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	s.initTerminalPoliciesLocked()
	var keys []string
	for key, r := range s.terminalPolicies[module] {
		if !r.deleted && terminalPolicyMatchesQuery(r.item, q) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	out.Total = len(keys)
	for _, key := range terminalPolicyPageSlice(keys, q) {
		item, err := s.mockProjectPolicyItemLocked(module, s.terminalPolicies[module][key].item)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

func (s *MockStore) GetTerminalPolicy(ctx context.Context, module TerminalPolicyModule, key string) (TerminalPolicyItem, error) {
	if _, err := terminalPolicyTable(module); err != nil {
		return nil, err
	}
	if (module == TerminalPolicyParams && !ValidTerminalParameterKey(key)) ||
		(module != TerminalPolicyParams && !canonicalAccountUUID(key)) {
		return nil, ErrInvalidTerminalPolicy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.initTerminalPoliciesLocked()
	r, ok := s.terminalPolicies[module][key]
	if !ok || r.deleted {
		return nil, ErrTerminalPolicyNotFound
	}
	return s.mockProjectPolicyItemLocked(module, r.item)
}

func (s *MockStore) ListTerminalPolicyAudit(ctx context.Context, module TerminalPolicyModule, q TerminalPolicyQuery) (TerminalPolicyAuditPage, error) {
	if module != "" {
		if _, err := terminalPolicyTable(module); err != nil {
			return TerminalPolicyAuditPage{}, err
		}
	}
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return TerminalPolicyAuditPage{}, err
	}
	out := TerminalPolicyAuditPage{Items: []TerminalPolicyAuditEntry{}, Page: q.Page, PageSize: q.PageSize}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	s.initTerminalPoliciesLocked()
	matches := make([]TerminalPolicyAuditEntry, 0)
	for i := len(s.terminalPolicyAudit) - 1; i >= 0; i-- {
		entry := s.terminalPolicyAudit[i]
		if module == "" || entry.Module == module {
			matches = append(matches, entry)
		}
	}
	out.Total = len(matches)
	out.Items = terminalPolicyPageSlice(matches, q)
	return out, nil
}

func (s *MockStore) MutateTerminalPolicy(ctx context.Context, actorID string, module TerminalPolicyModule, m TerminalPolicyMutation) (TerminalPolicyItem, error) {
	reason, err := ValidateTerminalPolicyReason(m.Reason)
	if err != nil {
		return nil, err
	}
	if _, err := terminalPolicyTable(module); err != nil {
		return nil, err
	}
	if (m.Key == "" && (m.Revision != 0 || m.Item == nil)) || (m.Key != "" && m.Revision < 1) {
		return nil, ErrInvalidTerminalPolicy
	}
	if m.Key != "" && ((module == TerminalPolicyParams && !ValidTerminalParameterKey(m.Key)) ||
		(module != TerminalPolicyParams && !canonicalAccountUUID(m.Key))) {
		return nil, ErrInvalidTerminalPolicy
	}
	var after TerminalPolicyItem
	if m.Item != nil {
		after, err = validateTerminalPolicyItem(module, m.Item, m.Key)
		if err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	actor, err := s.mockTerminalPolicyActorLocked(actorID)
	if err != nil || actor.PrincipalKind != PrincipalHuman || actor.ScopeMode != ScopeGlobal || actor.Role != "admin" {
		return nil, ErrTerminalPolicyForbidden
	}
	s.initTerminalPoliciesLocked()
	binding, err := s.mockTerminalPolicyBindingLocked(terminalPolicyNode(after))
	if err != nil {
		return nil, err
	}
	policies := s.terminalPolicies[module]
	var before TerminalPolicyItem
	if m.Key != "" {
		prev, ok := policies[m.Key]
		if !ok || prev.deleted {
			return nil, ErrTerminalPolicyNotFound
		}
		before, err = s.mockProjectPolicyItemLocked(module, prev.item)
		if err != nil {
			return nil, err
		}
		if before.policyMeta().Revision != m.Revision {
			return nil, ErrTerminalPolicyRevisionConflict
		}
	}
	if template, ok := after.(*TerminalParameterTemplate); ok {
		if err := validateTerminalTemplate(template, s.mockTerminalDefinitionsLocked()); err != nil {
			return nil, err
		}
	}
	action, err := prepareTerminalPolicyChange(before, after, m.Revision)
	if err != nil {
		return nil, err
	}
	if module == TerminalPolicyParams && before != nil {
		if err := s.mockEnsureTerminalParameterChangeLocked(before.(*TerminalParameterDefinition), after); err != nil {
			return nil, err
		}
	}
	var id string
	var revision int64
	if after == nil {
		id, revision = m.Key, before.policyMeta().Revision+1
		deleted, err := copyTerminalPolicyItem(module, before)
		if err != nil {
			return nil, err
		}
		deleted.policyMeta().Revision, deleted.policyMeta().Enabled = revision, false
		switch p := deleted.(type) {
		case *TerminalFilePullPolicy:
			p.OrgNodeID = nil
		case *TerminalAppConfigProfile:
			p.OrgNodeID = nil
		}
		policies[id] = mockTerminalPolicy{item: deleted, deleted: true}
	} else {
		id, revision = terminalPolicyIdentity(after), after.policyMeta().Revision
		if _, ok := policies[id]; before == nil && ok {
			return nil, ErrTerminalPolicyConflict
		}
		if p, ok := after.(*TerminalFilePullPolicy); ok && mockTerminalPullConflict(p, policies) {
			return nil, ErrTerminalPolicyConflict
		}
		persisted, err := copyTerminalPolicyItem(module, after)
		if err != nil {
			return nil, err
		}
		policies[id] = mockTerminalPolicy{item: persisted, binding: binding}
	}
	s.terminalPolicyAudit = append(s.terminalPolicyAudit, TerminalPolicyAuditEntry{
		ID: int64(len(s.terminalPolicyAudit) + 1), Actor: actor.Username, Time: time.Now().UTC(), Module: module,
		Action: action, Summary: terminalPolicySummary(action, before, after), Reason: reason, ObjectKey: id, Revision: revision,
	})
	return after, nil
}

func mockTerminalPullConflict(p *TerminalFilePullPolicy, policies map[string]mockTerminalPolicy) bool {
	_, comparable, _ := policyPath(p.Path, p.Platform, true)
	for key, r := range policies {
		if key == p.ID || r.deleted {
			continue
		}
		existing := r.item.(*TerminalFilePullPolicy)
		if p.Platform != existing.Platform || !samePolicyNode(p.OrgNodeID, existing.OrgNodeID) {
			continue
		}
		_, other, _ := policyPath(existing.Path, existing.Platform, true)
		if comparable == other {
			return true
		}
	}
	return false
}

func samePolicyNode(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func (s *MockStore) mockEnsureTerminalParameterChangeLocked(before *TerminalParameterDefinition, after TerminalPolicyItem) error {
	defs := s.mockTerminalDefinitionsLocked()
	for _, entry := range s.terminalPolicies[TerminalPolicyTemplates] {
		if entry.deleted {
			continue
		}
		t := entry.item.(*TerminalParameterTemplate)
		if _, ok := t.Values[before.Key]; !ok {
			continue
		}
		d, ok := after.(*TerminalParameterDefinition)
		if !ok || terminalParameterNarrows(before, d) {
			return ErrTerminalParameterInUse
		}
		defs[before.Key] = d
		copied, err := copyTerminalPolicyItem(TerminalPolicyTemplates, t)
		if err != nil {
			return err
		}
		if err := validateTerminalTemplate(copied.(*TerminalParameterTemplate), defs); err != nil {
			return ErrTerminalParameterInUse
		}
	}
	return nil
}

func (s *MockStore) mockTerminalPolicyBindingLocked(nodeID *string) (terminalPolicyBinding, error) {
	if nodeID == nil {
		return terminalPolicyBinding{}, nil
	}
	for id, p := range s.projects {
		if OrganizationNodeID(id, nil) == *nodeID {
			return policyProjectBinding(id), nil
		}
		if path := s.organizationPaths[id][*nodeID]; path != nil {
			if OrganizationNodeID(id, path) == *nodeID && validateOrganizationPathShape(p, path) == nil && organizationPathAllowed(s.organizationDimensionsLocked(), path) {
				return policyPathBinding(id, *nodeID), nil
			}
			return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
		}
	}
	return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
}

func (s *MockStore) mockTerminalPolicyUsesOrgLocked(projectID, labelKey, labelValue string) bool {
	if projectID != "" {
		return len(s.mockTerminalPolicyOrgReferencesLocked(projectID)) > 0
	}
	for id, p := range s.projects {
		for _, r := range s.mockTerminalPolicyOrgReferencesLocked(id) {
			if r.root {
				if labelValue == "" && slices.Contains(p.Dimensions, labelKey) ||
					labelValue != "" && len(p.Dimensions) > 0 && p.Dimensions[0] == labelKey {
					return true
				}
				continue
			}
			for _, pair := range r.path {
				if pair.Key == labelKey && (labelValue == "" || pair.Value == labelValue) {
					return true
				}
			}
		}
	}
	return false
}

func (s *MockStore) mockTerminalPolicyOrgReferencesLocked(projectID string) []terminalPolicyOrgReference {
	var out []terminalPolicyOrgReference
	for _, module := range []TerminalPolicyModule{TerminalPolicyPull, TerminalPolicyApps} {
		for _, r := range s.terminalPolicies[module] {
			if r.deleted || r.binding.projectID == nil || *r.binding.projectID != projectID {
				continue
			}
			if r.binding.pathNodeID == nil {
				out = append(out, terminalPolicyOrgReference{root: true})
			} else {
				out = append(out, terminalPolicyOrgReference{path: s.organizationPaths[projectID][*r.binding.pathNodeID]})
			}
		}
	}
	return out
}
