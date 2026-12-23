package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/lib/pq"
)

type terminalPolicyRelation struct {
	table, key, search string
}

func terminalPolicyTable(module TerminalPolicyModule) (terminalPolicyRelation, error) {
	switch module {
	case TerminalPolicyPull:
		return terminalPolicyRelation{"ops.terminal_file_pull_policies", "id", "p.name,p.platform,p.path"}, nil
	case TerminalPolicyApps:
		return terminalPolicyRelation{"ops.terminal_app_config_profiles", "id", "p.name,p.platform,p.root"}, nil
	case TerminalPolicyParams:
		return terminalPolicyRelation{"ops.terminal_parameter_definitions", "key", "p.name,p.key,p.control_type"}, nil
	case TerminalPolicyTemplates:
		return terminalPolicyRelation{"ops.terminal_parameter_templates", "id", "p.name"}, nil
	default:
		return terminalPolicyRelation{}, ErrInvalidTerminalPolicy
	}
}

func terminalPolicySelect(module TerminalPolicyModule) string {
	base := `to_jsonb(p) || jsonb_build_object('revision',p.revision::text)`
	if module == TerminalPolicyTemplates {
		base += ` || jsonb_build_object('values',coalesce((
			SELECT jsonb_object_agg(v.parameter_key,v.value) FROM ops.terminal_parameter_template_values v
			WHERE v.template_id=p.id
		),'{}'::jsonb))`
	}
	return base
}

func decodeTerminalPolicy(module TerminalPolicyModule, raw []byte) (TerminalPolicyItem, error) {
	var item TerminalPolicyItem
	switch module {
	case TerminalPolicyPull:
		item = &TerminalFilePullPolicy{}
	case TerminalPolicyApps:
		item = &TerminalAppConfigProfile{}
	case TerminalPolicyParams:
		item = &TerminalParameterDefinition{}
	case TerminalPolicyTemplates:
		item = &TerminalParameterTemplate{}
	default:
		return nil, ErrInvalidTerminalPolicy
	}
	if err := json.Unmarshal(raw, item); err != nil {
		return nil, err
	}
	if d, ok := item.(*TerminalParameterDefinition); ok {
		var err error
		d.DefaultValue, err = normalizedParameterValue(d, d.DefaultValue)
		if err != nil {
			return nil, err
		}
	}
	return item, nil
}

func readTerminalPolicyPG(ctx context.Context, tx *sql.Tx, module TerminalPolicyModule, key string, lock bool) (TerminalPolicyItem, error) {
	rel, err := terminalPolicyTable(module)
	if err != nil {
		return nil, err
	}
	if (module == TerminalPolicyParams && !ValidTerminalParameterKey(key)) ||
		(module != TerminalPolicyParams && !canonicalAccountUUID(key)) {
		return nil, ErrInvalidTerminalPolicy
	}
	query := "SELECT " + terminalPolicySelect(module) + " FROM " + rel.table + " p WHERE p." + rel.key + "=$1 AND p.deleted_at IS NULL"
	if lock {
		query += " FOR UPDATE OF p"
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, query, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTerminalPolicyNotFound
	}
	if err != nil {
		return nil, err
	}
	return decodeTerminalPolicy(module, raw)
}

func (s *PGStore) GetTerminalPolicy(ctx context.Context, module TerminalPolicyModule, key string) (TerminalPolicyItem, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	item, err := readTerminalPolicyPG(ctx, tx, module, key, false)
	if err != nil {
		return nil, err
	}
	if err := fillTerminalTemplate(ctx, tx, []TerminalPolicyItem{item}); err != nil {
		return nil, err
	}
	return item, tx.Commit()
}

func (s *PGStore) ListTerminalPolicies(ctx context.Context, module TerminalPolicyModule, q TerminalPolicyQuery) (TerminalPolicyPage, error) {
	rel, err := terminalPolicyTable(module)
	if err != nil {
		return TerminalPolicyPage{}, err
	}
	q, err = normalizeTerminalPolicyQuery(q)
	if err != nil {
		return TerminalPolicyPage{}, err
	}
	out := TerminalPolicyPage{Items: []TerminalPolicyItem{}, Page: q.Page, PageSize: q.PageSize}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	condition := ` FROM ` + rel.table + ` p WHERE p.deleted_at IS NULL
		AND (NOT $1::boolean OR p.enabled)
		AND ($2::text = '' OR EXISTS (SELECT 1 FROM unnest(ARRAY[` + rel.search + `]) AS v
			WHERE strpos(lower(v),lower($2)) > 0))`
	if err := tx.QueryRowContext(ctx, "SELECT count(*)"+condition, q.EnabledOnly, q.Search).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+terminalPolicySelect(module)+condition+" ORDER BY p."+rel.key+
		" LIMIT $3 OFFSET $4", q.EnabledOnly, q.Search, q.PageSize, (q.Page-1)*q.PageSize)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return out, err
		}
		item, err := decodeTerminalPolicy(module, raw)
		if err != nil {
			rows.Close()
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	if err := fillTerminalTemplate(ctx, tx, out.Items); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (s *PGStore) ListTerminalPolicyAudit(ctx context.Context, module TerminalPolicyModule, q TerminalPolicyQuery) (TerminalPolicyAuditPage, error) {
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return TerminalPolicyAuditPage{}, err
	}
	if module != "" {
		if _, err := terminalPolicyTable(module); err != nil {
			return TerminalPolicyAuditPage{}, err
		}
	}
	out := TerminalPolicyAuditPage{Items: []TerminalPolicyAuditEntry{}, Page: q.Page, PageSize: q.PageSize}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	where := ` FROM ops.terminal_policy_audit WHERE ($1::text = '' OR module = $1)`
	if err := tx.QueryRowContext(ctx, "SELECT count(*)"+where, module).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT audit_id,actor_display,occurred_at,module,action,summary,reason,object_key,revision`+
		where+` ORDER BY audit_id DESC LIMIT $2 OFFSET $3`, module, q.PageSize, (q.Page-1)*q.PageSize)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var entry TerminalPolicyAuditEntry
		if err := rows.Scan(&entry.ID, &entry.Actor, &entry.Time, &entry.Module, &entry.Action, &entry.Summary,
			&entry.Reason, &entry.ObjectKey, &entry.Revision); err != nil {
			rows.Close()
			return out, err
		}
		entry.Time = entry.Time.UTC()
		out.Items = append(out.Items, entry)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func terminalPolicyActorScope(u User) (OrganizationScope, error) {
	if u.PrincipalKind != PrincipalHuman || (u.Role != "admin" && u.Role != "operator" && u.Role != "viewer") ||
		(u.ScopeMode != ScopeGlobal && len(u.LabelGrants) == 0) {
		return OrganizationScope{}, ErrTerminalPolicyForbidden
	}
	return OrganizationScope{Global: u.ScopeMode == ScopeGlobal, Grants: u.LabelGrants}, nil
}

func (s *PGStore) MutateTerminalPolicy(ctx context.Context, actorID string, module TerminalPolicyModule, m TerminalPolicyMutation) (TerminalPolicyItem, error) {
	reason, err := ValidateTerminalPolicyReason(m.Reason)
	if err != nil {
		return nil, err
	}
	rel, err := terminalPolicyTable(module)
	if err != nil {
		return nil, err
	}
	if (m.Key == "" && (m.Revision != 0 || m.Item == nil)) || (m.Key != "" && m.Revision < 1) {
		return nil, ErrInvalidTerminalPolicy
	}
	var after TerminalPolicyItem
	if m.Item != nil {
		after, err = validateTerminalPolicyItem(module, m.Item, m.Key)
		if err != nil {
			return nil, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	actor, scope, err := readDomainRBACActor(ctx, tx, actorID, "terminal_policy.write", true)
	if errors.Is(err, ErrEnrollmentForbidden) {
		err = ErrTerminalPolicyForbidden
	}
	if err != nil {
		return nil, err
	}
	if !scope.Global {
		return nil, ErrTerminalPolicyForbidden
	}

	// Resolve and lock parents before locking any of the policy rows.
	var binding terminalPolicyBinding
	if module == TerminalPolicyPull || module == TerminalPolicyApps {
		binding, err = lockTerminalPolicyBinding(ctx, tx, terminalPolicyNode(after))
		if err != nil {
			return nil, err
		}
	}
	var before TerminalPolicyItem
	var defs map[string]*TerminalParameterDefinition
	var candidates []string
	if module == TerminalPolicyTemplates || (module == TerminalPolicyParams && m.Key != "") {
		defs, candidates, err = lockTerminalPolicyDefinitions(ctx, tx, module, m.Key, after)
		if err != nil {
			return nil, err
		}
	}
	if m.Key != "" {
		before, err = readTerminalPolicyPG(ctx, tx, module, m.Key, true)
		if err != nil {
			return nil, err
		}
		if before.policyMeta().Revision != m.Revision {
			return nil, ErrTerminalPolicyRevisionConflict
		}
	}
	if module == TerminalPolicyTemplates {
		for _, item := range []TerminalPolicyItem{before, after} {
			if t, ok := item.(*TerminalParameterTemplate); ok {
				if err := validateTerminalTemplate(t, defs); err != nil {
					return nil, err
				}
			}
		}
	}
	action, err := prepareTerminalPolicyChange(before, after, m.Revision)
	if err != nil {
		return nil, err
	}
	if module == TerminalPolicyParams && before != nil {
		if err := ensureTerminalParameterChange(ctx, tx, m.Key, after, defs, candidates); err != nil {
			return nil, err
		}
	}
	var id string
	var revision int64
	if after == nil {
		id, revision = m.Key, before.policyMeta().Revision+1
		orgReset := ""
		if module == TerminalPolicyPull || module == TerminalPolicyApps {
			orgReset = ", org_node_id=NULL,org_project_id=NULL,org_path_node_id=NULL"
		}
		_, err = tx.ExecContext(ctx, "UPDATE "+rel.table+" SET deleted_at=now(),enabled=false,revision=$2,updated_at=now(),updated_by=$3"+
			orgReset+" WHERE "+rel.key+"=$1", id, revision, actor.ID)
	} else {
		id, revision = terminalPolicyIdentity(after), after.policyMeta().Revision
		err = persistTerminalPolicy(ctx, tx, rel, after, before == nil, actor.ID, binding)
	}
	if err != nil {
		var pg *pq.Error
		if errors.As(err, &pg) && pg.Code == "23505" {
			return nil, ErrTerminalPolicyConflict
		}
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.terminal_policy_audit
		(actor_user_id,actor_display,actor_kind,module,object_key,action,revision,reason,summary,before_state,after_state)
		VALUES ($1,$2,'human',$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb)`,
		actor.ID, actor.Username, module, id, action, revision, reason, terminalPolicySummary(action, before, after),
		policyAuditJSON(before), policyAuditJSON(after))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return after, nil
}

func policyAuditJSON(item TerminalPolicyItem) any {
	snapshot := terminalPolicyAuditSnapshot(item)
	if snapshot == nil {
		return nil
	}
	// These snapshots only contain validated strings, scalars and slices.
	raw, _ := json.Marshal(snapshot)
	return string(raw)
}

func persistTerminalPolicy(ctx context.Context, tx *sql.Tx, rel terminalPolicyRelation, item TerminalPolicyItem, create bool, actor string, b terminalPolicyBinding) error {
	m := item.policyMeta()
	key := terminalPolicyIdentity(item)
	var columns, placeholders string
	args := []any{key, m.Name, m.Enabled, m.Revision, actor}
	switch p := item.(type) {
	case *TerminalFilePullPolicy:
		_, comparable, err := policyPath(p.Path, p.Platform, true)
		if err != nil {
			return err
		}
		columns = "platform,org_node_id,org_project_id,org_path_node_id,path,comparable_path,extensions,max_mb,retention_hours"
		placeholders = "$6,$7,$8,$9,$10,$11,$12,$13,$14"
		args = append(args, p.Platform, p.OrgNodeID, b.projectID, b.pathNodeID, p.Path, comparable, pq.Array(p.Extensions), p.MaxMB, p.RetentionHours)
	case *TerminalAppConfigProfile:
		columns = "platform,org_node_id,org_project_id,org_path_node_id,root,paths,services"
		placeholders = "$6,$7,$8,$9,$10,$11,$12"
		args = append(args, p.Platform, p.OrgNodeID, b.projectID, b.pathNodeID, p.Root, pq.Array(p.Paths), pq.Array(p.Services))
	case *TerminalParameterDefinition:
		columns = "control_type,default_value,min_value,max_value,options,platforms,min_agent_version"
		placeholders = "$6,$7,$8,$9,$10,$11,$12"
		args = append(args, p.ControlType, string(p.DefaultValue), p.MinValue, p.MaxValue, pq.Array(p.Options), pq.Array(p.Platforms), p.MinAgentVersion)
	}
	if columns != "" {
		columns, placeholders = ","+columns, ","+placeholders
	}
	stmt := "INSERT INTO " + rel.table + " (" + rel.key + ",name,enabled,revision,created_by,updated_by" + columns +
		") VALUES ($1,$2,$3,$4,$5,$5" + placeholders + ")"
	if !create {
		stmt = "UPDATE " + rel.table + " SET (name,enabled,revision,updated_by" + columns + ")=($2,$3,$4,$5" + placeholders +
			"),updated_at=now() WHERE " + rel.key + "=$1"
	}
	if _, err := tx.ExecContext(ctx, stmt, args...); err != nil {
		return err
	}
	t, ok := item.(*TerminalParameterTemplate)
	if !ok {
		return nil
	}
	if !create {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ops.terminal_parameter_template_values WHERE template_id=$1`, t.ID); err != nil {
			return err
		}
	}
	keys := terminalTemplateKeys(t)
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.terminal_parameter_template_values(template_id,parameter_key,value)
			VALUES ($1,$2,$3::jsonb)`, t.ID, key, string(t.Values[key])); err != nil {
			return err
		}
	}
	return nil
}

func terminalTemplateKeys(t *TerminalParameterTemplate) []string {
	keys := make([]string, 0, len(t.Values))
	for key := range t.Values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func readTerminalDefinitions(ctx context.Context, tx *sql.Tx, keys []string, lock bool) (map[string]*TerminalParameterDefinition, error) {
	defs := make(map[string]*TerminalParameterDefinition, len(keys))
	if len(keys) == 0 {
		return defs, nil
	}
	query := `SELECT ` + terminalPolicySelect(TerminalPolicyParams) + ` FROM ops.terminal_parameter_definitions p
		WHERE p.key=ANY($1::text[]) AND p.deleted_at IS NULL ORDER BY p.key`
	if lock {
		query += " FOR UPDATE OF p"
	}
	rows, err := tx.QueryContext(ctx, query, pq.Array(keys))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		item, err := decodeTerminalPolicy(TerminalPolicyParams, raw)
		if err != nil {
			return nil, err
		}
		d := item.(*TerminalParameterDefinition)
		defs[d.Key] = d
	}
	return defs, rows.Err()
}

func fillTerminalTemplate(ctx context.Context, tx *sql.Tx, items []TerminalPolicyItem) error {
	var keys []string
	for _, item := range items {
		if t, ok := item.(*TerminalParameterTemplate); ok {
			keys = append(keys, terminalTemplateKeys(t)...)
		}
	}
	defs, err := readTerminalDefinitions(ctx, tx, keys, false)
	if err != nil {
		return err
	}
	for _, item := range items {
		if t, ok := item.(*TerminalParameterTemplate); ok {
			if err := validateTerminalTemplate(t, defs); err != nil {
				return err
			}
		}
	}
	return nil
}

func terminalDependencyRows(ctx context.Context, tx *sql.Tx, definitionKey string) ([]string, []string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.id::text,array_agg(v.parameter_key ORDER BY v.parameter_key)
		FROM ops.terminal_parameter_templates p JOIN ops.terminal_parameter_template_values v ON v.template_id=p.id
		WHERE p.deleted_at IS NULL AND EXISTS (
			SELECT 1 FROM ops.terminal_parameter_template_values x
			WHERE x.template_id=p.id AND x.parameter_key=$1
		) GROUP BY p.id ORDER BY p.id`, definitionKey)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var ids, keys []string
	for rows.Next() {
		var id string
		var others []string
		if err := rows.Scan(&id, pq.Array(&others)); err != nil {
			return nil, nil, err
		}
		ids, keys = append(ids, id), append(keys, others...)
	}
	return ids, keys, rows.Err()
}

func lockTerminalPolicyDefinitions(ctx context.Context, tx *sql.Tx, module TerminalPolicyModule, key string, after TerminalPolicyItem) (map[string]*TerminalParameterDefinition, []string, error) {
	var keys, dependentIDs []string
	switch module {
	case TerminalPolicyTemplates:
		if key != "" {
			old, err := readTerminalPolicyPG(ctx, tx, module, key, false)
			if err != nil {
				return nil, nil, err
			}
			keys = terminalTemplateKeys(old.(*TerminalParameterTemplate))
		}
		if t, ok := after.(*TerminalParameterTemplate); ok {
			keys = append(keys, terminalTemplateKeys(t)...)
		}
	case TerminalPolicyParams:
		var err error
		dependentIDs, keys, err = terminalDependencyRows(ctx, tx, key)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	defs, err := readTerminalDefinitions(ctx, tx, slices.Compact(keys), true)
	return defs, dependentIDs, err
}

func ensureTerminalParameterChange(ctx context.Context, tx *sql.Tx, key string, after TerminalPolicyItem, defs map[string]*TerminalParameterDefinition, priorIDs []string) error {
	ids, keys, err := terminalDependencyRows(ctx, tx, key)
	if err != nil {
		return err
	}
	if !slices.Equal(ids, priorIDs) || slices.ContainsFunc(keys, func(k string) bool { return defs[k] == nil }) {
		return ErrTerminalPolicyRevisionConflict
	}
	if len(ids) == 0 {
		return nil
	}
	d, ok := after.(*TerminalParameterDefinition)
	if !ok || terminalParameterNarrows(defs[key], d) {
		return ErrTerminalParameterInUse
	}
	defs[key] = d
	for _, id := range ids {
		item, err := readTerminalPolicyPG(ctx, tx, TerminalPolicyTemplates, id, true)
		if err != nil {
			return err
		}
		if err := validateTerminalTemplate(item.(*TerminalParameterTemplate), defs); err != nil {
			return ErrTerminalParameterInUse
		}
	}
	return nil
}
