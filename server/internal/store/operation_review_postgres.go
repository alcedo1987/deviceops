package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"
)

type operationActor struct {
	user, session string
	generation    time.Time
	expires       time.Time
}

func readOperationActor(ctx context.Context, tx *sql.Tx, user, digest, session string) (operationActor, error) {
	a := operationActor{user: user}
	err := tx.QueryRowContext(ctx, `SELECT u.created_at,t.session_id::text,t.expires_at
		FROM iam.users u JOIN iam.auth_tokens t ON t.user_id=u.id
		WHERE u.id=$1 AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL
		  AND t.session_kind='browser' AND t.share_scope IS NULL AND t.credential_version=1
		  AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
		  AND (($2<>'' AND t.token_hash=$2) OR ($3<>'' AND t.session_id::text=$3))
		FOR SHARE OF t`, user, digest, session).Scan(&a.generation, &a.session, &a.expires)
	if errors.Is(err, sql.ErrNoRows) {
		return operationActor{}, ErrOperationDenied
	}
	return a, err
}

func authenticateOperationActor(ctx context.Context, tx *sql.Tx, actor RBACManagementActor) (operationActor, error) {
	return readOperationActor(ctx, tx, actor.ActorUserID, hex.EncodeToString(actor.SessionDigest[:]), "")
}

func readOperationOrganization(ctx context.Context, tx *sql.Tx, targets []rbacDeviceTarget) (organizationSnapshot, error) {
	// Even a global operator needs the real tree for review policy evaluation.
	return readRBACOrganization(ctx, tx, []rbacBinding{{selector: "device_node"}}, targets)
}

func operationAuthority(ctx context.Context, tx *sql.Tx, actor operationActor, actions []string, devices []rbacDeviceTarget, org organizationSnapshot) ([32]byte, error) {
	hash := sha256.New()
	for _, action := range sortedOperationStrings(actions) {
		state, err := readRBACActionState(ctx, tx, actor.user, action)
		if err != nil {
			return [32]byte{}, err
		}
		if !state.available {
			return [32]byte{}, ErrOperationDenied
		}
		if len(devices) == 0 {
			if !hasGlobalRBACBinding(state.bindings) {
				return [32]byte{}, ErrOperationDenied
			}
			continue
		}
		for _, target := range devices {
			var matched []rbacBinding
			for _, binding := range state.bindings {
				if rbacBindingsAllow([]rbacBinding{binding}, []rbacDeviceTarget{target}, org) {
					matched = append(matched, binding)
				}
			}
			if len(matched) == 0 {
				return [32]byte{}, ErrOperationDenied
			}
			digest := hashRBACProjection(actor.user, action, matched, []rbacDeviceTarget{{id: target.id}})
			hash.Write(digest[:])
		}
	}
	var out [32]byte
	copy(out[:], hash.Sum(nil))
	return out, nil
}

func readOperationPolicy(ctx context.Context, tx *sql.Tx) (OperationPolicy, error) {
	var p OperationPolicy
	err := tx.QueryRowContext(ctx, `SELECT policy_version FROM ops.operation_policy_head WHERE id=1`).Scan(&p.Version)
	if err != nil {
		return p, err
	}
	return readOperationPolicyAt(ctx, tx, p.Version)
}

func readOperationPolicyAt(ctx context.Context, tx *sql.Tx, version int64) (OperationPolicy, error) {
	p := OperationPolicy{Version: version}
	var err error
	p.Defaults, err = operationRows(ctx, tx, `SELECT kind,enabled,mode FROM ops.operation_policy_defaults WHERE policy_version=$1`,
		func(rows *sql.Rows, d *OperationPolicyDefault) error { return rows.Scan(&d.Kind, &d.Enabled, &d.Mode) }, p.Version)
	if err != nil {
		return p, err
	}
	p.Rules, err = operationRows(ctx, tx, `SELECT id::text,kind,mode,threshold,scope,COALESCE(node_id,''),
		include_descendants,COALESCE(protection_set_id::text,'') FROM ops.operation_policy_rules WHERE policy_version=$1`,
		func(rows *sql.Rows, r *OperationPolicyRule) error {
			return rows.Scan(&r.ID, &r.Kind, &r.Mode, &r.Threshold, &r.Scope, &r.NodeID, &r.IncludeDescendants, &r.ProtectionSetID)
		}, p.Version)
	if err != nil {
		return p, err
	}
	p.Sets, err = operationRows(ctx, tx, `SELECT id::text,name FROM ops.operation_protection_sets WHERE policy_version=$1`,
		func(rows *sql.Rows, s *OperationProtectionSet) error { return rows.Scan(&s.ID, &s.Name) }, p.Version)
	if err != nil {
		return p, err
	}
	type member struct {
		set string
		OperationProtectionMember
	}
	members, err := operationRows(ctx, tx, `SELECT set_id::text,device_id,instance_id::text FROM ops.operation_protection_members WHERE policy_version=$1`,
		func(rows *sql.Rows, m *member) error { return rows.Scan(&m.set, &m.DeviceID, &m.InstanceID) }, p.Version)
	if err != nil {
		return p, err
	}
	bySet := make(map[string][]OperationProtectionMember)
	for _, m := range members {
		bySet[m.set] = append(bySet[m.set], m.OperationProtectionMember)
	}
	for i := range p.Sets {
		p.Sets[i].Members = bySet[p.Sets[i].ID]
	}
	if len(p.Defaults) == 0 {
		return OperationPolicy{}, ErrOperationTarget
	}
	return canonicalOperationPolicy(p)
}

func operationRows[T any](ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var item T
		if err := scan(rows, &item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

type OperationPolicyUpdate struct {
	ExpectedVersion int64
	IdempotencyKey  string
	Reason          string
	Defaults        []OperationPolicyDefault
	Rules           []OperationPolicyRule
	Sets            []OperationProtectionSet
}

// PublishOperationPolicy publishes an immutable revision. Policy updates and
// admission/claim use the same Scope fence as changes to organization and IAM.
func (s *PGStore) PublishOperationPolicy(ctx context.Context, actor RBACManagementActor, in OperationPolicyUpdate) (int64, error) {
	return s.publishOperationPolicy(ctx, actor, in, 0, false)
}

func (s *PGStore) PublishOperationPolicyProjection(ctx context.Context, actor RBACManagementActor, in OperationPolicyUpdate, expectedAuthz int64) (int64, error) {
	if expectedAuthz < 1 {
		return 0, ErrOperationInvalid
	}
	return s.publishOperationPolicy(ctx, actor, in, expectedAuthz, true)
}

func (s *PGStore) publishOperationPolicy(ctx context.Context, actor RBACManagementActor, in OperationPolicyUpdate, authz int64, projected bool) (int64, error) {
	if in.ExpectedVersion < 1 || !operationUUID(in.IdempotencyKey) || !validOperationText(in.Reason, 280) {
		return 0, ErrOperationInvalid
	}
	tx, _, err := beginSetup(ctx, s, true)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	a, err := authenticateOperationActor(ctx, tx, actor)
	if err != nil {
		return 0, err
	}
	if _, err := operationAuthority(ctx, tx, a, []string{RBACActionOperationReviewPolicyManage}, nil, organizationSnapshot{}); err != nil {
		return 0, err
	}
	old, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return 0, err
	}
	currentAuthz, _, readOnly, err := readOperationFence(ctx, tx)
	if err != nil {
		return 0, err
	}
	if readOnly {
		return 0, ErrOperationDenied
	}
	raw := OperationPolicy{Defaults: in.Defaults, Rules: in.Rules, Sets: in.Sets}
	digest, err := operationDigest(struct {
		Expected int64
		Authz    int64
		Reason   string
		Policy   OperationPolicy
	}{in.ExpectedVersion, authz, in.Reason, raw})
	if err != nil {
		return 0, err
	}
	key := operationReceiptKey{a.user, "publish_policy", "policy", in.IdempotencyKey}
	var version int64
	if found, err := readOperationReceipt(ctx, tx, key, digest, &version); err != nil || found {
		return version, err
	}
	if old.Version != in.ExpectedVersion || projected && currentAuthz != authz {
		return 0, ErrOperationConflict
	}
	if projected {
		if err := preserveRestrictedPolicy(ctx, tx, a, old, &raw); err != nil {
			return 0, err
		}
	}
	// Check projected references before shape validation. A canonicalization
	// error must not reveal whether a submitted device or incarnation exists.
	var changes operationPolicyChanges
	if projected {
		changes = operationProtectionChanges(old, raw)
		if err := validateOperationPolicyChanges(ctx, tx, a, old, raw, changes, true); err != nil {
			return 0, err
		}
	}
	next, err := canonicalOperationPolicy(raw)
	if err != nil {
		return 0, err
	}
	if !projected {
		changes = operationProtectionChanges(old, next)
		if err := validateOperationPolicyChanges(ctx, tx, a, old, next, changes, false); err != nil {
			return 0, err
		}
	}
	policyDigest, err := operationDigest(next)
	if err != nil {
		return 0, err
	}
	next.Version = old.Version + 1
	if err := insertOperationPolicy(ctx, tx, next, a.user, in.Reason, policyDigest); err != nil {
		return 0, err
	}
	for change := range changes.generations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_protection_generations(kind,device_id,generation)
			VALUES($1,$2,1) ON CONFLICT(kind,device_id) DO UPDATE
			SET generation=ops.operation_protection_generations.generation+1`, change.kind, change.device); err != nil {
			return 0, err
		}
	}
	if err := updateOperationRow(ctx, tx, `UPDATE ops.operation_policy_head SET policy_version=$1 WHERE id=1 AND policy_version=$2`,
		next.Version, in.ExpectedVersion); err != nil {
		return 0, err
	}
	if err := writeOperationAudit(ctx, tx, "", next.Version, a.user, "policy.publish", "", "", in.Reason); err != nil {
		return 0, err
	}
	if err := appendOperationReceipt(ctx, tx, key, digest, "", next.Version, next.Version); err != nil {
		return 0, err
	}
	if err := advanceOperationEvents(ctx, tx); err != nil {
		return 0, err
	}
	return next.Version, tx.Commit()
}

type operationMemberKey struct{ set, device string }
type operationGenerationKey struct {
	kind   OperationKind
	device string
}
type operationProtectedMemberKey struct {
	kind OperationKind
	operationMemberKey
}
type operationPolicyChanges struct {
	added       []OperationProtectionMember
	removed     []OperationProtectionMember
	generations map[operationGenerationKey]bool
}

func operationProtectionChanges(old, next OperationPolicy) operationPolicyChanges {
	c := operationPolicyChanges{generations: make(map[operationGenerationKey]bool)}
	type membership struct {
		set string
		OperationProtectionMember
	}
	type members = map[membership]bool
	flatten := func(p OperationPolicy) members {
		result := make(members)
		for _, set := range p.Sets {
			for _, m := range set.Members {
				result[membership{set.ID, m}] = true
			}
		}
		return result
	}
	oldMembers, newMembers := flatten(old), flatten(next)
	for key := range oldMembers {
		if !newMembers[key] {
			c.removed = append(c.removed, key.OperationProtectionMember)
		}
	}
	for key := range newMembers {
		if !oldMembers[key] {
			c.added = append(c.added, key.OperationProtectionMember)
		}
	}
	oldProtected, newProtected := operationProtectedMemberships(old), operationProtectedMemberships(next)
	for key, instance := range oldProtected {
		if newProtected[key] != instance {
			c.generations[operationGenerationKey{key.kind, key.device}] = true
		}
	}
	for key, instance := range newProtected {
		if oldProtected[key] != instance {
			c.generations[operationGenerationKey{key.kind, key.device}] = true
		}
	}
	return c
}

func operationProtectedMemberships(p OperationPolicy) map[operationProtectedMemberKey]string {
	kindsBySet := make(map[string]map[OperationKind]bool)
	for _, rule := range p.Rules {
		if rule.Scope == OperationProtectedSet {
			kinds := kindsBySet[rule.ProtectionSetID]
			if kinds == nil {
				kinds = make(map[OperationKind]bool)
				kindsBySet[rule.ProtectionSetID] = kinds
			}
			kinds[rule.Kind] = true
		}
	}
	protected := make(map[operationProtectedMemberKey]string)
	for _, set := range p.Sets {
		for kind := range kindsBySet[set.ID] {
			for _, member := range set.Members {
				key := operationProtectedMemberKey{kind, operationMemberKey{set.ID, member.DeviceID}}
				protected[key] = member.InstanceID
			}
		}
	}
	return protected
}

type operationNodeRuleBinding struct {
	id                 string
	kind               OperationKind
	scope              OperationScope
	nodeID             string
	includeDescendants bool
}

func operationNodeBinding(rule OperationPolicyRule) operationNodeRuleBinding {
	return operationNodeRuleBinding{rule.ID, rule.Kind, rule.Scope, rule.NodeID, rule.IncludeDescendants}
}

func operationNodeRulesByBinding(rules []OperationPolicyRule) map[operationNodeRuleBinding]OperationPolicyRule {
	nodes := make(map[operationNodeRuleBinding]OperationPolicyRule)
	for _, rule := range rules {
		if rule.Scope == OperationDeviceNode {
			nodes[operationNodeBinding(rule)] = rule
		}
	}
	return nodes
}

func changedOperationNodeRules(old, next []OperationPolicyRule) []OperationPolicyRule {
	oldNodes := operationNodeRulesByBinding(old)
	var changed []OperationPolicyRule
	for _, rule := range next {
		if rule.Scope != OperationDeviceNode {
			continue
		}
		binding := operationNodeBinding(rule)
		if _, matched := oldNodes[binding]; matched {
			delete(oldNodes, binding)
		} else {
			changed = append(changed, rule)
		}
	}
	for _, rule := range oldNodes {
		changed = append(changed, rule)
	}
	return changed
}

func changedRawOperationNodeRuleValues(old, next []OperationPolicyRule) []OperationPolicyRule {
	oldNodes := operationNodeRulesByBinding(old)
	var changed []OperationPolicyRule
	for _, rule := range next {
		if previous, matched := oldNodes[operationNodeBinding(rule)]; matched && previous != rule {
			changed = append(changed, rule)
		}
	}
	return changed
}

func validateOperationPolicyChanges(ctx context.Context, tx *sql.Tx, actor operationActor, old, next OperationPolicy, c operationPolicyChanges, projected bool) error {
	var changedIDs []string
	for _, member := range c.added {
		if projected && (!validOperationText(member.DeviceID, 100) || !operationUUID(member.InstanceID)) {
			return ErrOperationDenied
		}
		changedIDs = append(changedIDs, member.DeviceID)
	}
	for _, member := range c.removed {
		changedIDs = append(changedIDs, member.DeviceID)
	}
	// Lock existing rows in the common device order. A missing row can be
	// removed as a retired reference, but can never be added.
	changedIDs = sortedOperationStrings(changedIDs)
	if err := operationTargetLock(ctx, tx, changedIDs); err != nil && !errors.Is(err, ErrOperationTarget) {
		return err
	}
	instances, err := operationRows(ctx, tx, `SELECT id,instance_id::text FROM fleet.devices WHERE id=ANY($1::text[])`,
		func(rows *sql.Rows, m *OperationProtectionMember) error { return rows.Scan(&m.DeviceID, &m.InstanceID) }, pq.Array(changedIDs))
	if err != nil {
		return err
	}
	byID := make(map[string]string, len(instances))
	for _, member := range instances {
		byID[member.DeviceID] = member.InstanceID
	}
	var liveIDs []string
	for _, member := range c.added {
		if byID[member.DeviceID] != member.InstanceID {
			if projected {
				return ErrOperationDenied
			}
			return ErrOperationTarget
		}
		liveIDs = append(liveIDs, member.DeviceID)
	}
	retiredRemoval := false
	for _, member := range c.removed {
		if byID[member.DeviceID] == member.InstanceID {
			liveIDs = append(liveIDs, member.DeviceID)
		} else {
			retiredRemoval = true
		}
	}
	liveIDs = sortedOperationStrings(liveIDs)
	targets, err := readRBACDeviceTargets(ctx, tx, liveIDs)
	if err != nil {
		return err
	}
	if len(targets) != len(liveIDs) {
		if projected {
			return ErrOperationDenied
		}
		return ErrOperationTarget
	}
	org, err := readOperationOrganization(ctx, tx, targets)
	if err != nil {
		return err
	}
	if len(targets) > 0 {
		if _, err := operationAuthority(ctx, tx, actor, []string{"device.read"}, targets, org); err != nil {
			return err
		}
	}
	if retiredRemoval {
		// A newer instance with the same ID supplies no scope for the
		// retired instance. Only a global device reader may clear that reference.
		if _, err := operationAuthority(ctx, tx, actor, []string{"device.read"}, nil, org); err != nil {
			return err
		}
	}
	changedRules := changedOperationNodeRules(old.Rules, next.Rules)
	if !projected {
		// Raw updates still require node read access to edit any fields of a
		// node rule. Only projected updates can edit values on a masked rule.
		changedRules = append(changedRules, changedRawOperationNodeRuleValues(old.Rules, next.Rules)...)
	}
	if len(changedRules) == 0 {
		return nil
	}
	state, err := readRBACActionState(ctx, tx, actor.user, "device.organization.read")
	if err != nil {
		return err
	}
	for _, rule := range changedRules {
		node := org.nodes[rule.NodeID]
		if node == nil || !node.node.PolicyBindable || !state.available {
			return ErrOperationDenied
		}
		allowed := hasGlobalRBACBinding(state.bindings) || slices.ContainsFunc(state.bindings, func(b rbacBinding) bool {
			parent := org.nodes[b.node]
			return b.action && b.selector == "device_node" && b.project == node.node.ProjectID && parent != nil &&
				parent.node.PolicyBindable && (!rule.IncludeDescendants || b.descendants) &&
				rbacPathIncludes(parent.node.Path, node.node.Path, b.descendants)
		})
		if !allowed {
			return ErrOperationDenied
		}
	}
	return nil
}

func insertOperationPolicy(ctx context.Context, tx *sql.Tx, p OperationPolicy, actor, reason string, digest [32]byte) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_policy_versions(policy_version,published_by,reason,policy_sha256)
		VALUES($1,$2,$3,$4)`, p.Version, actor, reason, digest[:]); err != nil {
		return err
	}
	for _, d := range p.Defaults {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_policy_defaults(policy_version,kind,enabled,mode) VALUES($1,$2,$3,$4)`,
			p.Version, d.Kind, d.Enabled, d.Mode); err != nil {
			return err
		}
	}
	for _, set := range p.Sets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_protection_sets(policy_version,id,name) VALUES($1,$2,$3)`,
			p.Version, set.ID, set.Name); err != nil {
			return err
		}
		for _, m := range set.Members {
			if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_protection_members(policy_version,set_id,device_id,instance_id)
				VALUES($1,$2,$3,$4)`, p.Version, set.ID, m.DeviceID, m.InstanceID); err != nil {
				return err
			}
		}
	}
	for _, r := range p.Rules {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_policy_rules
			(policy_version,id,kind,mode,threshold,scope,node_id,include_descendants,protection_set_id)
			VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,NULLIF($9,'')::uuid)`, p.Version,
			r.ID, r.Kind, r.Mode, r.Threshold, r.Scope, r.NodeID, r.IncludeDescendants, r.ProtectionSetID); err != nil {
			return err
		}
	}
	return nil
}

type operationReceiptKey struct{ actor, verb, scope, idempotency string }

func lockOperationReceipt(ctx context.Context, tx *sql.Tx, k operationReceiptKey) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('operation review receipt'),hashtext($1))`,
		k.actor+":"+k.verb+":"+k.scope+":"+k.idempotency)
	return err
}

func readOperationReceipt(ctx context.Context, tx *sql.Tx, k operationReceiptKey, hash [32]byte, result any) (bool, error) {
	var old, body []byte
	err := tx.QueryRowContext(ctx, `SELECT input_sha256,result FROM ops.operation_receipts
		WHERE actor_user_id=$1 AND verb=$2 AND scope_key=$3 AND idempotency_key=$4`,
		k.actor, k.verb, k.scope, k.idempotency).Scan(&old, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !bytes.Equal(old, hash[:]) {
		return false, ErrOperationConflict
	}
	return true, json.Unmarshal(body, result)
}

func appendOperationReceipt(ctx context.Context, tx *sql.Tx, k operationReceiptKey, hash [32]byte, request string, version int64, result any) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.operation_receipts
		(actor_user_id,verb,scope_key,idempotency_key,input_sha256,request_id,policy_version,result)
		VALUES($1,$2,$3,$4,$5,NULLIF($6,'')::uuid,$7,$8)`, k.actor, k.verb, k.scope, k.idempotency, hash[:], request, version, body)
	return err
}

func writeOperationAudit(ctx context.Context, tx *sql.Tx, request string, version int64, actor, event, from, to, reason string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_audit(request_id,policy_version,actor_user_id,event,from_state,to_state,reason,detail)
		VALUES(NULLIF($1,'')::uuid,$2,NULLIF($3,''),$4,NULLIF($5,''),NULLIF($6,''),$7,COALESCE((
			SELECT jsonb_build_object(
				'revision',r.revision,'target_count',r.target_count,'reason_code',r.reason_code,
				'frozen_policy_version',r.policy_version,
				'current_policy_version',(SELECT policy_version FROM ops.operation_policy_head WHERE id=1),
				'frozen_emergency_generation',r.emergency_generation,
				'current_emergency_generation',COALESCE((SELECT max(policy_version) FROM iam.rbac_audit
					WHERE operation='rbac.emergency_read_only.set'),0),
				'permits',COALESCE((SELECT jsonb_object_agg(state,n) FROM
					(SELECT state,count(*) AS n FROM ops.operation_permits WHERE request_id=r.id GROUP BY state) counts),'{}'::jsonb),
				'protection_changes',CASE WHEN r.reason_code='PROTECTION_CHANGED' THEN COALESCE((
					SELECT jsonb_object_agg(t.device_id,jsonb_build_array(t.protection_generation,COALESCE(g.generation,0)))
					FROM ops.operation_targets t LEFT JOIN ops.operation_protection_generations g
						ON g.kind=r.kind AND g.device_id=t.device_id
					WHERE t.request_id=r.id AND t.protection_generation<>COALESCE(g.generation,0)
				),'{}'::jsonb) ELSE '{}'::jsonb END)
			FROM ops.operation_requests r WHERE r.id=NULLIF($1,'')::uuid
		),'{}'::jsonb))`, request, version, actor, event, from, to, reason)
	return err
}

func advanceOperationEvents(ctx context.Context, tx *sql.Tx) error {
	return updateOperationRow(ctx, tx, `UPDATE ops.operation_event_head SET operation_event_version=operation_event_version+1 WHERE id=1`)
}

func updateOperationRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrOperationConflict
	}
	return nil
}

func operationDigest(value any) ([32]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return [32]byte{}, fmt.Errorf("operation fingerprint: %w", err)
	}
	return sha256.Sum256(raw), nil
}
