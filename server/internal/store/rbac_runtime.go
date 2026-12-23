package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type rbacRequestActionKey struct{}

func WithRBACRequestAction(ctx context.Context, action string) context.Context {
	return context.WithValue(ctx, rbacRequestActionKey{}, action)
}

func rbacRequestAction(ctx context.Context, family string) string {
	action, _ := ctx.Value(rbacRequestActionKey{}).(string)
	if strings.HasPrefix(action, family+".") {
		return action
	}
	return ""
}

type RBACActionAuthority struct {
	Version int64
	Digest  [sha256.Size]byte
	Allowed bool
}

// RBACActionCapability is only admission to a resolver. A node binding can
// provide admission without authorizing any individual device or global data.
type RBACActionCapability struct {
	Version int64
	Digest  [sha256.Size]byte
	Allowed bool
}

type rbacActionState struct {
	version           int64
	actor, action     string
	definition        rbacAction
	activeHuman       bool
	available         bool
	emergencyReadOnly bool
	bindings          []rbacBinding
}

func readRBACActionState(ctx context.Context, tx *sql.Tx, userID, action string) (rbacActionState, error) {
	state := rbacActionState{actor: userID, action: action}
	definition, ok := rbacActions[action]
	if !ok {
		return state, ErrRBACPolicyUnavailable
	}
	state.definition = definition
	err := tx.QueryRowContext(ctx, "SELECT authz_version,emergency_read_only FROM iam.rbac_authority WHERE id=1").
		Scan(&state.version, &state.emergencyReadOnly)
	if err != nil {
		return state, err
	}
	p, err := readRBACPrincipal(ctx, tx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	state.activeHuman = !p.disabled && p.kind == PrincipalHuman && p.serviceTarget == ""
	if !state.activeHuman || definition.reserved {
		return state, nil
	}
	state.available = !state.emergencyReadOnly || definition.resource == RBACResourceAccount || definition.sideEffectKind == RBACEffectRead
	if definition.resource == RBACResourceAccount {
		// Valid ordinary human sessions always have the fixed self capability.
		return state, nil
	}
	route := RBACRoute{Action: action, Resource: definition.resource, CustomAssignable: definition.custom, requireGlobal: definition.requiresGlobal}
	state.bindings, err = readRBACBindings(ctx, tx, route, userID, "")
	return state, err
}

// ReadRBACActionCapabilityTx permits safe resource resolution only. Its result
// cannot be used for object reads, enqueue or dispatch.
func ReadRBACActionCapabilityTx(ctx context.Context, tx *sql.Tx, userID, action string) (RBACActionCapability, error) {
	state, err := readRBACActionState(ctx, tx, userID, action)
	if err != nil {
		return RBACActionCapability{}, err
	}
	return state.capability(ctx, tx)
}

func (s rbacActionState) capability(ctx context.Context, tx *sql.Tx) (RBACActionCapability, error) {
	out := RBACActionCapability{Version: s.version}
	if !s.available {
		return out, nil
	}
	if s.definition.resource == RBACResourceAccount || hasGlobalRBACBinding(s.bindings) {
		out.Allowed = true
		out.Digest = hashRBACProjection(s.actor, s.action, s.bindings, nil)
		return out, nil
	}
	org, err := readRBACOrganization(ctx, tx, s.bindings, nil)
	if err != nil {
		return out, err
	}
	out.Allowed = hasLiveRBACNodeBinding(s.bindings, org)
	if out.Allowed {
		out.Digest = hashRBACProjection(s.actor, s.action, s.bindings, nil)
	}
	return out, nil
}

// ReadRBACActionAuthorityTx makes the final decision for all supplied targets.
// An empty target set can satisfy a self action or an explicit global grant
// only. Callers must resolve all affected objects before checking target scope.
func ReadRBACActionAuthorityTx(ctx context.Context, tx *sql.Tx, userID, action string, deviceIDs []string) (RBACActionAuthority, error) {
	state, err := readRBACActionState(ctx, tx, userID, action)
	if err != nil {
		return RBACActionAuthority{}, err
	}
	return state.authority(ctx, tx, deviceIDs)
}

func (s rbacActionState) authority(ctx context.Context, tx *sql.Tx, deviceIDs []string) (RBACActionAuthority, error) {
	out := RBACActionAuthority{Version: s.version}
	if !s.available {
		return out, nil
	}
	if s.definition.resource == RBACResourceAccount {
		if len(deviceIDs) == 0 {
			out.Allowed = true
			out.Digest = hashRBACProjection(s.actor, s.action, nil, nil)
		}
		return out, nil
	}
	if len(s.bindings) == 0 {
		return out, nil
	}

	ids := slices.Clone(deviceIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	targets, err := readRBACDeviceTargets(ctx, tx, ids)
	if err != nil || len(targets) != len(ids) {
		return out, err
	}
	org, err := readRBACOrganization(ctx, tx, s.bindings, targets)
	if err != nil {
		return out, err
	}
	out.Allowed = rbacBindingsAllow(s.bindings, targets, org)
	if out.Allowed {
		out.Digest = hashRBACProjection(s.actor, s.action, s.bindings, targets)
	}
	return out, nil
}

func hashRBACProjection(userID, action string, bindings []rbacBinding, targets []rbacDeviceTarget) [sha256.Size]byte {
	projection := make([][]string, 0, len(bindings)+len(targets)+1)
	projection = append(projection, []string{"rbac-action-v2", userID, action})
	for _, b := range bindings {
		descendants := "exact"
		if b.descendants {
			descendants = "descendants"
		}
		projection = append(projection, []string{"binding", b.id, b.grantGeneration, b.roleID, b.selector, b.project, b.node, descendants})
	}
	for _, target := range targets {
		projection = append(projection, []string{"target", target.id})
		for key, value := range target.labels {
			projection = append(projection, []string{"label", target.id, key, value})
		}
	}
	slices.SortFunc(projection[1:], slices.Compare[[]string])
	raw, _ := json.Marshal(projection)
	return sha256.Sum256(raw)
}

type RBACAuthorityView struct {
	Version               int64                         `json:"authz_version,string"`
	OperationEventVersion int64                         `json:"operation_event_version,string,omitempty"`
	Capabilities          []string                      `json:"capabilities"`
	Digest                string                        `json:"capabilities_sha256"`
	ManagementEnabled     bool                          `json:"rbac_management_enabled"`
	EmergencyReadOnly     bool                          `json:"emergency_read_only"`
	EmergencyControl      bool                          `json:"rbac_emergency_control"`
	RoleCatalogRead       bool                          `json:"rbac_role_catalog_read"`
	Scopes                map[string]RBACAuthorityScope `json:"scopes"`
}

// RBACAuthorityScope is the display and navigation projection of one action.
// The owning handlers still evaluate their exact devices and other objects.
type RBACAuthorityScope struct {
	Global     bool                `json:"global"`
	Nodes      []RBACAuthorityNode `json:"nodes"`
	Partitions []UserLabelGrant    `json:"partitions"`
}

type RBACAuthorityNode struct {
	ProjectID   string `json:"project_id"`
	NodeID      string `json:"node_id"`
	Descendants bool   `json:"descendants"`
}

// ReadRBACManagementSession resolves only an ordinary, live browser session.
// The protected resource read or mutation revalidates the same session.
func (s *PGStore) ReadRBACManagementSession(ctx context.Context, digest string) (string, error) {
	var id string
	var readErr error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		readErr = conn.QueryRowContext(held, `SELECT u.id FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
			WHERE t.token_hash=$1 AND t.session_kind='browser' AND t.share_scope IS NULL AND t.credential_version=1
			AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND u.principal_kind='human'
			AND u.service_target='' AND u.rbac_disabled_at IS NULL`, digest).Scan(&id)
	})
	if err != nil {
		return "", err
	}
	if errors.Is(readErr, sql.ErrNoRows) {
		return "", ErrAuthTokenNotFound
	}
	return id, readErr
}

// ReadRBACAuthorityView verifies the live browser identity, then returns the
// effective action catalog and a digest of its complete binding projection.
func (s *PGStore) ReadRBACAuthorityView(ctx context.Context, userID, digest string, options RBACAuthorityOptions) (RBACAuthorityView, error) {
	return s.readRBACAuthorityView(ctx, userID, digest, false, options)
}

// ReadRBACHumanAuthorityView admits the existing human CLI sessions for the
// capability API. The browser management projection remains cookie-only.
func (s *PGStore) ReadRBACHumanAuthorityView(ctx context.Context, userID, digest string, options RBACAuthorityOptions) (RBACAuthorityView, error) {
	return s.readRBACAuthorityView(ctx, userID, digest, true, options)
}

func (s *PGStore) readRBACAuthorityView(ctx context.Context, userID, digest string, allowCLI bool, options RBACAuthorityOptions) (RBACAuthorityView, error) {
	var out RBACAuthorityView
	err := s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		var err error
		out, err = readRBACAuthorityViewTx(held, tx, userID, digest, allowCLI, options)
		return err
	})
	return out, err
}

type RBACAuthorityOptions struct {
	Management        bool
	Mole              bool
	MoleProcess       bool
	OTARead           bool
	OTAWrite          bool
	Draft             bool
	OperationVersions bool
	OperationDraft    bool
}

func (o RBACAuthorityOptions) includes(action string, draft jarvisDraftGate) bool {
	if strings.HasPrefix(action, "ota.") {
		return o.OTARead && (action == otaActionRead || action == otaActionStop || action == otaActionRevoke || o.OTAWrite)
	}
	switch action {
	case RBACActionDraftCreate:
		return o.OperationDraft || o.Draft && draft.preview
	case RBACActionDraftRead, RBACActionDraftCancel:
		return o.Draft
	case RBACActionDraftConfirm:
		return o.OperationDraft || o.Draft && draft.preview && draft.handoff
	case RBACActionDraftApprove:
		return o.Draft || o.OperationDraft
	case "mole.read":
		return o.Mole
	case "mole.process.read", "mole.process.manage":
		return o.Mole && o.MoleProcess
	default:
		return true
	}
}

func readRBACAuthorityViewTx(ctx context.Context, tx *sql.Tx, userID, digest string, allowCLI bool, options RBACAuthorityOptions) (RBACAuthorityView, error) {
	out := RBACAuthorityView{
		Capabilities: []string{}, ManagementEnabled: options.Management, Scopes: make(map[string]RBACAuthorityScope),
	}
	var user string
	err := tx.QueryRowContext(ctx, `SELECT t.user_id FROM iam.auth_tokens t
		WHERE t.user_id=$1 AND t.token_hash=$2 AND (t.session_kind='browser' OR $3 AND t.session_kind='cli') AND t.share_scope IS NULL
		AND t.credential_version=1 AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()`, userID, digest, allowCLI).Scan(&user)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrAuthTokenNotFound
	}
	if err != nil {
		return out, err
	}
	p, err := readRBACPrincipal(ctx, tx, user)
	if err != nil {
		return out, err
	}
	if p.disabled || p.kind != PrincipalHuman || p.serviceTarget != "" {
		return out, ErrAuthTokenNotFound
	}
	if err := tx.QueryRowContext(ctx, "SELECT authz_version,emergency_read_only FROM iam.rbac_authority WHERE id=1").
		Scan(&out.Version, &out.EmergencyReadOnly); err != nil {
		return out, err
	}
	if options.OperationVersions {
		if err := tx.QueryRowContext(ctx, "SELECT operation_event_version FROM ops.operation_event_head WHERE id=1").
			Scan(&out.OperationEventVersion); err != nil {
			return out, err
		}
	}
	if err := checkRBACActionRegistry(ctx, tx); err != nil {
		return out, err
	}
	byAction, err := readRBACSubjectActions(ctx, tx, user)
	if err != nil {
		return out, err
	}
	out.RoleCatalogRead = options.Management && hasGlobalRBACBinding(byAction["role.manage"])
	out.EmergencyControl = out.RoleCatalogRead && slices.ContainsFunc(byAction["role.manage"], func(b rbacBinding) bool {
		return b.selector == "global" && b.action && b.builtin == RBACProtectedRoleKey
	})
	var draft jarvisDraftGate
	if options.Draft && len(byAction[RBACActionDraftCreate])+len(byAction[RBACActionDraftConfirm]) > 0 {
		draft, err = readJarvisDraftGate(ctx, tx, false)
		if err != nil {
			return out, err
		}
	}
	for action, definition := range rbacActions {
		if definition.resource == RBACResourceAccount {
			byAction[action] = nil
		}
	}
	keys := make([]string, 0, len(byAction))
	var allBindings []rbacBinding
	for action, bindings := range byAction {
		keys = append(keys, action)
		allBindings = append(allBindings, bindings...)
	}
	org, err := readRBACOrganization(ctx, tx, allBindings, nil)
	if err != nil {
		return out, err
	}
	slices.Sort(keys)
	hash := sha256.New()
	for _, key := range keys {
		definition := rbacActions[key]
		if definition.reserved || !options.includes(key, draft) {
			continue
		}
		self := definition.resource == RBACResourceAccount
		if !self && out.EmergencyReadOnly && definition.sideEffectKind != RBACEffectRead {
			continue
		}
		scope := projectRBACAuthorityScope(byAction[key], org)
		if !self && !scope.Global && len(scope.Nodes) == 0 {
			continue
		}
		out.Scopes[key] = scope
		out.Capabilities = append(out.Capabilities, key)
		digest := hashRBACProjection(user, key, byAction[key], nil)
		hash.Write(digest[:])
	}
	out.Digest = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

func hasLiveRBACNodeBinding(bindings []rbacBinding, org organizationSnapshot) bool {
	return slices.ContainsFunc(bindings, func(b rbacBinding) bool { return liveRBACNodeBinding(b, org) })
}

func liveRBACNodeBinding(b rbacBinding, org organizationSnapshot) bool {
	entry := org.nodes[b.node]
	return b.action && b.selector == "device_node" && entry != nil && entry.node.PolicyBindable && entry.node.ProjectID == b.project
}

func projectRBACAuthorityScope(bindings []rbacBinding, org organizationSnapshot) RBACAuthorityScope {
	result := RBACAuthorityScope{
		Global: hasGlobalRBACBinding(bindings), Nodes: []RBACAuthorityNode{}, Partitions: []UserLabelGrant{},
	}
	nodes := make(map[RBACAuthorityNode]struct{})
	partitions := make(map[[2]string]struct{})
	for _, b := range bindings {
		if !liveRBACNodeBinding(b, org) {
			continue
		}
		nodes[RBACAuthorityNode{b.project, b.node, b.descendants}] = struct{}{}
		for _, part := range org.nodes[b.node].node.Path {
			partitions[[2]string{part.Key, part.Value}] = struct{}{}
		}
	}
	for node := range nodes {
		result.Nodes = append(result.Nodes, node)
	}
	for part := range partitions {
		result.Partitions = append(result.Partitions, UserLabelGrant{Key: part[0], Value: part[1]})
	}
	slices.SortFunc(result.Nodes, func(a, b RBACAuthorityNode) int {
		if order := strings.Compare(a.ProjectID, b.ProjectID); order != 0 {
			return order
		}
		if order := strings.Compare(a.NodeID, b.NodeID); order != 0 {
			return order
		}
		if a.Descendants == b.Descendants {
			return 0
		}
		if a.Descendants {
			return 1
		}
		return -1
	})
	slices.SortFunc(result.Partitions, func(a, b UserLabelGrant) int {
		if order := strings.Compare(a.Key, b.Key); order != 0 {
			return order
		}
		return strings.Compare(a.Value, b.Value)
	})
	return result
}

func readRBACSubjectActions(ctx context.Context, tx *sql.Tx, user string) (map[string][]rbacBinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT b.id::text,b.selector,b.project_id,b.node_id,b.descendants,
		b.role_id::text,COALESCE(r.builtin_key,''),a.action,a.grant_generation::text
		FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id AND r.retired_at IS NULL
		JOIN iam.rbac_role_actions a ON a.role_id=r.id WHERE b.user_id=$1`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]rbacBinding)
	for rows.Next() {
		var b rbacBinding
		var action string
		if err := rows.Scan(&b.id, &b.selector, &b.project, &b.node, &b.descendants, &b.roleID, &b.builtin, &action, &b.grantGeneration); err != nil {
			return nil, err
		}
		definition, ok := rbacActions[action]
		if !ok || !rbacStoredBindingValid(user, b.builtin, b, definition) {
			return nil, errRBACRegistryDrift
		}
		if definition.requiresGlobal && b.selector != "global" {
			continue
		}
		b.action = true
		out[action] = append(out[action], b)
	}
	return out, rows.Err()
}

func (s *PGStore) RBACAuthorityVersion(ctx context.Context) (int64, error) {
	var version int64
	err := s.db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&version)
	return version, err
}

// RBACAuthorityEventSession authenticates a notification stream handshake.
// A live stream conveys the instance's version signal and holds no Scope lease.
func (s *PGStore) RBACAuthorityEventSession(ctx context.Context, digest string) (time.Time, error) {
	var expires time.Time
	err := s.db.QueryRowContext(ctx, `SELECT t.expires_at FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.session_kind='browser' AND t.share_scope IS NULL AND t.credential_version=1
		AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND u.principal_kind='human'
		AND u.service_target='' AND u.rbac_disabled_at IS NULL`, digest).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrAuthTokenNotFound
	}
	return expires, err
}

// ReadScopedRBACAction checks exact devices (or an explicit global grant
// when there are none). Reuse a request's Scope lease when one is held.
func (s *PGStore) ReadScopedRBACAction(ctx context.Context, userID, action string, deviceIDs []string) (RBACActionAuthority, error) {
	var out RBACActionAuthority
	err := s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		var err error
		out, err = ReadRBACActionAuthorityTx(held, tx, userID, action, deviceIDs)
		return err
	})
	return out, err
}

func (s *PGStore) ReadScopedRBACCapability(ctx context.Context, userID, action string) (RBACActionCapability, error) {
	var out RBACActionCapability
	err := s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		var err error
		out, err = ReadRBACActionCapabilityTx(held, tx, userID, action)
		return err
	})
	return out, err
}

type scopeReadTxKey struct{}

type scopeReadTx struct {
	db *sql.DB
	tx *sql.Tx
}

func (s *PGStore) scopeReadTransaction(ctx context.Context) *sql.Tx {
	if held, ok := ctx.Value(scopeReadTxKey{}).(scopeReadTx); ok && held.db == s.db {
		return held.tx
	}
	return nil
}

func (s *PGStore) readScopeAuthorization(ctx context.Context, run func(context.Context, *sql.Tx) error) error {
	if tx := s.scopeReadTransaction(ctx); tx != nil {
		return run(ctx, tx)
	}
	var readErr error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			readErr = err
			return
		}
		defer tx.Rollback()
		readErr = run(held, tx)
		if readErr == nil {
			readErr = tx.Commit()
		}
	})
	return errors.Join(err, readErr)
}

// ReadRBACRoutePolicy handles capability admission and path-resolved devices.
// The owning domain must still authorize targets found in rows or request
// bodies and apply its own lifecycle and ownership rules.
func (s *PGStore) ReadRBACRoutePolicy(ctx context.Context, request RBACPolicyRequest, userID string, deviceIDs []string) (RBACDecision, error) {
	route, known := rbacRoutes[request.Route]
	if !known || route.Family != request.Family {
		return rbacDeny(503), ErrRBACRouteUnregistered
	}
	decision := rbacDeny(503)
	err := s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		var err error
		decision, err = evaluateRBACRoute(held, tx, route, userID, deviceIDs)
		if err != nil || !decision.Allowed || !route.Write || len(deviceIDs) == 0 {
			return err
		}
		inventory, err := ReadRBACActionAuthorityTx(held, tx, userID, "device.read", deviceIDs)
		if err == nil && !inventory.Allowed {
			decision = rbacDeny(404)
		}
		return err
	})
	return decision, err
}

// marshalRBACSelectors keeps an empty projection as an empty JSON array.
func marshalRBACSelectors(nodes []RBACDeviceNode) (string, error) {
	if len(nodes) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(nodes)
	return string(raw), err
}

// The caller supplies a fixed SQL column name, never a request parameter.
func rbacNodePredicate(deviceColumn string, argument int) string {
	return fmt.Sprintf(`EXISTS (
		SELECT FROM jsonb_to_recordset($%d::jsonb)
		AS scope(project_id text, path_keys text[], path_values text[], descendants boolean)
		WHERE reporting.device_node_contains(scope.project_id,scope.path_keys,scope.path_values,scope.descendants,%s)
	)`, argument, deviceColumn)
}

// ReleaseTaskVisibleInRBACScope checks the immutable release membership and
// artifact partition using the same narrow projection as the reports.
func (s *PGStore) ReleaseTaskVisibleInRBACScope(ctx context.Context, taskID string, scope RBACNodeProjection) (bool, error) {
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return false, err
	}
	var visible bool
	err = s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(held, `SELECT reporting.jarvis_release_task_visible_v2($1,$2,$3)`,
			taskID, scope.Global, nodes).Scan(&visible)
	})
	return visible, err
}

// readDomainRBACActor resolves an active human and the named domain action
// within the owner's transaction. The result only authorizes resolution.
func readDomainRBACActor(ctx context.Context, tx *sql.Tx, actorID, action string, lock bool) (User, OrganizationScope, error) {
	actor, err := readEnrollmentActor(ctx, tx, actorID, lock)
	if err != nil {
		return User{}, OrganizationScope{}, err
	}
	scope, err := ReadRBACNodeProjectionTx(ctx, tx, actorID, action)
	if err != nil {
		return User{}, OrganizationScope{}, err
	}
	if !scope.Allowed() {
		return User{}, OrganizationScope{}, ErrEnrollmentForbidden
	}
	return actor, OrganizationScope{Global: scope.Global, Nodes: scope.Nodes}, nil
}

// allowsDevice resolves the current project placement of an existing device.
func (scope OrganizationScope) allowsDevice(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	if scope.Global {
		return true, nil
	}
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = tx.QueryRowContext(ctx, "SELECT "+rbacNodePredicate("$2::text", 1), nodes, id).Scan(&allowed)
	return allowed, err
}

// rbacPathPredicate checks ordered pending organization paths. All arguments
// except the bound node projection are fixed SQL expressions from the owner.
func rbacPathPredicate(project, path string, argument int) string {
	return fmt.Sprintf(`EXISTS (
		SELECT FROM jsonb_to_recordset($%d::jsonb)
		AS scope(project_id text, path_keys text[], path_values text[], descendants boolean)
		WHERE scope.project_id=%s
		  AND jsonb_array_length(%s)>=cardinality(scope.path_keys)
		  AND (scope.descendants OR jsonb_array_length(%s)=cardinality(scope.path_keys))
		  AND NOT EXISTS (
			SELECT FROM unnest(scope.path_keys,scope.path_values) WITH ORDINALITY AS p(k,v,i)
			WHERE (%s)->((p.i-1)::integer) IS DISTINCT FROM jsonb_build_object('key',p.k,'value',p.v)
		  )
	)`, argument, project, path, path, path)
}
