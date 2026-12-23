package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lib/pq"
)

// RBACManagementActor represents a classified Dashboard browser credential.
// The store checks the live credential, protected global role and precise action
// in the same authorization snapshot as the data query.
type RBACManagementActor struct {
	ActorUserID   string
	SessionDigest [sha256.Size]byte
}

type RBACManagementListQuery struct {
	Page     int
	PageSize int
	Search   string
}

type RBACManagementPage[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

type RBACOrgUnitItem struct {
	ID          string `json:"id"`
	ParentID    string `json:"parent_id"`
	Name        string `json:"name"`
	Revision    int64  `json:"revision,string"`
	HasChildren bool   `json:"has_children"`
	MemberCount int    `json:"member_count"`
}

type RBACMemberItem struct {
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	OrgUnitID string `json:"org_unit_id"`
	OrgName   string `json:"org_name"`
	Role      string `json:"role"`
	ScopeMode string `json:"scope_mode"`
	Disabled  bool   `json:"disabled"`
	Protected bool   `json:"protected"`
	Revision  int64  `json:"revision,string"`
}

type RBACActionItem struct {
	Action           string `json:"action"`
	ResourceKind     string `json:"resource_kind"`
	CustomAssignable bool   `json:"custom_assignable"`
	Reserved         bool   `json:"reserved"`
	SideEffectKind   string `json:"side_effect_kind"`
	RequiresGlobal   bool   `json:"requires_global"`
	SoDStage         string `json:"sod_stage,omitempty"`
	SoDPosition      string `json:"sod_position,omitempty"`
}

type RBACRoleItem struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	BuiltinKey        string   `json:"builtin_key"`
	Revision          int64    `json:"revision,string"`
	Actions           []string `json:"actions"`
	BindingCount      int      `json:"binding_count"`
	ActiveMemberCount int      `json:"active_member_count"`
}

type RBACBindingItem struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	RBACBindingInput
}

type RBACAuditItem struct {
	ID            string          `json:"id"`
	OccurredAt    time.Time       `json:"occurred_at"`
	ActorUserID   string          `json:"actor_user_id"`
	Operation     string          `json:"operation"`
	SubjectRef    string          `json:"subject_ref"`
	RequestID     string          `json:"request_id"`
	PolicyVersion int64           `json:"policy_version,string"`
	BeforeState   *rbacAuditState `json:"before_state"`
	AfterState    *rbacAuditState `json:"after_state"`
}

func validateRBACManagementPage(q RBACManagementListQuery) (RBACManagementListQuery, error) {
	if q.Page == 0 {
		q.Page = 1
	}
	if q.PageSize == 0 {
		q.PageSize = 20
	}
	if q.Page < 1 || q.Page > 100000 || q.PageSize < 1 || q.PageSize > 100 || !utf8.ValidString(q.Search) ||
		utf8.RuneCountInString(q.Search) > 128 || strings.ContainsFunc(q.Search, unicode.IsControl) {
		return RBACManagementListQuery{}, ErrRBACMutationInvalid
	}
	q.Search = strings.TrimSpace(q.Search)
	return q, nil
}

func withRBACManagementRead(ctx context.Context, db *sql.DB, actor RBACManagementActor, action string, read func(context.Context, *sql.Tx) error) error {
	if !validRBACUserID(actor.ActorUserID) || actor.SessionDigest == ([sha256.Size]byte{}) {
		return ErrRBACMutationForbidden
	}
	var result error
	err := withPGScopeAuthorityContext(ctx, db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		if err := rbacAuthorizeManagement(held, tx, actor, action, false); err != nil {
			result = err
			return
		}
		if err := read(held, tx); err != nil {
			result = err
			return
		}
		result = tx.Commit()
	})
	if err != nil {
		return err
	}
	return result
}

// count and page derive from one filtered SQL fragment and one MVCC snapshot.
// All relation fragments, clauses and orderings come from fixed store methods.
func rbacManagementPage[T any](ctx context.Context, db *sql.DB, actor RBACManagementActor, action string,
	q RBACManagementListQuery, selectColumns, relation, order string, args []any,
	visible func(context.Context, *sql.Tx) error, scan func(*sql.Rows) (T, error)) (RBACManagementPage[T], error) {
	q, err := validateRBACManagementPage(q)
	if err != nil {
		return RBACManagementPage[T]{}, err
	}
	out := RBACManagementPage[T]{Items: []T{}, Page: q.Page, PageSize: q.PageSize}
	// Search is always the first placeholder and never interpolated into the SQL.
	queryArgs := append([]any{q.Search}, args...)
	err = withRBACManagementRead(ctx, db, actor, action, func(ctx context.Context, tx *sql.Tx) error {
		if visible != nil {
			if err := visible(ctx, tx); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) `+relation, queryArgs...).Scan(&out.Total); err != nil {
			return err
		}
		offset := (q.Page - 1) * q.PageSize
		if offset >= out.Total {
			return nil
		}
		pagedArgs := append(queryArgs, q.PageSize, offset)
		limit := fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(queryArgs)+1, len(queryArgs)+2)
		rows, err := tx.QueryContext(ctx, `SELECT `+selectColumns+" "+relation+" ORDER BY "+order+limit, pagedArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scan(rows)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return RBACManagementPage[T]{}, err
	}
	return out, nil
}

func activeRBACOrgUnit(ctx context.Context, tx *sql.Tx, id string) error {
	unit, err := readRBACOrgUnit(ctx, tx, id, false)
	if err != nil {
		return err
	}
	if unit.Retired {
		return ErrRBACMutationNotFound
	}
	return nil
}

func (s *PGStore) ListRBACOrgUnits(ctx context.Context, actor RBACManagementActor, parentID string, q RBACManagementListQuery) (RBACManagementPage[RBACOrgUnitItem], error) {
	if !validOptionalRBACUUID(parentID) {
		return RBACManagementPage[RBACOrgUnitItem]{}, ErrRBACMutationInvalid
	}
	return rbacManagementPage(ctx, s.db, actor, "org.read", q,
		`o.id::text,COALESCE(o.parent_id::text,''),o.name,o.revision,
		 EXISTS(SELECT 1 FROM iam.org_units ch WHERE ch.parent_id=o.id AND ch.retired_at IS NULL),
		 (SELECT count(*) FROM iam.org_unit_members m JOIN iam.users u ON u.id=m.user_id AND u.principal_kind='human' WHERE m.org_unit_id=o.id)`,
		`FROM iam.org_units o WHERE o.retired_at IS NULL AND o.parent_id IS NOT DISTINCT FROM NULLIF($2,'')::uuid
		 AND ($1='' OR strpos(lower(o.name),lower($1))>0)`, `lower(o.name) COLLATE "C",o.id`, []any{parentID},
		func(ctx context.Context, tx *sql.Tx) error {
			if parentID == "" {
				return nil
			}
			return activeRBACOrgUnit(ctx, tx, parentID)
		}, func(rows *sql.Rows) (RBACOrgUnitItem, error) {
			var item RBACOrgUnitItem
			err := rows.Scan(&item.ID, &item.ParentID, &item.Name, &item.Revision, &item.HasChildren, &item.MemberCount)
			return item, err
		})
}

// An empty orgUnitID selects the human member picker. This uses the same
// global admin and org.read predicates and includes unassigned humans.
func (s *PGStore) ListRBACMembers(ctx context.Context, actor RBACManagementActor, orgUnitID string, q RBACManagementListQuery) (RBACManagementPage[RBACMemberItem], error) {
	if !validOptionalRBACUUID(orgUnitID) {
		return RBACManagementPage[RBACMemberItem]{}, ErrRBACMutationInvalid
	}
	return rbacManagementPage(ctx, s.db, actor, "org.read", q,
		`u.id,u.username,COALESCE(m.org_unit_id::text,''),COALESCE(o.name,''),u.role,u.scope_mode,u.rbac_disabled_at IS NOT NULL,
		 EXISTS(SELECT 1 FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id
		        WHERE b.user_id=u.id AND r.builtin_key='superadmin'),u.rbac_revision`,
		`FROM iam.users u LEFT JOIN iam.org_unit_members m ON m.user_id=u.id LEFT JOIN iam.org_units o ON o.id=m.org_unit_id
		 WHERE u.principal_kind='human' AND (NULLIF($2,'')::uuid IS NULL OR m.org_unit_id=NULLIF($2,'')::uuid)
		 AND ($1='' OR strpos(lower(u.username),lower($1))>0)`, `lower(u.username) COLLATE "C",u.id COLLATE "C"`, []any{orgUnitID},
		func(ctx context.Context, tx *sql.Tx) error {
			if orgUnitID == "" {
				return nil
			}
			return activeRBACOrgUnit(ctx, tx, orgUnitID)
		}, func(rows *sql.Rows) (RBACMemberItem, error) {
			var item RBACMemberItem
			err := rows.Scan(&item.UserID, &item.Username, &item.OrgUnitID, &item.OrgName, &item.Role, &item.ScopeMode, &item.Disabled, &item.Protected, &item.Revision)
			return item, err
		})
}

func (s *PGStore) ListRBACActions(ctx context.Context, actor RBACManagementActor, q RBACManagementListQuery) (RBACManagementPage[RBACActionItem], error) {
	return rbacManagementPage(ctx, s.db, actor, "role.manage", q, `action,resource_kind,custom_assignable,reserved,side_effect_kind`,
		`FROM iam.rbac_actions WHERE ($1='' OR strpos(action,lower($1))>0)`, `action COLLATE "C"`, nil, nil,
		func(rows *sql.Rows) (RBACActionItem, error) {
			var item RBACActionItem
			if err := rows.Scan(&item.Action, &item.ResourceKind, &item.CustomAssignable, &item.Reserved, &item.SideEffectKind); err != nil {
				return item, err
			}
			definition, ok := rbacActions[item.Action]
			if !ok {
				return item, errRBACRegistryDrift
			}
			item.RequiresGlobal = definition.requiresGlobal
			item.SoDStage, item.SoDPosition = rbacOTASoD(item.Action)
			return item, nil
		})
}

const rbacManagementRoleColumns = `r.id::text,r.name,r.description,COALESCE(r.builtin_key,''),r.revision,
	ARRAY(SELECT ra.action FROM iam.rbac_role_actions ra WHERE ra.role_id=r.id ORDER BY ra.action COLLATE "C"),
	(SELECT count(*) FROM iam.rbac_bindings b WHERE b.role_id=r.id),
	(SELECT count(DISTINCT b.user_id) FROM iam.rbac_bindings b JOIN iam.users u ON u.id=b.user_id
	 WHERE b.role_id=r.id AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL)`

type rbacManagementScanner interface{ Scan(...any) error }

func scanRBACManagementRole(row rbacManagementScanner) (RBACRoleItem, error) {
	item := RBACRoleItem{Actions: []string{}}
	err := row.Scan(&item.ID, &item.Name, &item.Description, &item.BuiltinKey, &item.Revision, pq.Array(&item.Actions),
		&item.BindingCount, &item.ActiveMemberCount)
	return item, err
}

func (s *PGStore) ListRBACRoles(ctx context.Context, actor RBACManagementActor, q RBACManagementListQuery) (RBACManagementPage[RBACRoleItem], error) {
	return rbacManagementPage(ctx, s.db, actor, "role.manage", q, rbacManagementRoleColumns,
		`FROM iam.rbac_roles r WHERE r.retired_at IS NULL AND ($1='' OR strpos(lower(r.name),lower($1))>0)`, `lower(r.name) COLLATE "C",r.id`, nil, nil,
		func(rows *sql.Rows) (RBACRoleItem, error) { return scanRBACManagementRole(rows) })
}

func (s *PGStore) GetRBACRole(ctx context.Context, actor RBACManagementActor, id string) (RBACRoleItem, error) {
	if !canonicalAccountUUID(id) {
		return RBACRoleItem{}, ErrRBACMutationInvalid
	}
	var item RBACRoleItem
	err := withRBACManagementRead(ctx, s.db, actor, "role.manage", func(ctx context.Context, tx *sql.Tx) error {
		var err error
		item, err = scanRBACManagementRole(tx.QueryRowContext(ctx, `SELECT `+rbacManagementRoleColumns+` FROM iam.rbac_roles r WHERE r.id=$1 AND r.retired_at IS NULL`, id))
		return rbacNotFound(err)
	})
	if err != nil {
		return RBACRoleItem{}, err
	}
	return item, nil
}

func (s *PGStore) ListRBACOrgDefaults(ctx context.Context, actor RBACManagementActor, orgUnitID string, q RBACManagementListQuery) (RBACManagementPage[RBACOrgDefault], error) {
	if !canonicalAccountUUID(orgUnitID) {
		return RBACManagementPage[RBACOrgDefault]{}, ErrRBACMutationInvalid
	}
	return rbacManagementPage(ctx, s.db, actor, "membership.read", q, `d.role_id::text,d.project_id,d.node_id,d.descendants`,
		`FROM iam.rbac_org_defaults d JOIN iam.rbac_roles r ON r.id=d.role_id AND r.retired_at IS NULL WHERE d.org_unit_id=$2
		 AND ($1='' OR strpos(lower(r.name),lower($1))>0 OR strpos(lower(d.project_id),lower($1))>0)`,
		`d.role_id,d.project_id COLLATE "C",d.node_id COLLATE "C",d.descendants`, []any{orgUnitID},
		func(ctx context.Context, tx *sql.Tx) error { return activeRBACOrgUnit(ctx, tx, orgUnitID) },
		func(rows *sql.Rows) (RBACOrgDefault, error) {
			var item RBACOrgDefault
			err := rows.Scan(&item.RoleID, &item.ProjectID, &item.NodeID, &item.Descendants)
			return item, err
		})
}

func (s *PGStore) ListRBACBindings(ctx context.Context, actor RBACManagementActor, userID string, q RBACManagementListQuery) (RBACManagementPage[RBACBindingItem], error) {
	if !validRBACUserID(userID) {
		return RBACManagementPage[RBACBindingItem]{}, ErrRBACMutationInvalid
	}
	return rbacManagementPage(ctx, s.db, actor, "membership.read", q,
		`b.id::text,b.user_id,b.role_id::text,b.selector,b.project_id,b.node_id,b.descendants`,
		`FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id AND r.retired_at IS NULL WHERE b.user_id=$2
		 AND ($1='' OR strpos(lower(r.name),lower($1))>0 OR strpos(lower(b.project_id),lower($1))>0)`,
		`b.selector COLLATE "C",b.role_id,b.project_id COLLATE "C",b.node_id COLLATE "C",b.descendants,b.id`, []any{userID},
		func(ctx context.Context, tx *sql.Tx) error {
			return readRBACHumanTarget(ctx, tx, userID, false, true)
		}, func(rows *sql.Rows) (RBACBindingItem, error) {
			var item RBACBindingItem
			err := rows.Scan(&item.ID, &item.UserID, &item.RoleID, &item.Selector, &item.ProjectID, &item.NodeID, &item.Descendants)
			return item, err
		})
}

type RBACEffectiveAccess struct {
	UserID       string                `json:"user_id"`
	AuthzVersion int64                 `json:"authz_version,string"`
	Revision     int64                 `json:"revision,string"`
	Disabled     bool                  `json:"disabled"`
	Actions      []RBACEffectiveAction `json:"actions"`
}

type RBACEffectiveAction struct {
	Action   string            `json:"action"`
	Bindings []RBACBindingItem `json:"bindings"`
}

func (s *PGStore) ReadRBACEffectiveAccess(ctx context.Context, actor RBACManagementActor, userID string, options RBACAuthorityOptions) (RBACEffectiveAccess, error) {
	if !validRBACUserID(userID) {
		return RBACEffectiveAccess{}, ErrRBACMutationInvalid
	}
	out := RBACEffectiveAccess{UserID: userID, Actions: []RBACEffectiveAction{}}
	err := withRBACManagementRead(ctx, s.db, actor, "membership.read", func(ctx context.Context, tx *sql.Tx) error {
		var emergency bool
		err := tx.QueryRowContext(ctx, `SELECT a.authz_version,a.emergency_read_only,u.rbac_revision,u.rbac_disabled_at IS NOT NULL
			FROM iam.rbac_authority a CROSS JOIN iam.users u WHERE a.id=1 AND u.id=$1 AND u.principal_kind='human' AND u.service_target=''`, userID).
			Scan(&out.AuthzVersion, &emergency, &out.Revision, &out.Disabled)
		if err != nil || out.Disabled {
			return rbacNotFound(err)
		}
		if err := checkRBACActionRegistry(ctx, tx); err != nil {
			return err
		}
		byAction, err := readRBACSubjectActions(ctx, tx, userID)
		if err != nil {
			return err
		}
		var draft jarvisDraftGate
		if options.Draft && len(byAction[RBACActionDraftCreate])+len(byAction[RBACActionDraftConfirm]) > 0 {
			draft, err = readJarvisDraftGate(ctx, tx, false)
			if err != nil {
				return err
			}
		}
		var allBindings []rbacBinding
		for _, bindings := range byAction {
			allBindings = append(allBindings, bindings...)
		}
		org, err := readRBACOrganization(ctx, tx, allBindings, nil)
		if err != nil {
			return err
		}
		for action, bindings := range byAction {
			if !options.includes(action, draft) || emergency && rbacActions[action].sideEffectKind != RBACEffectRead {
				continue
			}
			item := RBACEffectiveAction{Action: action}
			for _, b := range bindings {
				if b.selector == "global" || liveRBACNodeBinding(b, org) {
					item.Bindings = append(item.Bindings, RBACBindingItem{ID: b.id, UserID: userID, RBACBindingInput: RBACBindingInput{
						RoleID: b.roleID, Selector: b.selector, ProjectID: b.project, NodeID: b.node, Descendants: b.descendants}})
				}
			}
			if len(item.Bindings) > 0 {
				slices.SortFunc(item.Bindings, func(a, b RBACBindingItem) int { return strings.Compare(a.ID, b.ID) })
				out.Actions = append(out.Actions, item)
			}
		}
		slices.SortFunc(out.Actions, func(a, b RBACEffectiveAction) int { return strings.Compare(a.Action, b.Action) })
		return nil
	})
	return out, err
}

func (s *PGStore) ListRBACAudit(ctx context.Context, actor RBACManagementActor, q RBACManagementListQuery) (RBACManagementPage[RBACAuditItem], error) {
	return rbacManagementPage(ctx, s.db, actor, "rbac.audit.read", q,
		`id::text,occurred_at,actor_user_id,operation,subject_ref,request_id::text,policy_version,before_state,after_state`,
		`FROM iam.rbac_audit WHERE ($1='' OR strpos(operation,lower($1))>0 OR strpos(lower(subject_ref),lower($1))>0)`,
		`occurred_at DESC,id DESC`, nil, nil, func(rows *sql.Rows) (RBACAuditItem, error) {
			var item RBACAuditItem
			var before, after []byte
			if err := rows.Scan(&item.ID, &item.OccurredAt, &item.ActorUserID, &item.Operation, &item.SubjectRef, &item.RequestID,
				&item.PolicyVersion, &before, &after); err != nil {
				return item, err
			}
			// Serialize known safe fields only. Never return the stored JSON blob or request digest.
			if len(before) > 0 {
				if err := json.Unmarshal(before, &item.BeforeState); err != nil {
					return item, err
				}
			}
			if len(after) > 0 {
				if err := json.Unmarshal(after, &item.AfterState); err != nil {
					return item, err
				}
			}
			return item, nil
		})
}
