package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type RBACRoleInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Actions     []string `json:"actions"`
}

type RBACRoleUpdate struct {
	RBACRoleInput
	ExpectedRevision int64 `json:"expected_revision,string"`
}

func canonicalRBACRoleInput(in RBACRoleInput) (RBACRoleInput, error) {
	if !validRBACName(in.Name) || !utf8.ValidString(in.Description) || len(in.Description) > 512 ||
		strings.ContainsFunc(in.Description, unicode.IsControl) || in.Actions == nil || len(in.Actions) > 128 {
		return RBACRoleInput{}, ErrRBACMutationInvalid
	}
	in.Actions = slices.Clone(in.Actions)
	for _, action := range in.Actions {
		if !validRBACActionName(action) {
			return RBACRoleInput{}, ErrRBACMutationInvalid
		}
	}
	slices.Sort(in.Actions)
	for i := 1; i < len(in.Actions); i++ {
		if in.Actions[i] == in.Actions[i-1] {
			return RBACRoleInput{}, ErrRBACMutationInvalid
		}
	}
	return in, nil
}

func validRBACActionName(action string) bool {
	if len(action) == 0 || len(action) > 128 || action[0] < 'a' || action[0] > 'z' {
		return false
	}
	for _, char := range action[1:] {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '.' {
			return false
		}
	}
	return true
}

func checkRBACRoleActions(ctx context.Context, tx *sql.Tx, actions []string) error {
	for _, action := range actions {
		definition, known := rbacActions[action]
		if !known {
			return ErrRBACMutationInvalid
		}
		if !definition.custom || definition.reserved {
			return ErrRBACMutationForbidden
		}
	}
	var count, assignable int
	err := tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE custom_assignable AND NOT reserved)
		FROM iam.rbac_actions WHERE action=ANY($1::text[])`, pq.Array(actions)).Scan(&count, &assignable)
	if err != nil {
		return err
	}
	if count != len(actions) {
		return ErrRBACMutationInvalid
	}
	if assignable != count {
		return ErrRBACMutationForbidden
	}
	for _, phase := range rbacOTASoDStages {
		if slices.Contains(actions, phase+".request") && slices.Contains(actions, phase+".approve") {
			return ErrRBACRoleSoDConflict
		}
	}
	for _, kind := range rbacOperationReviewKinds {
		prefix := "operation." + kind
		if slices.Contains(actions, prefix+".draft.create") && slices.Contains(actions, prefix+".review.decide") {
			return ErrRBACRoleSoDConflict
		}
	}
	if slices.Contains(actions, RBACActionDraftApprove) &&
		(slices.Contains(actions, RBACActionDraftCreate) || slices.Contains(actions, RBACActionDraftConfirm)) {
		return ErrRBACRoleSoDConflict
	}
	return nil
}

var rbacOTASoDStages = []string{"ota.apply", "ota.reboot", "ota.recover"}

func rbacOTASoD(action string) (stage, position string) {
	for _, phase := range rbacOTASoDStages {
		switch action {
		case phase + ".request":
			return phase, "request"
		case phase + ".approve":
			return phase, "approve"
		}
	}
	return "", ""
}

func rbacRoleMutationRoute(method, operation, suffix string, status int) rbacMutationRoute {
	return rbacMutationRoute{method: method, path: rbacMutationPath + "/roles" + suffix,
		operation: operation, action: "role.manage", status: status}
}

type rbacRoleState struct {
	Name, Description, Builtin string
	Revision                   int64
	Retired                    bool
}

func readRBACRoleState(ctx context.Context, tx *sql.Tx, id string, lock bool) (rbacRoleState, error) {
	query := `SELECT name,description,COALESCE(builtin_key,''),revision,retired_at IS NOT NULL FROM iam.rbac_roles WHERE id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	var role rbacRoleState
	err := tx.QueryRowContext(ctx, query, id).Scan(&role.Name, &role.Description, &role.Builtin, &role.Revision, &role.Retired)
	return role, rbacNotFound(err)
}

func lockEditableRBACRole(ctx context.Context, tx *sql.Tx, id string, expected int64) (rbacRoleState, error) {
	role, err := readRBACRoleState(ctx, tx, id, true)
	if err != nil {
		return rbacRoleState{}, err
	}
	if role.Builtin != "" {
		return rbacRoleState{}, ErrRBACMutationForbidden
	}
	if role.Retired || role.Revision != expected {
		return rbacRoleState{}, ErrRBACMutationConflict
	}
	return role, nil
}

func replaceRBACRoleActions(ctx context.Context, tx *sql.Tx, roleID string, actions []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action<>ALL($2::text[])`, roleID, pq.Array(actions)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT $1,new_action.action FROM unnest($2::text[]) AS new_action(action)
		WHERE NOT EXISTS(SELECT 1 FROM iam.rbac_role_actions old WHERE old.role_id=$1 AND old.action=new_action.action)
		ON CONFLICT (role_id,action) DO NOTHING`, roleID, pq.Array(actions))
	return err
}

func readRBACRoleActions(ctx context.Context, tx *sql.Tx, id string) ([]string, error) {
	var actions []string
	err := tx.QueryRowContext(ctx, `SELECT ARRAY(SELECT action FROM iam.rbac_role_actions WHERE role_id=$1 ORDER BY action COLLATE "C")`, id).Scan(pq.Array(&actions))
	return actions, err
}

func readRBACRoleUse(ctx context.Context, tx *sql.Tx, id, actorID string) (actor, active, node bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(bool_or(b.user_id=$2),false),
		COALESCE(bool_or(u.rbac_disabled_at IS NULL AND u.principal_kind='human' AND u.service_target=''),false),
		COALESCE(bool_or(b.selector='device_node'),false)
		FROM iam.rbac_bindings b JOIN iam.users u ON u.id=b.user_id WHERE b.role_id=$1`, id, actorID).
		Scan(&actor, &active, &node)
	return
}

func rbacRoleAudit(id string, role rbacRoleState, actions []string) *rbacAuditState {
	count := len(actions)
	return &rbacAuditState{RoleID: id, Name: role.Name, Description: &role.Description, Actions: &actions,
		Revision: role.Revision, Retired: role.Retired, Count: &count}
}

func (s *PGStore) CreateRBACRole(ctx context.Context, req RBACMutationRequest, in RBACRoleInput) (RBACMutationReceipt, error) {
	in, err := canonicalRBACRoleInput(in)
	if err != nil {
		return RBACMutationReceipt{}, err
	}
	return s.mutateRBAC(ctx, req, rbacRoleMutationRoute("POST", "rbac.role.create", "", 201), in, nil,
		func(tx *sql.Tx) (rbacMutationChange, error) {
			if err := checkRBACRoleActions(ctx, tx, in.Actions); err != nil {
				return rbacMutationChange{}, err
			}
			id := uuid.NewString()
			if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_roles(id,name,description) VALUES($1,$2,$3)`, id, in.Name, in.Description); err != nil {
				return rbacMutationChange{}, err
			}
			role := rbacRoleState{Name: in.Name, Description: in.Description, Revision: 1}
			return rbacMutationChange{subjectRef: id, after: rbacRoleAudit(id, role, in.Actions)},
				replaceRBACRoleActions(ctx, tx, id, in.Actions)
		})
}

func (s *PGStore) UpdateRBACRole(ctx context.Context, req RBACMutationRequest, id string, in RBACRoleUpdate) (RBACMutationReceipt, error) {
	normalized, err := canonicalRBACRoleInput(in.RBACRoleInput)
	if err != nil || !canonicalAccountUUID(id) || in.ExpectedRevision <= 0 {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	in.RBACRoleInput = normalized
	return s.mutateRBAC(ctx, req, rbacRoleMutationRoute("PATCH", "rbac.role.patch", "/"+id, 200), in,
		func(tx *sql.Tx) error {
			_, err := readRBACRoleState(ctx, tx, id, false)
			return err
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			old, err := lockEditableRBACRole(ctx, tx, id, in.ExpectedRevision)
			if err != nil {
				return rbacMutationChange{}, err
			}
			if err := checkRBACRoleActions(ctx, tx, in.Actions); err != nil {
				return rbacMutationChange{}, err
			}
			earlier, err := readRBACRoleActions(ctx, tx, id)
			if err != nil {
				return rbacMutationChange{}, err
			}
			actionsChanged := !slices.Equal(earlier, in.Actions)
			if !actionsChanged && in.Name == old.Name && in.Description == old.Description {
				return rbacMutationChange{subjectRef: id, unchanged: true}, nil
			}
			actorBound, active, nodeBound, err := readRBACRoleUse(ctx, tx, id, req.ActorUserID)
			if err != nil {
				return rbacMutationChange{}, err
			}
			if actionsChanged {
				if actorBound || nodeBound && rbacActionsRequireGlobal(in.Actions) {
					return rbacMutationChange{}, ErrRBACMutationForbidden
				}
				if err := replaceRBACRoleActions(ctx, tx, id, in.Actions); err != nil {
					return rbacMutationChange{}, err
				}
			}
			next := rbacRoleState{Name: in.Name, Description: in.Description}
			if err := tx.QueryRowContext(ctx, `UPDATE iam.rbac_roles SET name=$2,description=$3,revision=revision+1 WHERE id=$1 RETURNING revision`,
				id, in.Name, in.Description).Scan(&next.Revision); err != nil {
				return rbacMutationChange{}, err
			}
			return rbacMutationChange{subjectRef: id, changesAuthorization: actionsChanged && active,
				before: rbacRoleAudit(id, old, earlier), after: rbacRoleAudit(id, next, in.Actions)}, nil
		})
}

func (s *PGStore) RetireRBACRole(ctx context.Context, req RBACMutationRequest, id string, expectedRevision int64) (RBACMutationReceipt, error) {
	if !canonicalAccountUUID(id) || expectedRevision <= 0 {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	in := struct {
		ExpectedRevision int64 `json:"expected_revision,string"`
	}{expectedRevision}
	return s.mutateRBAC(ctx, req, rbacRoleMutationRoute("DELETE", "rbac.role.delete", "/"+id, 200), in,
		func(tx *sql.Tx) error {
			_, err := readRBACRoleState(ctx, tx, id, false) // Retain the tombstone for replay.
			return err
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			old, err := lockEditableRBACRole(ctx, tx, id, expectedRevision)
			if err != nil {
				return rbacMutationChange{}, err
			}
			_, active, _, err := readRBACRoleUse(ctx, tx, id, req.ActorUserID)
			if err != nil {
				return rbacMutationChange{}, err
			}
			actions, err := readRBACRoleActions(ctx, tx, id)
			if err != nil {
				return rbacMutationChange{}, err
			}
			next := old
			next.Retired = true
			err = tx.QueryRowContext(ctx, `UPDATE iam.rbac_roles SET retired_at=clock_timestamp(),revision=revision+1 WHERE id=$1 RETURNING revision`,
				id).Scan(&next.Revision)
			return rbacMutationChange{subjectRef: id, changesAuthorization: active && len(actions) > 0,
				before: rbacRoleAudit(id, old, actions), after: rbacRoleAudit(id, next, actions)}, err
		})
}
