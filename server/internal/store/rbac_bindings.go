package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"
)

const rbacDeviceNodeSelector = "device_node"

var ErrRBACSelfAssignment = fmt.Errorf("cannot change own role bindings: %w", ErrRBACMutationForbidden)

type RBACBindingInput struct {
	RoleID      string `json:"role_id"`
	Selector    string `json:"selector"`
	ProjectID   string `json:"project_id"`
	NodeID      string `json:"node_id"`
	Descendants bool   `json:"descendants"`
}

type RBACBindingsReplaceInput struct {
	ExpectedRevision int64              `json:"expected_revision,string"`
	Bindings         []RBACBindingInput `json:"bindings"`
	InputSHA256      string             `json:"input_sha256,omitempty"`
}

type RBACOrgDefault struct {
	RoleID      string `json:"role_id"`
	ProjectID   string `json:"project_id"`
	NodeID      string `json:"node_id"`
	Descendants bool   `json:"descendants"`
}

type RBACOrgDefaultsInput struct {
	ExpectedRevision int64            `json:"expected_revision,string"`
	Defaults         []RBACOrgDefault `json:"defaults"`
}

func validRBACDeviceNode(projectID, nodeID string) bool {
	return configID(projectID, 64*utf8.UTFMax) && utf8.RuneCountInString(projectID) <= 64 && IsOrganizationNodeID(nodeID)
}

// Resolve a node from current project sources and never accept a caller's path.
// Like the existing tree projection, rehash the complete ordered path. A
// project root is a node in its own project. A registered organization path
// must still agree with the current project dimensions and label dictionary.
func resolveRBACDeviceNodeTx(ctx context.Context, tx *sql.Tx, projectID, nodeID string) ([]LabelValue, error) {
	if !validRBACDeviceNode(projectID, nodeID) {
		return nil, sql.ErrNoRows
	}
	projects, err := readOrganizationProjects(ctx, tx)
	if err != nil {
		return nil, err
	}
	project, found := projects[projectID]
	if !found {
		return nil, sql.ErrNoRows
	}
	if OrganizationNodeID(projectID, nil) == nodeID {
		return []LabelValue{}, nil
	}
	dimensions, err := readOrganizationDimensions(ctx, tx)
	if err != nil {
		return nil, err
	}
	paths, err := readOrganizationPaths(ctx, tx)
	if err != nil {
		return nil, err
	}
	path, found := paths[projectID][nodeID]
	if !found || OrganizationNodeID(projectID, path) != nodeID || validateOrganizationPathShape(project, path) != nil ||
		!organizationPathAllowed(dimensions, path) {
		return nil, sql.ErrNoRows
	}
	return path, nil
}

func rbacAuthorizeDelegationRole(ctx context.Context, tx *sql.Tx, roleID, selector string, lock bool) error {
	var builtin string
	query := `SELECT COALESCE(builtin_key,'') FROM iam.rbac_roles WHERE id=$1 AND retired_at IS NULL`
	if lock {
		query += ` FOR SHARE`
	}
	err := tx.QueryRowContext(ctx, query, roleID).Scan(&builtin)
	if err != nil {
		return rbacNotFound(err)
	}
	if builtin != "" {
		return ErrRBACMutationForbidden
	}
	actions, err := readRBACRoleActions(ctx, tx, roleID)
	if err != nil {
		return err
	}
	if len(actions) == 0 || selector == rbacDeviceNodeSelector && rbacActionsRequireGlobal(actions) {
		return ErrRBACMutationForbidden
	}
	return checkRBACRoleActions(ctx, tx, actions)
}

func rbacActionsRequireGlobal(actions []string) bool {
	for _, action := range actions {
		if definition, known := rbacActions[action]; !known || definition.requiresGlobal {
			return true
		}
	}
	return false
}

func rbacPathIncludes(node, candidate []LabelValue, descendants bool) bool {
	if len(candidate) < len(node) || (!descendants && len(candidate) != len(node)) {
		return false
	}
	return slices.Equal(node, candidate[:len(node)])
}

func validRBACBindingInput(in RBACBindingInput) bool {
	if !canonicalAccountUUID(in.RoleID) {
		return false
	}
	switch in.Selector {
	case rbacDeviceNodeSelector:
		return validRBACDeviceNode(in.ProjectID, in.NodeID)
	case "global":
		return in.ProjectID == "" && in.NodeID == "" && !in.Descendants
	default:
		return false
	}
}

func rbacBindingAudit(in RBACBindingInput, revision int64) *rbacAuditState {
	return &rbacAuditState{RoleID: in.RoleID, Selector: in.Selector, ProjectID: in.ProjectID,
		NodeID: in.NodeID, Descendants: in.Descendants, Revision: revision}
}

func validateRBACBindingTarget(ctx context.Context, tx *sql.Tx, in RBACBindingInput, lock bool) error {
	if err := rbacAuthorizeDelegationRole(ctx, tx, in.RoleID, in.Selector, lock); err != nil {
		return err
	}
	if in.Selector == rbacDeviceNodeSelector {
		_, err := resolveRBACDeviceNodeTx(ctx, tx, in.ProjectID, in.NodeID)
		return rbacNotFound(err)
	}
	return nil
}

func bumpRBACMemberRevision(ctx context.Context, tx *sql.Tx, id string) (int64, error) {
	var revision int64
	err := tx.QueryRowContext(ctx, `UPDATE iam.users SET rbac_revision=rbac_revision+1
		WHERE id=$1 RETURNING rbac_revision`, id).Scan(&revision)
	return revision, err
}

func (s *PGStore) CreateRBACBinding(ctx context.Context, req RBACMutationRequest, userID string, in RBACBindingInput) (RBACMutationReceipt, error) {
	segment, valid := RBACMemberRouteID(userID)
	if !valid || !validRBACBindingInput(in) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("POST", "rbac.binding.create", "/members/"+segment+"/bindings", 201), in,
		func(tx *sql.Tx) error {
			if req.ActorUserID == userID {
				return ErrRBACSelfAssignment
			}
			if err := readRBACHumanTarget(ctx, tx, userID, false, false); err != nil {
				return err
			}
			return validateRBACBindingTarget(ctx, tx, in, true)
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			if err := readRBACHumanTarget(ctx, tx, userID, true, false); err != nil {
				return rbacMutationChange{}, err
			}
			id := uuid.NewString()
			if err := insertRBACBinding(ctx, tx, id, userID, in); err != nil {
				return rbacMutationChange{}, err
			}
			revision, err := bumpRBACMemberRevision(ctx, tx, userID)
			return rbacMutationChange{subjectRef: id, changesAuthorization: true, after: rbacBindingAudit(in, revision)}, err
		})
}

func insertRBACBinding(ctx context.Context, tx *sql.Tx, id, userID string, in RBACBindingInput) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_bindings
		(id,user_id,role_id,selector,project_id,node_id,descendants) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, userID, in.RoleID, in.Selector, in.ProjectID, in.NodeID, in.Descendants)
	return err
}

func (s *PGStore) DeleteRBACBinding(ctx context.Context, req RBACMutationRequest, userID, bindingID string) (RBACMutationReceipt, error) {
	segment, valid := RBACMemberRouteID(userID)
	if !valid || !canonicalAccountUUID(bindingID) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("DELETE", "rbac.binding.delete", "/members/"+segment+"/bindings/"+bindingID, 200), struct{}{},
		func(tx *sql.Tx) error {
			return readRBACHumanTarget(ctx, tx, userID, false, true)
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			if err := readRBACHumanTarget(ctx, tx, userID, true, true); err != nil {
				return rbacMutationChange{}, err
			}
			var old RBACBindingInput
			var builtin string
			var effective bool
			err := tx.QueryRowContext(ctx, `SELECT b.role_id::text,b.selector,b.project_id,b.node_id,b.descendants,
				COALESCE(r.builtin_key,''),r.retired_at IS NULL AND u.rbac_disabled_at IS NULL
				AND EXISTS(SELECT 1 FROM iam.rbac_role_actions a WHERE a.role_id=r.id)
				FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id JOIN iam.users u ON u.id=b.user_id
				WHERE b.id=$1 AND b.user_id=$2 FOR UPDATE OF b`, bindingID, userID).
				Scan(&old.RoleID, &old.Selector, &old.ProjectID, &old.NodeID, &old.Descendants, &builtin, &effective)
			if err != nil {
				return rbacMutationChange{}, rbacNotFound(err)
			}
			if builtin != "" {
				return rbacMutationChange{}, ErrRBACMutationForbidden
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM iam.rbac_bindings WHERE id=$1 AND user_id=$2`, bindingID, userID); err != nil {
				return rbacMutationChange{}, err
			}
			revision, err := bumpRBACMemberRevision(ctx, tx, userID)
			return rbacMutationChange{subjectRef: bindingID, changesAuthorization: effective,
				before: rbacBindingAudit(old, revision-1), after: &rbacAuditState{Revision: revision}}, err
		})
}

func compareRBACBindings(a, b RBACBindingInput) int {
	if n := cmp.Compare(a.RoleID, b.RoleID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.Selector, b.Selector); n != 0 {
		return n
	}
	if n := cmp.Compare(a.ProjectID, b.ProjectID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.NodeID, b.NodeID); n != 0 {
		return n
	}
	if a.Descendants == b.Descendants {
		return 0
	}
	if a.Descendants {
		return 1
	}
	return -1
}

type rbacExistingBinding struct {
	RBACBindingInput
	id        string
	effective bool
}

func readReplaceableRBACBindings(ctx context.Context, tx *sql.Tx, userID string, lock bool) ([]rbacExistingBinding, error) {
	query := `SELECT b.id::text,b.role_id::text,b.selector,b.project_id,b.node_id,b.descendants,
		COALESCE(r.builtin_key,''),r.retired_at IS NULL AND EXISTS(SELECT 1 FROM iam.rbac_role_actions a WHERE a.role_id=r.id)
		FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id WHERE b.user_id=$1 ORDER BY b.id`
	if lock {
		query += ` FOR UPDATE OF b`
	}
	rows, err := tx.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bindings := []rbacExistingBinding{}
	for rows.Next() {
		var binding rbacExistingBinding
		var builtin string
		if err := rows.Scan(&binding.id, &binding.RoleID, &binding.Selector, &binding.ProjectID, &binding.NodeID,
			&binding.Descendants, &builtin, &binding.effective); err != nil {
			return nil, err
		}
		if builtin != "" {
			return nil, ErrRBACLastAdmin
		}
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}

func canonicalRBACBindingsReplace(in RBACBindingsReplaceInput) (RBACBindingsReplaceInput, error) {
	if in.ExpectedRevision <= 0 || in.Bindings == nil || len(in.Bindings) > 64 {
		return RBACBindingsReplaceInput{}, ErrRBACMutationInvalid
	}
	in.Bindings = slices.Clone(in.Bindings)
	slices.SortFunc(in.Bindings, compareRBACBindings)
	for i, binding := range in.Bindings {
		if !validRBACBindingInput(binding) || i > 0 && binding == in.Bindings[i-1] {
			return RBACBindingsReplaceInput{}, ErrRBACMutationInvalid
		}
	}
	return in, nil
}

func rbacAssignmentRoute(segment string) rbacMutationRoute {
	return orgMutationRoute("PUT", "rbac.binding.replace", "/members/"+segment+"/assignment", 200)
}

func validateRBACAssignmentTarget(ctx context.Context, tx *sql.Tx, actor, userID string, in RBACBindingsReplaceInput, lock bool) error {
	if actor == userID {
		return ErrRBACSelfAssignment
	}
	if err := readRBACHumanTarget(ctx, tx, userID, false, false); err != nil {
		return err
	}
	for _, binding := range in.Bindings {
		if err := validateRBACBindingTarget(ctx, tx, binding, lock); err != nil {
			return err
		}
	}
	return nil
}

func rbacAssignmentDigest(route rbacMutationRoute, version int64, in RBACBindingsReplaceInput) (string, error) {
	in.InputSHA256 = ""
	digest, err := rbacCanonicalMutation(route, version, in)
	return hex.EncodeToString(digest[:]), err
}

type RBACAssignmentPreview struct {
	AuthzVersion        int64              `json:"authz_version,string"`
	Revision            int64              `json:"revision,string"`
	InputSHA256         string             `json:"input_sha256"`
	Current             []RBACBindingInput `json:"current"`
	Candidate           []RBACBindingInput `json:"candidate"`
	Added               []RBACBindingInput `json:"added"`
	Removed             []RBACBindingInput `json:"removed"`
	AffectedMemberCount int                `json:"affected_member_count"`
}

func (s *PGStore) PreviewRBACAssignment(ctx context.Context, actor RBACManagementActor, version int64, userID string, in RBACBindingsReplaceInput) (RBACAssignmentPreview, error) {
	segment, valid := RBACMemberRouteID(userID)
	if !valid || in.InputSHA256 != "" || version <= 0 {
		return RBACAssignmentPreview{}, ErrRBACMutationInvalid
	}
	in, err := canonicalRBACBindingsReplace(in)
	if err != nil {
		return RBACAssignmentPreview{}, err
	}
	inputSHA256, err := rbacAssignmentDigest(rbacAssignmentRoute(segment), version, in)
	if err != nil {
		return RBACAssignmentPreview{}, err
	}
	out := RBACAssignmentPreview{InputSHA256: inputSHA256, Candidate: in.Bindings,
		Current: []RBACBindingInput{}, Added: []RBACBindingInput{}, Removed: []RBACBindingInput{}}
	err = withRBACManagementRead(ctx, s.db, actor, "membership.manage", func(ctx context.Context, tx *sql.Tx) error {
		if err := validateRBACAssignmentTarget(ctx, tx, actor.ActorUserID, userID, in, false); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT a.authz_version,u.rbac_revision
			FROM iam.rbac_authority a CROSS JOIN iam.users u WHERE a.id=1 AND u.id=$1`, userID).
			Scan(&out.AuthzVersion, &out.Revision); err != nil {
			return err
		}
		if out.AuthzVersion != version || out.Revision != in.ExpectedRevision {
			return ErrRBACMutationConflict
		}
		existing, err := readReplaceableRBACBindings(ctx, tx, userID, false)
		if err != nil {
			return err
		}
		for _, binding := range existing {
			out.Current = append(out.Current, binding.RBACBindingInput)
		}
		slices.SortFunc(out.Current, compareRBACBindings)
		out.Added = rbacAssignmentDifference(in.Bindings, out.Current)
		out.Removed = rbacAssignmentDifference(out.Current, in.Bindings)
		if len(out.Added)+len(out.Removed) > 0 {
			out.AffectedMemberCount = 1
		}
		return nil
	})
	return out, err
}

func rbacAssignmentDifference(left, right []RBACBindingInput) []RBACBindingInput {
	difference := []RBACBindingInput{}
	for _, binding := range left {
		if _, found := slices.BinarySearchFunc(right, binding, compareRBACBindings); !found {
			difference = append(difference, binding)
		}
	}
	return difference
}

func (s *PGStore) ReplaceRBACBindings(ctx context.Context, req RBACMutationRequest, userID string, in RBACBindingsReplaceInput) (RBACMutationReceipt, error) {
	segment, valid := RBACMemberRouteID(userID)
	if !valid {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	in, err := canonicalRBACBindingsReplace(in)
	if err != nil {
		return RBACMutationReceipt{}, err
	}
	route := rbacAssignmentRoute(segment)
	return s.mutateRBAC(ctx, req, route, in,
		func(tx *sql.Tx) error {
			// Recheck the requested role and node even when replaying a receipt.
			return validateRBACAssignmentTarget(ctx, tx, req.ActorUserID, userID, in, true)
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			if in.InputSHA256 != "" {
				digest, err := rbacAssignmentDigest(route, req.ExpectedAuthzVersion, in)
				if err != nil || digest != in.InputSHA256 {
					return rbacMutationChange{}, ErrRBACMutationConflict
				}
			}
			return replaceRBACBindingsTx(ctx, tx, userID, in)
		})
}

func replaceRBACBindingsTx(ctx context.Context, tx *sql.Tx, userID string, in RBACBindingsReplaceInput) (rbacMutationChange, error) {
	if err := readRBACHumanTarget(ctx, tx, userID, true, false); err != nil {
		return rbacMutationChange{}, err
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, `SELECT rbac_revision FROM iam.users WHERE id=$1`, userID).Scan(&revision); err != nil {
		return rbacMutationChange{}, err
	}
	if revision != in.ExpectedRevision {
		return rbacMutationChange{}, ErrRBACMutationConflict
	}
	rows, err := readReplaceableRBACBindings(ctx, tx, userID, true)
	if err != nil {
		return rbacMutationChange{}, err
	}
	old := make([]RBACBindingInput, 0, len(rows))
	for _, row := range rows {
		old = append(old, row.RBACBindingInput)
	}
	slices.SortFunc(old, compareRBACBindings)
	if slices.Equal(old, in.Bindings) {
		return rbacMutationChange{subjectRef: userID, unchanged: true}, nil
	}
	// Keep existing binding IDs so unchanged grants retain their generations.
	var effective bool
	for _, row := range rows {
		if _, keep := slices.BinarySearchFunc(in.Bindings, row.RBACBindingInput, compareRBACBindings); keep {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM iam.rbac_bindings WHERE id=$1`, row.id); err != nil {
			return rbacMutationChange{}, err
		}
		effective = effective || row.effective
	}
	for _, binding := range in.Bindings {
		if _, keep := slices.BinarySearchFunc(old, binding, compareRBACBindings); keep {
			continue
		}
		if err := insertRBACBinding(ctx, tx, uuid.NewString(), userID, binding); err != nil {
			return rbacMutationChange{}, err
		}
		effective = true
	}
	next, err := bumpRBACMemberRevision(ctx, tx, userID)
	return rbacMutationChange{subjectRef: userID, auditRef: rbacMembershipAuditRef(userID), changesAuthorization: effective,
		before: &rbacAuditState{Bindings: &old, Revision: revision},
		after:  &rbacAuditState{Bindings: &in.Bindings, Revision: next}}, err
}

func canonicalRBACOrgDefaults(in RBACOrgDefaultsInput) (RBACOrgDefaultsInput, error) {
	if in.ExpectedRevision <= 0 || in.Defaults == nil || len(in.Defaults) > 64 {
		return RBACOrgDefaultsInput{}, ErrRBACMutationInvalid
	}
	in.Defaults = slices.Clone(in.Defaults)
	for _, rule := range in.Defaults {
		if !canonicalAccountUUID(rule.RoleID) || !validRBACDeviceNode(rule.ProjectID, rule.NodeID) {
			return RBACOrgDefaultsInput{}, ErrRBACMutationInvalid
		}
	}
	slices.SortFunc(in.Defaults, func(a, b RBACOrgDefault) int {
		if n := cmp.Compare(a.RoleID, b.RoleID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.ProjectID, b.ProjectID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.NodeID, b.NodeID); n != 0 {
			return n
		}
		if a.Descendants == b.Descendants {
			return 0
		}
		if b.Descendants {
			return -1
		}
		return 1
	})
	for i := 1; i < len(in.Defaults); i++ {
		if in.Defaults[i] == in.Defaults[i-1] {
			return RBACOrgDefaultsInput{}, ErrRBACMutationInvalid
		}
	}
	return in, nil
}

func (s *PGStore) ReplaceRBACOrgDefaults(ctx context.Context, req RBACMutationRequest, id string, in RBACOrgDefaultsInput) (RBACMutationReceipt, error) {
	in, err := canonicalRBACOrgDefaults(in)
	if err != nil || !canonicalAccountUUID(id) {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("PUT", "rbac.org_defaults.put", "/org-units/"+id+"/defaults", 200), in,
		func(tx *sql.Tx) error {
			_, err := readRBACOrgUnit(ctx, tx, id, false)
			return err
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			unit, err := readRBACOrgUnit(ctx, tx, id, true)
			if err != nil {
				return rbacMutationChange{}, err
			}
			if unit.Retired || unit.Revision != in.ExpectedRevision {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			if err := rbacCheckOrgParent(ctx, tx, "", unit.ParentID); err != nil {
				return rbacMutationChange{}, err
			}
			for _, suggestion := range in.Defaults {
				if err := rbacAuthorizeDelegationRole(ctx, tx, suggestion.RoleID, rbacDeviceNodeSelector, true); err != nil {
					return rbacMutationChange{}, err
				}
				if _, err := resolveRBACDeviceNodeTx(ctx, tx, suggestion.ProjectID, suggestion.NodeID); err != nil {
					return rbacMutationChange{}, rbacNotFound(err)
				}
			}
			var oldCount int
			if err := tx.QueryRowContext(ctx, `WITH removed AS (DELETE FROM iam.rbac_org_defaults WHERE org_unit_id=$1 RETURNING 1)
				SELECT count(*) FROM removed`, id).Scan(&oldCount); err != nil {
				return rbacMutationChange{}, err
			}
			for _, suggestion := range in.Defaults {
				if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_org_defaults
					(org_unit_id,role_id,project_id,node_id,descendants) VALUES ($1,$2,$3,$4,$5)`,
					id, suggestion.RoleID, suggestion.ProjectID, suggestion.NodeID, suggestion.Descendants); err != nil {
					return rbacMutationChange{}, err
				}
			}
			var next int64
			err = tx.QueryRowContext(ctx, `UPDATE iam.org_units SET revision=revision+1 WHERE id=$1 RETURNING revision`, id).Scan(&next)
			count := len(in.Defaults)
			return rbacMutationChange{subjectRef: id, before: &rbacAuditState{Revision: unit.Revision, Count: &oldCount},
				after: &rbacAuditState{Revision: next, Count: &count}}, err
		})
}
