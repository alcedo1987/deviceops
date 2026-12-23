package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

var ErrOrgPolicyInUse = errors.New("organization is referenced by a terminal policy")

const liveTerminalPolicyOrgReferences = `(
	SELECT org_project_id, org_path_node_id FROM ops.terminal_file_pull_policies
	WHERE org_project_id IS NOT NULL AND deleted_at IS NULL
	UNION ALL
	SELECT org_project_id, org_path_node_id FROM ops.terminal_app_config_profiles
	WHERE org_project_id IS NOT NULL AND deleted_at IS NULL
)`

type terminalPolicyOrgReference struct {
	path []LabelValue
	root bool
}

func (s *PGStore) withTerminalPolicyOrgTx(ctx context.Context, change func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Keep the project lock ahead of dictionary rows. Policy binding and path
// registration share the same parent project, then lock dictionary/path rows.
// Include stored paths as well as current dimensions to fence historical drift.
func lockTerminalPolicyDictionaryProjects(ctx context.Context, tx *sql.Tx, key string) error {
	rows, err := tx.QueryContext(ctx, `SELECT p.id FROM fleet.projects p
		WHERE $1 = ANY(p.dimensions) OR EXISTS (
			SELECT FROM fleet.project_organization_paths n
			WHERE n.project_id = p.id
			  AND n.path @> jsonb_build_array(jsonb_build_object('key', $1::text))
		)
		ORDER BY p.id FOR UPDATE OF p`, key)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		// Consume every row so the project guard covers the full affected set.
	}
	return rows.Err()
}

func lockTerminalPolicyDictionaryKey(ctx context.Context, tx *sql.Tx, key string) (LabelKey, bool, error) {
	var current LabelKey
	err := tx.QueryRowContext(ctx, `SELECT kind, controlled FROM fleet.label_keys WHERE key = $1 FOR UPDATE`, key).
		Scan(&current.Kind, &current.Controlled)
	if errors.Is(err, sql.ErrNoRows) {
		return LabelKey{}, false, nil
	}
	return current, err == nil, err
}

func rejectTerminalPolicyDictionaryChange(ctx context.Context, tx *sql.Tx, key string, value *string) error {
	var referenced bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT FROM `+liveTerminalPolicyOrgReferences+` r
		JOIN fleet.projects p ON p.id = r.org_project_id
		LEFT JOIN fleet.project_organization_paths n ON n.project_id = r.org_project_id AND n.node_id = r.org_path_node_id
		WHERE (r.org_path_node_id IS NULL AND CASE WHEN $2::text IS NULL THEN $1 = ANY(p.dimensions)
			ELSE $1 = p.dimensions[1] END)
		OR n.path @> jsonb_build_array(
			jsonb_build_object('key', $1::text) ||
			CASE WHEN $2::text IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('value', $2::text) END
		)
	)`, key, value).Scan(&referenced)
	if err != nil {
		return err
	}
	if referenced {
		return ErrOrgPolicyInUse
	}
	return nil
}

func terminalPolicyReferencesProject(ctx context.Context, tx *sql.Tx, projectID string) (bool, error) {
	var referenced bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT FROM `+liveTerminalPolicyOrgReferences+` r WHERE r.org_project_id = $1
	)`, projectID).Scan(&referenced)
	return referenced, err
}

func readTerminalPolicyProjectReferences(ctx context.Context, tx *sql.Tx, projectID string) ([]terminalPolicyOrgReference, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.org_path_node_id IS NULL, n.path
		FROM `+liveTerminalPolicyOrgReferences+` r
		LEFT JOIN fleet.project_organization_paths n ON n.project_id = r.org_project_id AND n.node_id = r.org_path_node_id
		WHERE r.org_project_id = $1`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var references []terminalPolicyOrgReference
	for rows.Next() {
		var reference terminalPolicyOrgReference
		var raw []byte
		if err := rows.Scan(&reference.root, &raw); err != nil {
			return nil, err
		}
		if !reference.root && len(raw) > 0 {
			if err := json.Unmarshal(raw, &reference.path); err != nil {
				return nil, ErrOrgPolicyInUse
			}
		}
		references = append(references, reference)
	}
	return references, rows.Err()
}

func validateTerminalPolicyProjectChange(project Project, dimensions map[string]organizationDimension, refs []terminalPolicyOrgReference) error {
	for _, reference := range refs {
		if reference.root || validateOrganizationPathShape(project, reference.path) != nil ||
			!organizationPathAllowed(dimensions, reference.path) {
			return ErrOrgPolicyInUse
		}
	}
	return nil
}
