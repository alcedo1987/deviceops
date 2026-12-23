package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/lib/pq"
)

type terminalPolicyBinding struct {
	projectID  *string
	pathNodeID *string
}

func policyProjectBinding(id string) terminalPolicyBinding {
	return terminalPolicyBinding{projectID: &id}
}

func policyPathBinding(id, nodeID string) terminalPolicyBinding {
	return terminalPolicyBinding{projectID: &id, pathNodeID: &nodeID}
}

// Resolve only root and durable registered-path IDs. The tree mixes derived
// paths and registered ones, so a match against a tree projection is unsafe.
func lockTerminalPolicyBinding(ctx context.Context, tx *sql.Tx, nodeID *string) (terminalPolicyBinding, error) {
	if nodeID == nil {
		return terminalPolicyBinding{}, nil
	}
	// Root IDs are hashed from project IDs. Discover the candidate without
	// taking locks on unrelated projects, then re-read its current row below.
	rows, err := tx.QueryContext(ctx, "SELECT id FROM fleet.projects")
	if err != nil {
		return terminalPolicyBinding{}, err
	}
	var rootID string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return terminalPolicyBinding{}, err
		}
		if OrganizationNodeID(id, nil) == *nodeID {
			rootID = id
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return terminalPolicyBinding{}, err
	}
	if rootID != "" {
		var dimensions []string
		err := tx.QueryRowContext(ctx, `SELECT dimensions FROM fleet.projects WHERE id=$1 FOR SHARE`, rootID).
			Scan(pq.Array(&dimensions))
		if errors.Is(err, sql.ErrNoRows) {
			return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
		}
		if err != nil {
			return terminalPolicyBinding{}, err
		}
		// Dictionary writers lock affected projects first, then keys. Root
		// rules use those dimensions even though they hold no path reference.
		rows, err := tx.QueryContext(ctx, `SELECT key FROM fleet.label_keys WHERE key=ANY($1::text[]) ORDER BY key FOR SHARE`, pq.Array(dimensions))
		if err != nil {
			return terminalPolicyBinding{}, err
		}
		defer rows.Close()
		for rows.Next() {
		}
		return policyProjectBinding(rootID), rows.Err()
	}

	var id string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT project_id,path FROM fleet.project_organization_paths WHERE node_id=$1`, *nodeID).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
	}
	if err != nil {
		return terminalPolicyBinding{}, err
	}
	var path []LabelValue
	if err := json.Unmarshal(raw, &path); err != nil || OrganizationNodeID(id, path) != *nodeID {
		return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
	}
	if _, err := lockOrganizationPath(ctx, tx, id, path); err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrInvalidOrganizationPath) || errors.Is(err, ErrControlledLabelValue) {
			return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
		}
		return terminalPolicyBinding{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT path FROM fleet.project_organization_paths WHERE project_id=$1 AND node_id=$2 FOR SHARE`, id, *nodeID).
		Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
	}
	if err != nil {
		return terminalPolicyBinding{}, err
	}
	var current []LabelValue
	if err := json.Unmarshal(raw, &current); err != nil || !slices.Equal(path, current) {
		return terminalPolicyBinding{}, ErrTerminalPolicyOrgChanged
	}
	return policyPathBinding(id, *nodeID), nil
}
