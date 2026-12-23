package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/lib/pq"
)

type RBACDeviceNode = jarvisquery.NodeSelector

// RBACNodeProjection is an action's live, canonical collection scope.
type RBACNodeProjection struct {
	Global  bool
	Nodes   []RBACDeviceNode
	Version int64
	Digest  [32]byte
}

func (p RBACNodeProjection) Allowed() bool {
	return p.Global || len(p.Nodes) > 0
}

func ReadRBACNodeProjectionTx(ctx context.Context, tx *sql.Tx, userID, action string) (RBACNodeProjection, error) {
	state, err := readRBACActionState(ctx, tx, userID, action)
	out := RBACNodeProjection{Version: state.version, Nodes: []RBACDeviceNode{}}
	if err != nil || !state.available {
		return out, err
	}
	out.Global = hasGlobalRBACBinding(state.bindings)
	bindings := make([]rbacBinding, 0, len(state.bindings))
	for _, b := range state.bindings {
		if b.selector == "global" && b.action {
			bindings = append(bindings, b)
			continue
		}
		if b.selector != "device_node" || !b.action {
			continue
		}
		node := RBACDeviceNode{ProjectID: b.project, Descendants: b.descendants}
		err := tx.QueryRowContext(ctx, `SELECT path_keys,path_values FROM reporting.organization_bindable_paths_v
			WHERE project_id=$1 AND node_id=$2 AND policy_bindable`, b.project, b.node).
			Scan(pq.Array(&node.PathKeys), pq.Array(&node.PathValues))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, err
		}
		bindings = append(bindings, b)
		if !slices.ContainsFunc(out.Nodes, func(n RBACDeviceNode) bool { return sameRBACDeviceNode(n, node) }) {
			out.Nodes = append(out.Nodes, node)
		}
	}
	slices.SortFunc(out.Nodes, func(a, b RBACDeviceNode) int {
		if order := strings.Compare(a.ProjectID, b.ProjectID); order != 0 {
			return order
		}
		if order := slices.Compare(a.PathKeys, b.PathKeys); order != 0 {
			return order
		}
		if order := slices.Compare(a.PathValues, b.PathValues); order != 0 {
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
	if out.Allowed() {
		out.Digest = hashRBACProjection(userID, action, bindings, nil)
	}
	return out, nil
}

func sameRBACDeviceNode(a, b RBACDeviceNode) bool {
	return a.ProjectID == b.ProjectID && a.Descendants == b.Descendants &&
		slices.Equal(a.PathKeys, b.PathKeys) && slices.Equal(a.PathValues, b.PathValues)
}

func (s *PGStore) ReadRBACNodeProjection(ctx context.Context, userID, action string) (RBACNodeProjection, error) {
	projections, err := s.ReadRBACNodeProjections(ctx, userID, action)
	return projections[action], err
}

func (s *PGStore) ReadRBACNodeProjections(ctx context.Context, userID string, actions ...string) (map[string]RBACNodeProjection, error) {
	out := make(map[string]RBACNodeProjection, len(actions))
	err := s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		for _, action := range actions {
			projection, err := ReadRBACNodeProjectionTx(held, tx, userID, action)
			out[action] = projection
			if err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}
