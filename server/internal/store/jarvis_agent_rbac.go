package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const (
	jarvisThreadReadAction  = "agent.thread.read"
	jarvisThreadWriteAction = "agent.thread.write"
	jarvisRunCancelAction   = "agent.run.cancel"
	jarvisToolReadAction    = "agent.tool.read"
)

func actionForJarvisAgent(write bool) string {
	if write {
		return jarvisThreadWriteAction
	}
	return jarvisThreadReadAction
}

// jarvisAgentScopedVisibility filters thread targets before search, counts
// and pagination. The owned thread and both target actions must be visible.
func jarvisAgentScopedVisibility(a jarvisAgentAuthority, args []any) (string, []any) {
	n := len(args)
	visible := fmt.Sprintf(` AND NOT EXISTS (
		SELECT 1 FROM jarvis.thread_targets k LEFT JOIN fleet.devices d ON d.id=k.device_id
		WHERE k.thread_id=t.id AND (d.id IS NULL OR NOT (
			($%d::boolean OR EXISTS (
				SELECT 1 FROM jsonb_to_recordset($%d::jsonb) AS p(project_id text,path_keys text[],path_values text[],descendants boolean)
				WHERE reporting.device_node_contains(p.project_id,p.path_keys,p.path_values,p.descendants,k.device_id)
			)) AND ($%d::boolean OR EXISTS (
				SELECT 1 FROM jsonb_to_recordset($%d::jsonb) AS p(project_id text,path_keys text[],path_values text[],descendants boolean)
				WHERE reporting.device_node_contains(p.project_id,p.path_keys,p.path_values,p.descendants,k.device_id)
			))
		))
	)`, n+1, n+2, n+3, n+4)
	args = append(args, jarvisNodeArgs(a.rbac.Global, a.rbac.Nodes)...)
	args = append(args, jarvisNodeArgs(a.deviceScope.Global, a.deviceScope.Nodes)...)
	return jarvisAgentVisible + visible, args
}

func jarvisAgentRunAuthority(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority, threadID, deviceID string) ([]byte, error) {
	var toolDigest [32]byte
	if deviceID != "" {
		tool, err := ReadRBACActionAuthorityTx(ctx, tx, a.actor.UserID, jarvisToolReadAction, []string{deviceID})
		if err != nil {
			return nil, err
		}
		if !tool.Allowed {
			return nil, ErrJarvisAgentNotFound
		}
		if tool.Version != a.rbac.Version {
			return nil, ErrRBACPolicyUnavailable
		}
		toolDigest = tool.Digest
	}
	return configHash(struct {
		Format             string
		ThreadID, DeviceID string
		Version            int64
		Write, ToolRead    [32]byte
	}{"jarvis-agent-rbac-v1", threadID, deviceID, a.rbac.Version, a.rbac.Digest, toolDigest})
}

func freezeJarvisAgentRunAuthority(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority, threadID, runID, deviceID string) error {
	digest, err := jarvisAgentRunAuthority(ctx, tx, a, threadID, deviceID)
	if err != nil || digest == nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.run_authority(run_id,authority_sha256)
	  VALUES($1,$2)`, runID, digest)
	return err
}

func matchJarvisAgentRunAuthority(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority, run JarvisAgentRun) (bool, error) {
	var frozen []byte
	err := tx.QueryRowContext(ctx, `SELECT authority_sha256 FROM jarvis.run_authority
	  WHERE run_id=$1`, run.ID).Scan(&frozen)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	current, err := jarvisAgentRunAuthority(ctx, tx, a, run.ThreadID, run.DeviceID)
	if errors.Is(err, ErrJarvisAgentNotFound) {
		return false, nil
	}
	return err == nil && bytes.Equal(frozen, current), err
}

// CheckJarvisAgentStreamAuthority is the final cross-gateway version and
// ownership check on a buffered batch, immediately before the HTTP write.
func (s *PGStore) CheckJarvisAgentStreamAuthority(ctx context.Context, actor JarvisAgentActor, threadID string, version int64, digest [32]byte) error {
	var result error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		a, err := jarvisAgentAuthorityTx(held, tx, actor, false)
		if err != nil {
			result = err
			return
		}
		if version == 0 || a.rbac.Version != version || a.rbac.Digest != digest {
			result = ErrJarvisAgentCursor
			return
		}
		if _, result = jarvisAgentThreadTx(held, tx, a, threadID, false); result == nil {
			result = tx.Commit()
		}
	})
	if err != nil {
		return err
	}
	return result
}
