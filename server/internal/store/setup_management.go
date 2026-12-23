package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lib/pq"
)

const setupSessionProjection = `SELECT s.install_session_id::text,s.code_id::text,s.platform,s.stage,k.file_sha256,
	COALESCE(s.device_id,''),s.version,s.expires_at,s.created_at,s.updated_at,s.approved_at,s.first_heartbeat_at,
	COALESCE(s.failure_code,''), COALESCE(e.target_org_project_id,c.project_id),
	COALESCE(e.target_org_labels,c.org_path),
	CASE WHEN f.scope_mode='global_shared' OR f.scope_mode='restricted' AND ($1 OR EXISTS(
		SELECT FROM unnest($2::text[],$3::text[]) grant_partition(key,value)
		WHERE grant_partition.key=f.scope_key AND (grant_partition.value='' OR grant_partition.value=f.scope_value)))
	THEN f.file_name ELSE '' END, k.file_size,k.artifact_version,k.file_updated_at,k.file_id::text`

var setupSessionVisible = ` FROM fleet.setup_install_sessions s
	JOIN fleet.setup_codes c ON c.code_id=s.code_id
	JOIN fleet.setup_code_kits k ON k.code_id=s.code_id AND k.platform=s.platform AND k.file_id=s.file_id
	JOIN delivery.files f ON f.file_id=s.file_id
	LEFT JOIN fleet.device_enrollments e ON e.id=s.enrollment_id
	WHERE $2::text[] IS NOT NULL AND $3::text[] IS NOT NULL AND ($1 OR (
		` + rbacPathPredicate("COALESCE(e.target_org_project_id,c.project_id)", "COALESCE(e.target_org_labels,c.org_path)", 4) + `
		AND (s.approved_at IS NULL OR ` + rbacNodePredicate("s.device_id", 4) + `)))
`

func scanSetupProjection(row rowScanner) (SetupSession, error) {
	var out SetupSession
	var kit SetupArtifact
	var projectID string
	var path []byte
	err := row.Scan(&out.SessionID, &out.CodeID, &out.Platform, &out.Stage, &out.BundleSHA256,
		&out.DeviceID, &out.Version, &out.ExpiresAt, &out.CreatedAt, &out.UpdatedAt, &out.ApprovedAt, &out.FirstHeartbeatAt,
		&out.FailureCode, &projectID, &path, &kit.Name, &kit.Size, &kit.ArtifactVersion, &kit.UpdatedAt, &kit.FileID)
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(path, &out.OrgPath); err != nil {
		return out, err
	}
	out.OrgNodeID = OrganizationNodeID(projectID, out.OrgPath)
	if kit.Name != "" {
		kit.Platform, kit.SHA256 = out.Platform, out.BundleSHA256
		out.Kit = &kit
	} else {
		out.BundleSHA256 = ""
	}
	return out, nil
}

func sessionSetupVisibleArgs(scope OrganizationScope) ([]any, error) {
	k, v := setupScopeGrants(scope)
	nodes, err := marshalRBACSelectors(scope.Nodes)
	return []any{scope.Global, pq.Array(k), pq.Array(v), nodes}, err
}

func (s *SetupStore) ListSessions(ctx context.Context, actorID string, in SetupSessionFilter) (SetupSessionPage, error) {
	if (in.Stage != "" && in.Stage != "active" && !setupStage(in.Stage)) ||
		(in.Platform != "" && !setupPlatform(in.Platform)) ||
		(in.CodeID != "" && !setupUUID(in.CodeID)) ||
		(in.OrgNodeID != "" && !IsOrganizationNodeID(in.OrgNodeID)) ||
		!setupSafeText(in.Query, 128) || in.Page < 0 || in.Page > 10000 || (in.PageSize != 0 && in.PageSize != 10 && in.PageSize != 20 && in.PageSize != 50) {
		return SetupSessionPage{}, ErrSetupInvalid
	}
	if in.Page == 0 {
		in.Page = 1
	}
	if in.PageSize == 0 {
		in.PageSize = 20
	}
	tx, _, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupSessionPage{}, err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.read")
	if err != nil {
		return SetupSessionPage{}, err
	}
	if in.OrgNodeID != "" {
		// Compare the selected registered path with the full target and each
		// normalized prefix in the already-authorized projection.
		_, _, err = setupOrganization(ctx, tx, in.OrgNodeID, scope, false)
		if err != nil {
			return SetupSessionPage{}, err
		}
	}
	scopeArgs, err := sessionSetupVisibleArgs(scope)
	if err != nil {
		return SetupSessionPage{}, err
	}
	args := append(scopeArgs, in.CodeID, in.Platform, in.Query, in.OrgNodeID)
	const filter = ` AND ($5='' OR c.code_id::text=$5) AND ($6='' OR s.platform=$6)
		AND ($7='' OR strpos(lower(COALESCE(s.device_id,'')),lower($7))>0
			OR strpos(s.install_session_id::text,lower($7))>0 OR strpos(c.code_id::text,lower($7))>0)
		AND ($8='' OR EXISTS(SELECT 1 FROM fleet.project_organization_paths p
			WHERE p.node_id=$8 AND p.project_id=COALESCE(e.target_org_project_id,c.project_id)
			AND jsonb_array_length(p.path)<=jsonb_array_length(COALESCE(e.target_org_labels,c.org_path))
			AND NOT EXISTS(SELECT FROM jsonb_array_elements(p.path) WITH ORDINALITY v(pair,pos)
				WHERE v.pair IS DISTINCT FROM (COALESCE(e.target_org_labels,c.org_path)->(v.pos-1)::int))))
	`
	counts, err := tx.QueryContext(ctx, "SELECT s.stage,count(*)"+setupSessionVisible+filter+" GROUP BY s.stage", args...)
	if err != nil {
		return SetupSessionPage{}, err
	}
	out := SetupSessionPage{Sessions: []SetupSession{}, Counts: map[string]int{"pull": 0, "verify": 0, "install": 0, "pending": 0, "complete": 0, "failed": 0, "active": 0}}
	for counts.Next() {
		var stage string
		var count int
		if err = counts.Scan(&stage, &count); err != nil {
			counts.Close()
			return SetupSessionPage{}, err
		}
		out.Counts[stage] = count
		if stage != "complete" && stage != "failed" {
			out.Counts["active"] += count
		}
		if in.Stage == "" || stage == in.Stage || in.Stage == "active" && stage != "complete" && stage != "failed" {
			out.Total += count
		}
	}
	err = counts.Err()
	counts.Close()
	if err != nil {
		return SetupSessionPage{}, err
	}
	rows, err := tx.QueryContext(ctx, setupSessionProjection+setupSessionVisible+filter+`
		AND ($9='' OR s.stage=$9 OR $9='active' AND s.stage NOT IN ('complete','failed'))
		ORDER BY s.created_at DESC,s.install_session_id LIMIT $10 OFFSET $11`,
		append(args, in.Stage, in.PageSize, (in.Page-1)*in.PageSize)...)
	if err != nil {
		return SetupSessionPage{}, err
	}
	defer rows.Close()
	for rows.Next() {
		session, err := scanSetupProjection(rows)
		if err != nil {
			return SetupSessionPage{}, err
		}
		out.Sessions = append(out.Sessions, session)
	}
	if err = rows.Err(); err != nil {
		return SetupSessionPage{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupSessionPage{}, err
	}
	return out, nil
}

func (s *SetupStore) Session(ctx context.Context, actorID, id string, after int64) (SetupSession, error) {
	if !setupUUID(id) || after < 0 {
		return SetupSession{}, ErrSetupUnavailable
	}
	tx, _, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupSession{}, err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.read")
	if err != nil {
		return SetupSession{}, err
	}
	scopeArgs, err := sessionSetupVisibleArgs(scope)
	if err != nil {
		return SetupSession{}, err
	}
	out, err := scanSetupProjection(tx.QueryRowContext(ctx, setupSessionProjection+setupSessionVisible+" AND s.install_session_id=$5",
		append(scopeArgs, id)...))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	if err != nil {
		return SetupSession{}, err
	}
	out.Events, err = setupLoadEvents(ctx, tx, id, after)
	if err != nil {
		return SetupSession{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupSession{}, err
	}
	return out, nil
}

func (s *SetupStore) Revoke(ctx context.Context, actorID, codeID string, expectedVersion int64) error {
	if !setupUUID(codeID) || expectedVersion <= 0 {
		return ErrSetupUnavailable
	}
	tx, now, err := beginSetup(ctx, s.pg, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.issue")
	if err != nil {
		return err
	}
	code, err := loadSetupCode(ctx, tx, codeID, true)
	if err != nil {
		return err
	}
	if !scope.AllowsPath(code.ProjectID, code.OrgPath) {
		return ErrSetupUnavailable
	}
	if code.Version != expectedVersion || code.RevokedAt != nil {
		return ErrSetupConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_codes SET revoked_at=$2,version=version+1 WHERE code_id=$1`, codeID, now); err != nil {
		return err
	}
	if err = setupAudit(ctx, tx, codeID, "", actorID, "revoked", "ok", "", "", 0, now); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT install_session_id::text FROM fleet.setup_install_sessions WHERE code_id=$1
		AND approved_at IS NULL AND stage NOT IN ('complete','failed') ORDER BY install_session_id`, codeID)
	if err != nil {
		return err
	}
	ids, err := readSetupIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range ids {
		v, err := loadSetupSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err = setupExpireSession(ctx, tx, v, now, "revoked"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func readSetupIDs(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func setupExpireSession(ctx context.Context, tx *sql.Tx, v storedSetupSession, now time.Time, reason string) error {
	if v.Stage == "complete" || v.Stage == "failed" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET stage='failed',failure_code=$2,
		version=version+1,updated_at=$3,revoked_at=CASE WHEN $2='revoked' THEN $3 ELSE revoked_at END
		WHERE install_session_id=$1`, v.SessionID, reason, now); err != nil {
		return err
	}
	if err := setupRevokeUnusedTokens(ctx, tx, v.SessionID, now); err != nil {
		return err
	}
	return setupAudit(ctx, tx, v.CodeID, v.SessionID, "", "expired", reason, v.Stage, "failed", v.Version+1, now)
}

// Expire settles overdue attempts and clears old buckets. Callers can repeat a
// small batch without replaying transitions or cancelling approved devices.
func (s *SetupStore) Expire(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 100 {
		return 0, ErrSetupInvalid
	}
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT install_session_id::text FROM fleet.setup_install_sessions
		WHERE stage NOT IN ('complete','failed') AND (expires_at<=$1 OR (approved_at IS NULL AND credential_deadline<=$1))
		ORDER BY code_id,install_session_id LIMIT $2`, now, limit)
	if err != nil {
		return 0, err
	}
	ids, err := readSetupIDs(rows)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		codeID, err := setupSessionCodeID(ctx, tx, id)
		if err != nil {
			return 0, err
		}
		if _, err = loadSetupCode(ctx, tx, codeID, true); err != nil {
			return 0, err
		}
		v, err := loadSetupSession(ctx, tx, id, true)
		if err != nil {
			return 0, err
		}
		if v.Stage == "complete" || v.Stage == "failed" || now.Before(v.ExpiresAt) && (v.ApprovedAt != nil || now.Before(v.credentialDeadline)) {
			continue
		}
		if err = setupExpireSession(ctx, tx, v, now, "timeout"); err != nil {
			return 0, err
		}
		count++
	}
	if _, err = tx.ExecContext(ctx, `WITH expired AS (
		SELECT dimension,bucket_digest FROM fleet.setup_attempt_buckets WHERE touched_at<$1
		ORDER BY touched_at LIMIT $2 FOR UPDATE SKIP LOCKED)
		DELETE FROM fleet.setup_attempt_buckets b USING expired e
		WHERE b.dimension=e.dimension AND b.bucket_digest=e.bucket_digest`, now.Add(-2*time.Minute), limit); err != nil {
		return 0, err
	}
	return count, tx.Commit()
}
