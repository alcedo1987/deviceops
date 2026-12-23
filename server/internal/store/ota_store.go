package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/lib/pq"
)

const (
	otaActionRead      = "ota.read"
	otaActionPublish   = "ota.artifact.publish"
	otaActionRevoke    = "ota.artifact.revoke"
	otaActionPreview   = "ota.job.preview"
	otaActionCreate    = "ota.job.create"
	otaActionStop      = "ota.stop"
	otaFixtureMaxBytes = 8 << 20
	otaMaxFixtures     = 100
)

func otaTx[T any](ctx context.Context, s *PGStore, readOnly bool, run func(context.Context, *sql.Tx) (T, error)) (T, error) {
	var out T
	var result error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		opts := &sql.TxOptions{ReadOnly: readOnly}
		if readOnly {
			opts.Isolation = sql.LevelRepeatableRead
		}
		tx, err := conn.BeginTx(held, opts)
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		out, result = run(held, tx)
		if result == nil {
			result = tx.Commit()
		}
	})
	if err == nil {
		err = result
	}
	if err != nil {
		var empty T
		return empty, err
	}
	return out, nil
}

func otaNow(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var at time.Time
	err := tx.QueryRowContext(ctx, "SELECT date_trunc('milliseconds', clock_timestamp())").Scan(&at)
	return at.UTC(), err
}

func otaDigest(in any) ([32]byte, error) {
	raw, err := json.Marshal(in)
	return sha256.Sum256(raw), err
}

func otaText(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && strings.TrimSpace(s) == s &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func otaPhase(phase string) bool {
	return phase == OTAApply || phase == OTAReboot || phase == OTARecover
}

func otaReason(reason string) bool {
	switch reason {
	case "OPERATOR_STOP", "TRUST_REVOKED", "MAINTENANCE_CHANGE", "SYNTHETIC_TEST", "PRECHECK_OK", "PLANNED", "RECOVERY_APPROVED":
		return true
	default:
		return false
	}
}

func otaActionFor(phase, operation string) string {
	return "ota." + strings.ToLower(phase) + "." + operation
}

func otaErrNotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrOTANotFound
	}
	return err
}

func otaErrConflict(err error) error {
	var p *pq.Error
	if errors.As(err, &p) && p.Code == "23505" {
		return ErrOTAConflict
	}
	return err
}

type otaActor struct {
	id string
}

func otaReadActor(ctx context.Context, tx *sql.Tx, id string) (otaActor, error) {
	actor, err := readRBACPrincipal(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (actor.disabled || actor.kind != PrincipalHuman || actor.serviceTarget != "") {
		return otaActor{}, ErrOTAForbidden
	}
	return otaActor{id: id}, err
}

type otaDashboardSessionKey struct{}

func WithOTADashboardSession(ctx context.Context, digest string) context.Context {
	return context.WithValue(ctx, otaDashboardSessionKey{}, digest)
}

func otaHumanActor(ctx context.Context, tx *sql.Tx, id string) (otaActor, error) {
	digest, _ := ctx.Value(otaDashboardSessionKey{}).(string)
	if !setupHex(digest, 64) {
		return otaActor{}, ErrAuthTokenNotFound
	}
	var current string
	err := tx.QueryRowContext(ctx, `SELECT u.id FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND u.id=$2 AND t.session_kind='browser' AND t.share_scope IS NULL AND t.credential_version=1
		AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND u.principal_kind='human'
		AND u.service_target='' AND u.rbac_disabled_at IS NULL`, digest, id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return otaActor{}, ErrAuthTokenNotFound
	}
	if err != nil {
		return otaActor{}, err
	}
	return otaReadActor(ctx, tx, current)
}

func otaAuthority(ctx context.Context, tx *sql.Tx, actor otaActor, action string, ids []string) (RBACActionAuthority, error) {
	if len(ids) != 0 {
		inventory, err := ReadRBACActionAuthorityTx(ctx, tx, actor.id, "device.read", ids)
		if err != nil {
			return RBACActionAuthority{}, err
		}
		if !inventory.Allowed {
			return RBACActionAuthority{}, ErrOTANotFound
		}
	}
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, actor.id, action, ids)
	if err != nil {
		return authority, err
	}
	if !authority.Allowed || authority.Version < 1 {
		return authority, ErrOTAForbidden
	}
	return authority, nil
}

func otaCan(ctx context.Context, tx *sql.Tx, actor otaActor, action string, ids []string) bool {
	_, err := otaAuthority(ctx, tx, actor, action, ids)
	return err == nil
}

func otaCapability(ctx context.Context, tx *sql.Tx, actor otaActor, action string) (bool, error) {
	capability, err := ReadRBACActionCapabilityTx(ctx, tx, actor.id, action)
	return capability.Allowed, err
}

func otaRequireCapability(ctx context.Context, tx *sql.Tx, actor otaActor, action string) error {
	ok, err := otaCapability(ctx, tx, actor, action)
	if err == nil && !ok {
		return ErrOTAForbidden
	}
	return err
}

func (s *PGStore) ReadOTAActionCapabilities(ctx context.Context, actorID string) (OTAActionCapabilities, error) {
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTAActionCapabilities, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAActionCapabilities{}, err
		}
		canCreate, err := otaCapability(ctx, tx, actor, otaActionCreate)
		if err != nil {
			return OTAActionCapabilities{}, err
		}
		return OTAActionCapabilities{CanCreate: canCreate, CanPublish: otaCan(ctx, tx, actor, otaActionPublish, nil)}, nil
	})
}

func otaReplay[T any](ctx context.Context, tx *sql.Tx, actor, action, key string, digest [32]byte) (T, bool, error) {
	var out T
	if !canonicalAccountUUID(key) {
		return out, false, ErrOTAInvalid
	}
	// Serialize requests by the full actor/action/key before rows are inserted.
	// Hash collisions merely serialize unrelated requests.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
		"terminal_ota_idempotency:"+actor+":"+action+":"+key); err != nil {
		return out, false, err
	}
	var known, body []byte
	err := tx.QueryRowContext(ctx, `SELECT body_sha256,response_body FROM delivery.terminal_ota_idempotency
		WHERE actor_id=$1 AND action=$2 AND idem_key=$3`, actor, action, key).Scan(&known, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	if !bytes.Equal(known, digest[:]) {
		return out, false, ErrOTAConflict
	}
	err = json.Unmarshal(body, &out)
	return out, err == nil, err
}

func otaRemember(ctx context.Context, tx *sql.Tx, actor, action, key, id string, digest [32]byte, code int, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_idempotency
		(actor_id,action,idem_key,body_sha256,resource_id,response_status,response_body)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, actor, action, key, digest[:], id, code, string(raw))
	return err
}

func otaAudit(ctx context.Context, tx *sql.Tx, actor, job, attempt, action, oldState, newState, reason string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_audit(event_at,actor_id,job_id,attempt_id,action,old_state,new_state,reason_code)
		VALUES(clock_timestamp(),NULLIF($1,''),NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4,NULLIF($5,''),NULLIF($6,''),$7)`,
		actor, job, attempt, action, oldState, newState, reason)
	return err
}

func otaCopySHA(value []byte, out *[32]byte) error {
	if len(value) != len(out) {
		return fmt.Errorf("%w: stored digest", ErrOTAUnavailable)
	}
	copy(out[:], value)
	return nil
}
