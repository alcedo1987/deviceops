package labrecovery

import (
	"context"
	"crypto/rand"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"

	"database/sql"
	"encoding/hex"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const IntelligenceTokenPrefix = contract.IntelligenceTokenPrefix

func IntelligenceTokenDigest(raw string) string { return contract.IntelligenceTokenDigest(raw) }

// ProvisionIntelligence issues a short-lived credential for one configured
// lab enrollment and one actual matching device label.
func ProvisionIntelligence(ctx context.Context, db *sql.DB, target, key, value string) (string, error) {
	if !validTarget.MatchString(target) || key == "" || value == "" {
		return "", ErrDenied
	}
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	raw := IntelligenceTokenPrefix + hex.EncodeToString(entropy[:])
	var issueErr error
	lockErr := store.WithPGScopeAuthority(ctx, db, true, func() {
		issueErr = insertIntelligence(ctx, db, target, key, value, raw)
	})
	if lockErr != nil {
		return "", lockErr
	}
	if issueErr != nil {
		return "", issueErr
	}
	return raw, nil
}

func insertIntelligence(ctx context.Context, db *sql.DB, target, key, value, raw string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const id = "p001-intelligence"
	result, err := tx.ExecContext(ctx, `INSERT INTO iam.users
		(id,username,password_hash,role,scope_mode,principal_kind,service_target)
		SELECT $1,$1,'','viewer','restricted','service',$2
		WHERE EXISTS (SELECT 1 FROM public.s4_profile WHERE singleton AND profile=$5 AND enrollment=$2)
		AND EXISTS (SELECT 1 FROM fleet.device_labels WHERE device_id=$2 AND key=$3 AND value=$4)
		ON CONFLICT(id) DO UPDATE SET service_target=EXCLUDED.service_target
		WHERE users.principal_kind='service' AND users.scope_mode='restricted' AND users.role='viewer'`,
		id, target, key, value, TaskProfile)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrDenied
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM iam.user_label_grants WHERE user_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO iam.user_label_grants (user_id,key,value) VALUES ($1,$2,$3)`, id, key, value); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM iam.auth_tokens WHERE user_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO iam.auth_tokens
		(token_hash,user_id,expires_at,credential_version) VALUES($1,$2,$3,1)`,
		IntelligenceTokenDigest(raw), id, time.Now().Add(15*time.Minute)); err != nil {
		return err
	}
	return tx.Commit()
}
