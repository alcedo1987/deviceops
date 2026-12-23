package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/google/uuid"
)

const (
	JarvisManifestDomain   = "DeviceOps-Jarvis-Business-Manifest-v1\x00"
	JarvisWithdrawalDomain = "DeviceOps-Jarvis-Business-Withdrawal-v1\x00"
)

type JarvisManifest struct {
	Track     string `json:"track"`
	Sequence  int64  `json:"sequence"`
	KeyID     string `json:"key_id"`
	FileID    string `json:"file_id"`
	Artifact  string `json:"artifact_sha256"`
	ExpiresAt int64  `json:"expires_at"`
}

type JarvisWithdrawal struct {
	Track       string `json:"track"`
	Sequence    int64  `json:"sequence"`
	ManifestSHA string `json:"manifest_sha256"`
	Reason      string `json:"reason"`
}

type JarvisSigner struct {
	Track      string    `json:"track"`
	KeyID      string    `json:"key_id"`
	PublicKey  []byte    `json:"public_key"`
	Purpose    string    `json:"purpose"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
}

type JarvisCatalogEntry struct {
	JarvisManifest
	ManifestSHA   string     `json:"manifest_sha256"`
	RegisteredBy  string     `json:"registered_by"`
	RegisteredAt  time.Time  `json:"registered_at"`
	WithdrawnBy   string     `json:"withdrawn_by,omitempty"`
	WithdrawnAt   *time.Time `json:"withdrawn_at,omitempty"`
	Raw           []byte     `json:"-"`
	Signature     []byte     `json:"-"`
	Withdrawal    []byte     `json:"-"`
	WithdrawalSig []byte     `json:"-"`
}

func decodeJarvisSigned(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > 64<<10 || json.Unmarshal(raw, v) != nil {
		return false
	}
	canonical, err := json.Marshal(v)
	return err == nil && bytes.Equal(raw, canonical)
}

func verifyJarvisSignature(key, raw, sig []byte, domain string) bool {
	return len(key) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(key, append([]byte(domain), raw...), sig)
}

func (s *PGStore) PutJarvisSigner(ctx context.Context, signer JarvisSigner, actor string) error {
	if !releasereview.ValidID(signer.Track) || !releasereview.ValidID(signer.KeyID) ||
		(signer.Purpose != "publisher" && signer.Purpose != "observer") ||
		len(signer.PublicKey) != ed25519.PublicKeySize || signer.ValidFrom.IsZero() || !signer.ValidUntil.After(signer.ValidFrom) {
		return ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO jarvis.catalog_tracks(track) VALUES($1) ON CONFLICT DO NOTHING`, signer.Track); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO jarvis.catalog_signers(track,key_id,public_key,purpose,valid_from,valid_until,created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, signer.Track, signer.KeyID, signer.PublicKey, signer.Purpose, signer.ValidFrom, signer.ValidUntil, actor)
	if err = requireJarvisChange(res, err); err != nil {
		return err
	}
	return tx.Commit()
}

func requireJarvisChange(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrJarvisConflict
	}
	return nil
}

const jarvisCatalogColumns = `e.track,e.sequence,e.key_id,e.file_id,e.artifact_sha,e.manifest,e.manifest_sha,e.signature,
	extract(epoch FROM e.valid_until)::bigint,e.registered_by,e.registered_at,COALESCE(e.withdrawn_by,''),e.withdrawn_at,e.withdrawal,e.withdrawal_signature`

func scanJarvisCatalog(row jarvisScanner) (JarvisCatalogEntry, error) {
	var e JarvisCatalogEntry
	err := row.Scan(&e.Track, &e.Sequence, &e.KeyID, &e.FileID, &e.Artifact, &e.Raw, &e.ManifestSHA, &e.Signature,
		&e.ExpiresAt, &e.RegisteredBy, &e.RegisteredAt, &e.WithdrawnBy, &e.WithdrawnAt, &e.Withdrawal, &e.WithdrawalSig)
	return e, err
}

func (s *PGStore) RegisterJarvisCatalog(ctx context.Context, raw, sig []byte, actor string) (JarvisCatalogEntry, error) {
	var m JarvisManifest
	if !decodeJarvisSigned(raw, &m) || !releasereview.ValidID(m.Track) || !releasereview.ValidID(m.KeyID) ||
		!releasereview.ValidSHA(m.Artifact) || m.Sequence < 1 || m.Sequence > (1<<53)-1 {
		return JarvisCatalogEntry{}, ErrJarvisInput
	}
	id, err := uuid.Parse(m.FileID)
	if err != nil || id.String() != m.FileID {
		return JarvisCatalogEntry{}, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	defer tx.Rollback()
	var key []byte
	var now, from, until time.Time
	var highSequence int64
	err = tx.QueryRowContext(ctx, `SELECT k.public_key,k.valid_from,k.valid_until,t.high_sequence,clock_timestamp()
		FROM jarvis.catalog_tracks t JOIN jarvis.catalog_signers k USING(track)
		WHERE t.track=$1 AND k.key_id=$2 AND k.purpose='publisher' FOR UPDATE OF t`, m.Track, m.KeyID).Scan(&key, &from, &until, &highSequence, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return JarvisCatalogEntry{}, ErrJarvisConflict
	}
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	exp := time.Unix(m.ExpiresAt, 0)
	if m.Sequence <= highSequence || now.Before(from) || !now.Before(exp) || exp.After(until) ||
		!verifyJarvisSignature(key, raw, sig, JarvisManifestDomain) {
		return JarvisCatalogEntry{}, ErrJarvisConflict
	}
	var artifact string
	if err = tx.QueryRowContext(ctx, `SELECT sha256 FROM delivery.files WHERE file_id=$1 FOR SHARE`, m.FileID).Scan(&artifact); err != nil {
		return JarvisCatalogEntry{}, err
	}
	if m.Artifact != artifact {
		return JarvisCatalogEntry{}, ErrJarvisConflict
	}
	e, err := scanJarvisCatalog(tx.QueryRowContext(ctx, `INSERT INTO jarvis.catalog_entries AS e
		(track,sequence,key_id,file_id,artifact_sha,manifest,manifest_sha,signature,valid_until,registered_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+jarvisCatalogColumns,
		m.Track, m.Sequence, m.KeyID, m.FileID, m.Artifact, raw, jarvisDigest(raw), sig, exp, actor))
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE jarvis.catalog_tracks SET high_sequence=$2 WHERE track=$1`, m.Track, m.Sequence); err != nil {
		return JarvisCatalogEntry{}, err
	}
	return e, tx.Commit()
}

func (s *PGStore) WithdrawJarvisCatalog(ctx context.Context, track string, sequence int64, raw, sig []byte, actor string) (JarvisCatalogEntry, error) {
	var withdrawal JarvisWithdrawal
	if !decodeJarvisSigned(raw, &withdrawal) || withdrawal.Track != track || withdrawal.Sequence != sequence ||
		len(withdrawal.Reason) == 0 || len(withdrawal.Reason) > 4096 || !releasereview.ValidSHA(withdrawal.ManifestSHA) {
		return JarvisCatalogEntry{}, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	defer tx.Rollback()
	var key []byte
	var digest string
	var withdrawn bool
	err = tx.QueryRowContext(ctx, `SELECT k.public_key,e.manifest_sha,e.withdrawn_at IS NOT NULL
		FROM jarvis.catalog_entries e JOIN jarvis.catalog_signers k USING(track,key_id)
		WHERE e.track=$1 AND e.sequence=$2 FOR UPDATE OF e`, track, sequence).Scan(&key, &digest, &withdrawn)
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	if withdrawn || digest != withdrawal.ManifestSHA || !verifyJarvisSignature(key, raw, sig, JarvisWithdrawalDomain) {
		return JarvisCatalogEntry{}, ErrJarvisConflict
	}
	e, err := scanJarvisCatalog(tx.QueryRowContext(ctx, `UPDATE jarvis.catalog_entries AS e
		SET withdrawal=$3,withdrawal_signature=$4,withdrawn_at=CURRENT_TIMESTAMP,withdrawn_by=$5
		WHERE track=$1 AND sequence=$2 RETURNING `+jarvisCatalogColumns, track, sequence, raw, sig, actor))
	if err != nil {
		return JarvisCatalogEntry{}, err
	}
	return e, tx.Commit()
}

func (s *PGStore) GetJarvisCatalog(ctx context.Context, track string, sequence int64) (JarvisCatalogEntry, error) {
	return scanJarvisCatalog(s.db.QueryRowContext(ctx, `SELECT `+jarvisCatalogColumns+` FROM jarvis.catalog_entries e WHERE track=$1 AND sequence=$2`, track, sequence))
}

func (s *PGStore) ListJarvisCatalog(ctx context.Context, track string, offset int) ([]JarvisCatalogEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisCatalogColumns+` FROM jarvis.catalog_entries e
		WHERE ($1='' OR track=$1) ORDER BY registered_at DESC,track,sequence DESC LIMIT 100 OFFSET $2`, track, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisCatalogEntry{}
	for rows.Next() {
		entry, err := scanJarvisCatalog(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

type JarvisCatalogTrack struct {
	Track        string `json:"track"`
	HighSequence int64  `json:"high_sequence"`
}

func (s *PGStore) ListJarvisTracks(ctx context.Context, offset int) ([]JarvisCatalogTrack, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT track,high_sequence FROM jarvis.catalog_tracks
		ORDER BY track LIMIT 100 OFFSET $1`, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisCatalogTrack{}
	for rows.Next() {
		var row JarvisCatalogTrack
		if err := rows.Scan(&row.Track, &row.HighSequence); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// The directory exposes signer metadata; public key bytes are used by the verifier.
type JarvisSignerMetadata struct {
	Track      string    `json:"track"`
	KeyID      string    `json:"key_id"`
	Purpose    string    `json:"purpose"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
}

func (s *PGStore) ListJarvisSigners(ctx context.Context, track string, offset int) ([]JarvisSignerMetadata, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT track,key_id,purpose,valid_from,valid_until
		FROM jarvis.catalog_signers WHERE ($1='' OR track=$1) ORDER BY track,key_id LIMIT 100 OFFSET $2`, track, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisSignerMetadata{}
	for rows.Next() {
		var row JarvisSignerMetadata
		if err := rows.Scan(&row.Track, &row.KeyID, &row.Purpose, &row.ValidFrom, &row.ValidUntil); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
