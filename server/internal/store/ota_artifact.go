package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
)

const otaManifestDomain = "deviceops.ota.manifest.v1\x00"

type otaManifest struct {
	Arch           string   `json:"arch"`
	ArtifactID     string   `json:"artifact_id"`
	Category       string   `json:"category"`
	Environment    string   `json:"environment"`
	Format         string   `json:"format"`
	HardwareRev    string   `json:"hardware_revision"`
	Model          string   `json:"model"`
	Platform       string   `json:"platform"`
	ProfileID      string   `json:"profile_id"`
	ProfileRev     int64    `json:"profile_revision"`
	RecoveryPolicy string   `json:"recovery_policy"`
	ReleaseSeq     int64    `json:"release_sequence"`
	SchemaVersion  int64    `json:"schema_version"`
	ScopeKey       string   `json:"scope_key"`
	ScopeMode      string   `json:"scope_mode"`
	ScopeValue     string   `json:"scope_value"`
	SHA            string   `json:"sha256"`
	SigningKeyID   string   `json:"signing_key_id"`
	Size           int64    `json:"size_bytes"`
	SourceVersions []string `json:"source_versions"`
	TargetVersion  string   `json:"target_version"`
	ValidFrom      int64    `json:"valid_from_ms"`
	ValidUntil     int64    `json:"valid_until_ms"`
}

const otaProfileColumns = `p.profile_id::text,p.revision,p.platform,p.arch,p.model_code,p.hw_revision,p.adapter_code,
	p.native_recovery,p.required_free_bytes,p.min_release_seq,p.requires_external_power,p.requires_reboot,p.policy_digest`

func otaProfileScan(out *OTAProfile, digest *[]byte) []any {
	return []any{&out.ID, &out.Revision, &out.Platform, &out.Arch, &out.ModelCode, &out.HWRevision, &out.AdapterCode,
		&out.NativeRecovery, &out.RequiredFreeBytes, &out.MinReleaseSeq, &out.RequiresExternalPower, &out.RequiresReboot, digest}
}

func otaTrust(ctx context.Context, tx *sql.Tx, env, keyID, profileID string, profileRev int64, locking bool) (OTATrust, error) {
	out := OTATrust{Environment: env, KeyID: keyID}
	if env != OTAEnvironmentFixture || !otaText(keyID, 128) || !canonicalAccountUUID(profileID) || profileRev <= 0 || profileRev > math.MaxUint32 {
		return out, ErrOTAUnavailable
	}
	var revoked sql.NullTime
	var now time.Time
	var digest []byte
	query := `SELECT s.public_key,s.valid_from,s.valid_until,s.revoked_at,clock_timestamp(),` + otaProfileColumns +
		` FROM delivery.terminal_ota_signers s CROSS JOIN delivery.terminal_ota_profiles p
		WHERE s.environment=$1 AND s.key_id=$2 AND p.profile_id=$3 AND p.revision=$4`
	if locking {
		query += " FOR SHARE OF s,p"
	}
	cols := []any{&out.PublicKey, &out.ValidFrom, &out.ValidUntil, &revoked, &now}
	err := tx.QueryRowContext(ctx, query, env, keyID, profileID, profileRev).Scan(append(cols, otaProfileScan(&out.Profile, &digest)...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrOTAUnavailable
	}
	if err != nil {
		return out, err
	}
	if revoked.Valid || now.Before(out.ValidFrom) || !now.Before(out.ValidUntil) || len(out.PublicKey) != ed25519.PublicKeySize {
		return out, ErrOTAUnavailable
	}
	return out, otaCopySHA(digest, &out.Profile.PolicyDigest)
}

func (s *PGStore) ReadOTATrust(ctx context.Context, env, keyID, profileID string, profileRev int64) (OTATrust, error) {
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTATrust, error) {
		return otaTrust(ctx, tx, env, keyID, profileID, profileRev, false)
	})
}

func otaFilePartitionValid(ctx context.Context, tx *sql.Tx, mode, key, value string) (bool, error) {
	switch mode {
	case FileGlobalShared:
		return key == "" && value == "", nil
	case FileRestricted:
		if !otaText(key, 64) || !otaText(value, 128) {
			return false, nil
		}
		var valid bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM fleet.label_keys k WHERE k.key=$1 AND k.kind='dimension'
			AND (NOT k.controlled OR EXISTS(SELECT FROM fleet.label_values v WHERE v.key=k.key AND v.value=$2)))`, key, value).Scan(&valid)
		return valid, err
	default:
		return false, nil
	}
}

func otaPublishAuthority(ctx context.Context, tx *sql.Tx, actor otaActor, mode, key, value string, size int64) error {
	if _, err := otaAuthority(ctx, tx, actor, otaActionPublish, nil); err != nil {
		return err
	}
	if size < 1 || size > otaFixtureMaxBytes {
		return ErrOTAInvalid
	}
	valid, err := otaFilePartitionValid(ctx, tx, mode, key, value)
	if err != nil {
		return err
	}
	if !valid {
		return ErrOTAInvalid
	}

	return nil
}

func otaCheckPublishQuota(ctx context.Context, tx *sql.Tx, mode, key, value string) error {
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM delivery.terminal_ota_artifacts a JOIN delivery.files f ON f.file_id=a.file_id
		WHERE a.environment='fixture' AND f.scope_mode=$1 AND f.scope_key=$2 AND f.scope_value=$3`,
		mode, key, value).Scan(&count); err != nil {
		return err
	}
	if count >= otaMaxFixtures {
		return ErrOTAConflict
	}
	return nil
}

type OTAPublishPreflight struct {
	ScopeMode, ScopeKey, ScopeValue, IdempotencyKey string
	SizeBytes                                       int64
	ManifestSHA256, BlobSHA256                      [32]byte
}

func otaArtifactPublishDigest(manifest, blob [32]byte) ([32]byte, error) {
	return otaDigest(struct{ ManifestSHA, BlobSHA [32]byte }{manifest, blob})
}

func (s *PGStore) AuthorizeOTAPublish(ctx context.Context, actorID string, in OTAPublishPreflight) error {
	if !canonicalAccountUUID(in.IdempotencyKey) {
		return ErrOTAInvalid
	}
	_, err := otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (struct{}, error) {
		var out struct{}
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return out, err
		}
		if err := otaPublishAuthority(ctx, tx, actor, in.ScopeMode, in.ScopeKey, in.ScopeValue, in.SizeBytes); err != nil {
			return out, err
		}
		err = otaCheckPublishQuota(ctx, tx, in.ScopeMode, in.ScopeKey, in.ScopeValue)
		if !errors.Is(err, ErrOTAConflict) {
			return out, err
		}
		// A full partition admits a replay candidate. The handler still verifies
		// the signature and blob, and the write transaction resolves the replay.
		digest, err := otaArtifactPublishDigest(in.ManifestSHA256, in.BlobSHA256)
		if err != nil {
			return out, err
		}
		var known []byte
		err = tx.QueryRowContext(ctx, `SELECT body_sha256 FROM delivery.terminal_ota_idempotency
			WHERE actor_id=$1 AND action=$2 AND idem_key=$3`, actor.id, otaActionPublish, in.IdempotencyKey).Scan(&known)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(known, digest[:]) {
			return out, ErrOTAConflict
		}
		return out, err
	})
	return err
}

func otaVerifyManifest(a OTAArtifact, f File, trust OTATrust, now time.Time) (otaManifest, error) {
	var m otaManifest
	if len(a.Manifest) < 1 || len(a.Manifest) > 65536 || len(a.Signature) != ed25519.SignatureSize ||
		json.Unmarshal(a.Manifest, &m) != nil || !ed25519.Verify(trust.PublicKey, append([]byte(otaManifestDomain), a.Manifest...), a.Signature) {
		return m, ErrOTAUnavailable
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, a.Manifest) ||
		m.SchemaVersion != 1 || m.ValidFrom <= 0 || m.ValidUntil <= m.ValidFrom ||
		now.UnixMilli() < m.ValidFrom || now.UnixMilli() >= m.ValidUntil ||
		m.Environment != trust.Environment || m.SigningKeyID != trust.KeyID ||
		m.ArtifactID != a.ID || m.ProfileID != trust.Profile.ID || m.ProfileRev != trust.Profile.Revision ||
		m.Arch != trust.Profile.Arch || m.Platform != trust.Profile.Platform || m.Model != trust.Profile.ModelCode ||
		m.HardwareRev != trust.Profile.HWRevision || m.RecoveryPolicy != trust.Profile.NativeRecovery ||
		m.ReleaseSeq != a.ReleaseSequence || m.ReleaseSeq < trust.Profile.MinReleaseSeq ||
		(m.Category != "os" && m.Category != "firmware") || m.Category != a.Category ||
		m.Size != a.SizeBytes || m.Size != f.FileSize || m.Size > otaFixtureMaxBytes ||
		m.ScopeMode != f.CatalogMode() || m.ScopeKey != f.ScopeKey || m.ScopeValue != f.ScopeValue ||
		m.TargetVersion != a.TargetVersion || m.TargetVersion != f.ArtifactVersion ||
		m.Platform != f.Platform || !slices.Equal(f.TargetModels, []string{m.Model}) ||
		m.SHA != f.SHA256 || m.SHA != hex.EncodeToString(a.BlobSHA256[:]) ||
		m.Format != "deviceops_fixture_v1" || !otaText(m.TargetVersion, 128) || len(m.SourceVersions) == 0 || len(m.SourceVersions) > 20 ||
		!slices.IsSorted(m.SourceVersions) || a.ManifestSHA256 != sha256.Sum256(a.Manifest) {
		return m, ErrOTAInvalid
	}
	for i, src := range m.SourceVersions {
		if !otaText(src, 128) || src == m.TargetVersion || i != 0 && src == m.SourceVersions[i-1] {
			return m, ErrOTAInvalid
		}
	}
	return m, nil
}

func (s *PGStore) PublishOTAArtifact(ctx context.Context, actorID string, in OTAArtifactPublish) (OTAArtifact, error) {
	f, artifact := in.File, in.Artifact
	if f.FileID != artifact.ID || f.FileType != "system" || f.Purpose != FilePurposeOTAFirmware ||
		f.SetupOnly || !canonicalAccountUUID(f.FileID) || !canonicalAccountUUID(artifact.ObjectID) ||
		f.StoragePath != "ota:"+artifact.ObjectID || f.StorageMode != "local" ||
		f.HTTPURL != "" || f.InternalURL != "" || f.TorrentPath != "" || f.InfoHash != "" || f.ExpiresAt != nil ||
		artifact.VerifierRevision < 1 || artifact.Environment != OTAEnvironmentFixture {
		return OTAArtifact{}, ErrOTAInvalid
	}
	digest, err := otaArtifactPublishDigest(artifact.ManifestSHA256, artifact.BlobSHA256)
	if err != nil {
		return OTAArtifact{}, err
	}
	return otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTAArtifact, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAArtifact{}, err
		}
		if err := otaPublishAuthority(ctx, tx, actor, f.CatalogMode(), f.ScopeKey, f.ScopeValue, f.FileSize); err != nil {
			return OTAArtifact{}, err
		}
		if out, replay, err := otaReplay[OTAArtifact](ctx, tx, actor.id, otaActionPublish, in.IdempotencyKey, digest); replay || err != nil {
			return out, err
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"terminal_ota_artifact_partition:"+f.CatalogMode()+":"+f.ScopeKey+":"+f.ScopeValue); err != nil {
			return OTAArtifact{}, err
		}
		if err := otaCheckPublishQuota(ctx, tx, f.CatalogMode(), f.ScopeKey, f.ScopeValue); err != nil {
			return OTAArtifact{}, err
		}
		trust, err := otaTrust(ctx, tx, artifact.Environment, artifact.KeyID, artifact.Profile.ID, artifact.Profile.Revision, true)
		if err != nil {
			return OTAArtifact{}, err
		}
		rt, err := otaNow(ctx, tx)
		if err != nil {
			return OTAArtifact{}, err
		}
		if _, err := otaVerifyManifest(artifact, f, trust, rt); err != nil {
			return OTAArtifact{}, err
		}
		f.OwnerUserID, f.CreatedBy = actor.id, actor.id
		if err := insertCatalogFile(ctx, tx, &f); err != nil {
			return OTAArtifact{}, otaErrConflict(err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_artifacts
			(file_id,environment,key_id,profile_id,profile_revision,manifest,manifest_sha256,signature,blob_sha256,
			 size_bytes,object_id,category,release_seq,target_version,verifier_revision,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			artifact.ID, artifact.Environment, artifact.KeyID, trust.Profile.ID, trust.Profile.Revision,
			artifact.Manifest, artifact.ManifestSHA256[:], artifact.Signature, artifact.BlobSHA256[:],
			artifact.SizeBytes, artifact.ObjectID, artifact.Category, artifact.ReleaseSequence, artifact.TargetVersion,
			artifact.VerifierRevision, rt)
		if err != nil {
			return OTAArtifact{}, otaErrConflict(err)
		}
		artifact.Profile, artifact.CreatedAt, artifact.RowVersion, artifact.TrustState = trust.Profile, rt, 1, "verified"
		artifact.CanUse = true
		artifact.CanRevoke = otaCan(ctx, tx, actor, otaActionRevoke, nil)
		if err := otaAudit(ctx, tx, actor.id, "", "", otaActionPublish, "", "verified", "TRUST_VERIFIED"); err != nil {
			return OTAArtifact{}, err
		}
		public := otaSafeArtifact(artifact)
		return public, otaRemember(ctx, tx, actor.id, otaActionPublish, in.IdempotencyKey, artifact.ID, digest, 201, public)
	})
}

func otaSafeArtifact(a OTAArtifact) OTAArtifact {
	a.Manifest, a.Signature, a.ObjectID = nil, nil, ""
	return a
}

const otaArtifactColumns = `a.file_id::text,a.environment,a.key_id,a.object_id::text,a.target_version,a.category,
	a.manifest,a.signature,a.manifest_sha256,a.blob_sha256,a.size_bytes,a.release_seq,a.verifier_revision,a.row_version,a.created_at,a.revoked_at`

func otaLoadArtifact(ctx context.Context, tx *sql.Tx, id string, locking bool) (OTAArtifact, File, error) {
	var out OTAArtifact
	var file File
	if !canonicalAccountUUID(id) {
		return out, file, ErrOTANotFound
	}
	var manifestSHA, blobSHA, policySHA []byte
	query := `SELECT ` + otaArtifactColumns + `,` + otaProfileColumns + ` FROM delivery.terminal_ota_artifacts a
		JOIN delivery.terminal_ota_profiles p ON p.profile_id=a.profile_id AND p.revision=a.profile_revision WHERE a.file_id=$1`
	if locking {
		query += " FOR UPDATE OF a"
	}
	fields := []any{&out.ID, &out.Environment, &out.KeyID, &out.ObjectID, &out.TargetVersion, &out.Category,
		&out.Manifest, &out.Signature, &manifestSHA, &blobSHA, &out.SizeBytes, &out.ReleaseSequence, &out.VerifierRevision,
		&out.RowVersion, &out.CreatedAt, &out.RevokedAt}
	err := tx.QueryRowContext(ctx, query, id).Scan(append(fields, otaProfileScan(&out.Profile, &policySHA)...)...)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, file, err
	}
	query = `SELECT ` + fileColumns + ` FROM delivery.files WHERE file_id=$1 AND purpose=$2`
	if locking {
		query += " FOR UPDATE"
	}
	f, fileErr := scanFile(tx.QueryRowContext(ctx, query, id, FilePurposeOTAFirmware))
	if fileErr != nil {
		return out, file, otaErrNotFound(fileErr)
	}
	file = *f
	if errors.Is(err, sql.ErrNoRows) {
		return OTAArtifact{ID: id, TargetVersion: file.ArtifactVersion, CreatedAt: file.CreatedAt.UTC(),
			SizeBytes: file.FileSize, TrustState: "legacy_unverified"}, file, nil
	}
	if err := otaCopySHA(manifestSHA, &out.ManifestSHA256); err != nil {
		return out, file, err
	}
	if err := otaCopySHA(blobSHA, &out.BlobSHA256); err != nil {
		return out, file, err
	}
	if err := otaCopySHA(policySHA, &out.Profile.PolicyDigest); err != nil {
		return out, file, err
	}
	out.CreatedAt = out.CreatedAt.UTC()
	out.TrustState = "verified"
	if out.RevokedAt != nil {
		t := out.RevokedAt.UTC()
		out.RevokedAt, out.TrustState = &t, "revoked"
	}
	return out, file, nil
}

func otaFileACL(ctx context.Context, tx *sql.Tx, actor otaActor, action string, file File) error {
	scope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.id, action)
	if err != nil {
		return err
	}
	if !FileCatalogScopeForRBAC(scope).Allows(file) {
		return ErrOTANotFound
	}
	if file.CatalogMode() == FileRestricted {
		valid, err := otaFilePartitionValid(ctx, tx, file.CatalogMode(), file.ScopeKey, file.ScopeValue)
		if err != nil {
			return err
		}
		if !valid {
			return ErrOTANotFound
		}
	}
	return nil
}

func otaArtifactProjection(ctx context.Context, tx *sql.Tx, actor otaActor, id string) (OTAArtifact, error) {
	artifact, file, err := otaLoadArtifact(ctx, tx, id, false)
	if err != nil {
		return artifact, err
	}
	if err = otaFileACL(ctx, tx, actor, otaActionRead, file); err != nil {
		return OTAArtifact{}, err
	}
	if artifact.TrustState == "verified" {
		now, err := otaNow(ctx, tx)
		if err != nil {
			return OTAArtifact{}, err
		}
		if _, err = otaValidateArtifactTrust(ctx, tx, artifact, file, now, false); err == nil {
			artifact.CanUse, err = otaCapability(ctx, tx, actor, otaActionPreview)
			if err != nil {
				return OTAArtifact{}, err
			}
		} else if errors.Is(err, ErrOTAUnavailable) || errors.Is(err, ErrOTAInvalid) {
			artifact.TrustState = "trust_unavailable"
		} else {
			return OTAArtifact{}, err
		}
		artifact.CanRevoke = otaCan(ctx, tx, actor, otaActionRevoke, nil)
	}
	return otaSafeArtifact(artifact), nil
}

func (s *PGStore) ReadOTAArtifact(ctx context.Context, actorID, id string) (OTAArtifact, error) {
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTAArtifact, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAArtifact{}, err
		}
		out, err := otaArtifactProjection(ctx, tx, actor, id)
		if err != nil {
			return out, err
		}
		err = otaRequireCapability(ctx, tx, actor, otaActionRead)
		return out, err
	})
}

func (s *PGStore) ListOTAArtifacts(ctx context.Context, actorID string, limit int, after string) ([]OTAArtifact, error) {
	if limit < 1 || limit > 101 || after != "" && !canonicalAccountUUID(after) {
		return nil, ErrOTAInvalid
	}
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) ([]OTAArtifact, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return nil, err
		}
		if err := otaRequireCapability(ctx, tx, actor, otaActionRead); err != nil {
			return nil, err
		}
		if after != "" {
			if _, err := otaArtifactProjection(ctx, tx, actor, after); err != nil {
				return nil, err
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT file_id::text FROM delivery.files WHERE purpose=$1 AND
			(NULLIF($2,'')::uuid IS NULL OR (created_at,file_id)<(SELECT created_at,file_id FROM delivery.files WHERE file_id=NULLIF($2,'')::uuid))
			ORDER BY created_at DESC,file_id DESC`, FilePurposeOTAFirmware, after)
		if err != nil {
			return nil, err
		}
		ids, err := otaReadIDs(rows)
		if err != nil {
			return nil, err
		}
		out := []OTAArtifact{}
		for _, id := range ids {
			a, err := otaArtifactProjection(ctx, tx, actor, id)
			if errors.Is(err, ErrOTANotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, a)
			if len(out) >= limit {
				break
			}
		}
		return out, nil
	})
}

func (s *PGStore) RevokeOTAArtifact(ctx context.Context, actorID, id string, expected int64, reason, idemKey string) (OTAArtifact, error) {
	if expected < 1 || reason != "TRUST_REVOKED" || !canonicalAccountUUID(idemKey) {
		return OTAArtifact{}, ErrOTAInvalid
	}
	return otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTAArtifact, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAArtifact{}, err
		}
		a, f, err := otaLoadArtifact(ctx, tx, id, true)
		if err != nil {
			return a, err
		}
		if err = otaFileACL(ctx, tx, actor, otaActionRevoke, f); err != nil {
			return a, err
		}
		if _, err = otaAuthority(ctx, tx, actor, otaActionRevoke, nil); err != nil {
			return a, err
		}
		digest, _ := otaDigest([]any{id, expected, reason})
		if out, replay, err := otaReplay[OTAArtifact](ctx, tx, actorID, otaActionRevoke, idemKey, digest); replay || err != nil {
			return out, err
		}
		if a.RowVersion != expected || a.RevokedAt != nil {
			return OTAArtifact{}, ErrOTAConflict
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return a, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_artifacts SET revoked_at=$2,row_version=row_version+1 WHERE file_id=$1`, id, now); err != nil {
			return a, err
		}
		if err := otaAudit(ctx, tx, actorID, "", "", otaActionRevoke, "verified", "revoked", reason); err != nil {
			return a, err
		}
		a.RevokedAt, a.TrustState, a.RowVersion = &now, "revoked", a.RowVersion+1
		out := otaSafeArtifact(a)
		return out, otaRemember(ctx, tx, actorID, otaActionRevoke, idemKey, id, digest, 200, out)
	})
}

func otaReadIDs(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func IsOTAObjectID(raw string) bool {
	_, err := uuid.Parse(raw)
	return err == nil && canonicalAccountUUID(raw)
}
