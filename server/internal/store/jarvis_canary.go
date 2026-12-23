package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type JarvisCanarySpec struct {
	Title             string `json:"title,omitempty"`
	TaskID            string `json:"task_id"`
	BatchID           string `json:"batch_id"`
	Track             string `json:"track"`
	Sequence          int64  `json:"sequence"`
	RollbackSequence  int64  `json:"rollback_sequence"`
	ManifestSHA       string `json:"manifest_sha256"`
	RollbackSHA       string `json:"rollback_manifest_sha256"`
	MinSuccessPercent int    `json:"min_success_percent"`
	ObservationSecs   int    `json:"observation_seconds"`
}

type JarvisCanaryEvidence struct {
	Targets     int    `json:"targets"`
	Healthy     int    `json:"healthy"`
	Observer    string `json:"observer_key_id"`
	EvidenceSHA string `json:"evidence_sha256"`
}

const JarvisCanaryHealthDomain = "DeviceOps-Jarvis-Business-Canary-Health-v1\x00"

type JarvisCanaryHealth struct {
	PlanID      string   `json:"plan_id"`
	Revision    int      `json:"revision"`
	ManifestSHA string   `json:"manifest_sha256"`
	RollbackSHA string   `json:"rollback_manifest_sha256"`
	KeyID       string   `json:"key_id"`
	ObservedAt  int64    `json:"observed_at"`
	Healthy     []string `json:"healthy_device_ids"`
}

type JarvisCanary struct {
	JarvisCanarySpec
	ID          string                `json:"id"`
	TargetIDs   []string              `json:"target_ids"`
	State       string                `json:"state"`
	Revision    int                   `json:"revision"`
	CreatedAt   time.Time             `json:"created_at"`
	CreatedBy   string                `json:"created_by"`
	ObservingAt *time.Time            `json:"observing_at,omitempty"`
	ReviewedBy  string                `json:"reviewed_by,omitempty"`
	ReviewedAt  *time.Time            `json:"reviewed_at,omitempty"`
	Evidence    *JarvisCanaryEvidence `json:"evidence,omitempty"`
}

const jarvisCanaryColumns = `id,task_id,batch_id,track,sequence,rollback_sequence,manifest_sha,rollback_manifest_sha,
	min_success_percent,observation_seconds,target_ids,state,revision,created_at,created_by,observing_at,
	COALESCE(reviewed_by,''),reviewed_at,evidence,title`

func scanJarvisCanary(row jarvisScanner) (JarvisCanary, error) {
	var p JarvisCanary
	var evidence []byte
	err := row.Scan(&p.ID, &p.TaskID, &p.BatchID, &p.Track, &p.Sequence, &p.RollbackSequence, &p.ManifestSHA,
		&p.RollbackSHA, &p.MinSuccessPercent, &p.ObservationSecs, pq.Array(&p.TargetIDs), &p.State, &p.Revision,
		&p.CreatedAt, &p.CreatedBy, &p.ObservingAt, &p.ReviewedBy, &p.ReviewedAt, &evidence, &p.Title)
	if err == nil && len(evidence) > 0 {
		err = json.Unmarshal(evidence, &p.Evidence)
	}
	return p, err
}

func validateCanaryArtifact(ctx context.Context, tx *sql.Tx, track string, seq int64, digest string, current bool) (string, error) {
	var m JarvisManifest
	var fileID, fileDigest, storedDigest, keyID string
	var raw, sig, key []byte
	var usable bool
	err := tx.QueryRowContext(ctx, `SELECT e.file_id,f.sha256,e.manifest_sha,e.manifest,e.signature,e.key_id,k.public_key,
		e.withdrawn_at IS NULL AND e.valid_until > CURRENT_TIMESTAMP AND (NOT $3 OR t.high_sequence=e.sequence)
		FROM jarvis.catalog_entries e JOIN jarvis.catalog_signers k USING(track,key_id)
		JOIN jarvis.catalog_tracks t USING(track) JOIN delivery.files f USING(file_id)
		WHERE e.track=$1 AND e.sequence=$2 FOR SHARE OF t,e,f`, track, seq, current).
		Scan(&fileID, &fileDigest, &storedDigest, &raw, &sig, &keyID, &key, &usable)
	if err != nil {
		return "", err
	}
	if !usable || storedDigest != digest || jarvisDigest(raw) != digest || !decodeJarvisSigned(raw, &m) ||
		m.Track != track || m.Sequence != seq || m.FileID != fileID || m.Artifact != fileDigest || m.KeyID != keyID ||
		!verifyJarvisSignature(key, raw, sig, JarvisManifestDomain) {
		return "", ErrJarvisConflict
	}
	return fileID, nil
}

func validateCanaryBindings(ctx context.Context, tx *sql.Tx, p JarvisCanarySpec) ([]string, error) {
	fileID, err := validateCanaryArtifact(ctx, tx, p.Track, p.Sequence, p.ManifestSHA, true)
	if err != nil {
		return nil, err
	}
	rollback, err := validateCanaryArtifact(ctx, tx, p.Track, p.RollbackSequence, p.RollbackSHA, false)
	if err != nil {
		return nil, err
	}
	if fileID == rollback {
		return nil, ErrJarvisConflict
	}
	var members []string
	err = tx.QueryRowContext(ctx, `SELECT ARRAY(
		SELECT d.device_id::text FROM delivery.release_batch_devices d WHERE d.batch_id=b.batch_id
		  AND d.file_id=t.file_id ORDER BY d.device_id::text COLLATE "C" LIMIT 257)
		FROM delivery.release_batches b JOIN delivery.release_tasks t USING(task_id)
		WHERE b.batch_id=$1 AND b.task_id=$2 AND NOT b.is_seed_batch AND t.file_id=$3
		  AND NOT EXISTS(SELECT 1 FROM delivery.release_batch_devices d WHERE d.batch_id=b.batch_id AND d.file_id<>t.file_id)
		FOR SHARE OF b,t`, p.BatchID, p.TaskID, fileID).Scan(pq.Array(&members))
	if errors.Is(err, sql.ErrNoRows) || err == nil && (len(members) == 0 || len(members) > 256) {
		return nil, ErrJarvisConflict
	}
	return members, err
}

func (s *PGStore) CreateJarvisCanary(ctx context.Context, spec JarvisCanarySpec, actor string) (JarvisCanary, error) {
	spec.Title = strings.TrimSpace(spec.Title)
	if !utf8.ValidString(spec.Title) || len(spec.Title) > 256 || strings.ContainsRune(spec.Title, 0) ||
		spec.Sequence <= spec.RollbackSequence || spec.RollbackSequence < 1 ||
		spec.MinSuccessPercent < 1 || spec.MinSuccessPercent > 100 || spec.ObservationSecs < 60 || spec.ObservationSecs > 604800 {
		return JarvisCanary{}, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisCanary{}, err
	}
	defer tx.Rollback()
	members, err := validateCanaryBindings(ctx, tx, spec)
	if err != nil {
		return JarvisCanary{}, err
	}
	p, err := scanJarvisCanary(tx.QueryRowContext(ctx, `INSERT INTO jarvis.canary_plans
		(id,task_id,batch_id,track,sequence,rollback_sequence,manifest_sha,rollback_manifest_sha,target_ids,
		 min_success_percent,observation_seconds,created_by,title)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING `+jarvisCanaryColumns,
		uuid.NewString(), spec.TaskID, spec.BatchID, spec.Track, spec.Sequence, spec.RollbackSequence, spec.ManifestSHA,
		spec.RollbackSHA, pq.Array(members), spec.MinSuccessPercent, spec.ObservationSecs, actor, spec.Title))
	if err != nil {
		return JarvisCanary{}, err
	}
	return p, tx.Commit()
}

func (s *PGStore) AdvanceJarvisCanary(ctx context.Context, id string, revision int, next, actor string, raw, signature []byte) (JarvisCanary, error) {
	if next != "PASSED" && (len(raw) != 0 || len(signature) != 0) {
		return JarvisCanary{}, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisCanary{}, err
	}
	defer tx.Rollback()
	p, err := scanJarvisCanary(tx.QueryRowContext(ctx, `SELECT `+jarvisCanaryColumns+` FROM jarvis.canary_plans WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return JarvisCanary{}, err
	}
	if p.Revision != revision || p.State != "DRAFT" && p.State != "OBSERVING" ||
		next != "REJECTED" && !(p.State == "DRAFT" && next == "OBSERVING" || p.State == "OBSERVING" && next == "PASSED") {
		return JarvisCanary{}, ErrJarvisConflict
	}
	var evidence []byte
	if next != "REJECTED" {
		members, err := validateCanaryBindings(ctx, tx, p.JarvisCanarySpec)
		if err != nil {
			return JarvisCanary{}, err
		}
		if !slices.Equal(p.TargetIDs, members) {
			return JarvisCanary{}, ErrJarvisConflict
		}
		if next == "PASSED" {
			stats, err := canaryEvidence(ctx, tx, p, raw, signature)
			if err != nil {
				return JarvisCanary{}, err
			}
			if stats.Healthy*100 < stats.Targets*p.MinSuccessPercent {
				return JarvisCanary{}, ErrJarvisConflict
			}
			evidence, err = json.Marshal(stats)
			if err != nil {
				return JarvisCanary{}, err
			}
		}
	}
	p, err = scanJarvisCanary(tx.QueryRowContext(ctx, `UPDATE jarvis.canary_plans SET state=$2,revision=revision+1,
		observing_at=CASE WHEN $2='OBSERVING' THEN CURRENT_TIMESTAMP ELSE observing_at END,
		reviewed_by=$3,reviewed_at=CURRENT_TIMESTAMP,evidence=$4,health_original=$5,health_signature=$6
		WHERE id=$1 RETURNING `+jarvisCanaryColumns, id, next, actor, evidence, raw, signature))
	if err != nil {
		return JarvisCanary{}, err
	}
	return p, tx.Commit()
}

func canaryEvidence(ctx context.Context, tx *sql.Tx, p JarvisCanary, raw, signature []byte) (JarvisCanaryEvidence, error) {
	var health JarvisCanaryHealth
	if !decodeJarvisSigned(raw, &health) || health.PlanID != p.ID || health.Revision != p.Revision ||
		health.ManifestSHA != p.ManifestSHA || health.RollbackSHA != p.RollbackSHA ||
		!releasereview.ValidID(health.KeyID) || len(health.Healthy) == 0 || len(health.Healthy) > len(p.TargetIDs) ||
		p.ObservingAt == nil {
		return JarvisCanaryEvidence{}, ErrJarvisConflict
	}
	var key []byte
	var now, validFrom, validUntil time.Time
	err := tx.QueryRowContext(ctx, `SELECT k.public_key,k.valid_from,k.valid_until,clock_timestamp()
		FROM jarvis.catalog_signers k
		WHERE k.track=$1 AND k.key_id=$2 AND k.purpose='observer'
		  AND NOT EXISTS(SELECT 1 FROM jarvis.catalog_signers publisher
		   WHERE publisher.track=k.track AND publisher.purpose='publisher' AND publisher.public_key=k.public_key)`,
		p.Track, health.KeyID).Scan(&key, &validFrom, &validUntil, &now)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisConflict
	}
	if err != nil {
		return JarvisCanaryEvidence{}, err
	}
	observed := time.Unix(health.ObservedAt, 0)
	if observed.Before(p.ObservingAt.Add(time.Duration(p.ObservationSecs)*time.Second)) ||
		observed.Before(validFrom) || !now.Before(validUntil) || observed.After(now) || now.Sub(observed) > 10*time.Minute ||
		!verifyJarvisSignature(key, raw, signature, JarvisCanaryHealthDomain) {
		return JarvisCanaryEvidence{}, ErrJarvisConflict
	}
	var candidates []string
	err = tx.QueryRowContext(ctx, `SELECT ARRAY(
		SELECT d.id::text FROM delivery.release_batch_devices b JOIN fleet.devices d ON b.device_id=d.id
		 WHERE b.batch_id=$1 AND b.status IN ('installed','succeeded') AND b.installed_at >= $2
		   AND b.installed_at <= $3 AND d.id=ANY($4)
		   AND d.status='online' AND EXISTS (
		     SELECT 1 FROM telemetry.device_telemetry_samples s WHERE s.device_id=d.id AND s.source='agent_report'
		       AND s.received_at >= b.installed_at AND s.received_at BETWEEN $3::timestamptz-interval '10 minutes' AND $3
		   ) AND NOT EXISTS (
		     SELECT 1 FROM telemetry.fault_logs l WHERE l.device_id=d.id AND l.timestamp >= $2
		       AND NOT l.resolved AND l.severity IN ('high','critical')
		   ))`, p.BatchID, p.ObservingAt, observed, pq.Array(p.TargetIDs)).Scan(pq.Array(&candidates))
	if err != nil {
		return JarvisCanaryEvidence{}, err
	}
	seen := make(map[string]bool, len(health.Healthy))
	for _, id := range health.Healthy {
		if seen[id] || !slices.Contains(candidates, id) {
			return JarvisCanaryEvidence{}, ErrJarvisConflict
		}
		seen[id] = true
	}
	return JarvisCanaryEvidence{Targets: len(p.TargetIDs), Healthy: len(seen), Observer: health.KeyID, EvidenceSHA: jarvisDigest(raw)}, nil
}

func (s *PGStore) GetJarvisCanaryEvidence(ctx context.Context, id string) (raw, signature []byte, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT health_original,health_signature FROM jarvis.canary_plans
		WHERE id=$1 AND state='PASSED'`, id).Scan(&raw, &signature)
	return
}

func (s *PGStore) GetJarvisCanary(ctx context.Context, id string) (JarvisCanary, error) {
	return scanJarvisCanary(s.db.QueryRowContext(ctx, `SELECT `+jarvisCanaryColumns+` FROM jarvis.canary_plans WHERE id=$1`, id))
}

func (s *PGStore) ListJarvisCanaries(ctx context.Context, global bool, ids []string, task string, offset int) ([]JarvisCanary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisCanaryColumns+` FROM jarvis.canary_plans
		WHERE ($3='' OR task_id::text=$3) AND ($1 OR target_ids <@ $2::text[] AND NOT EXISTS(
			SELECT 1 FROM delivery.release_batches b JOIN delivery.release_batch_devices d USING(batch_id)
			WHERE b.task_id=canary_plans.task_id AND NOT d.device_id=ANY($2)))
		ORDER BY created_at DESC,id DESC LIMIT 100 OFFSET $4`, global, pq.Array(ids), task, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisCanary{}
	for rows.Next() {
		p, err := scanJarvisCanary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
