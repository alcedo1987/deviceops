package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

type otaTargetSnapshot struct {
	DeviceID     string
	EnrollmentID int64
	ApprovedAt   time.Time
	TokenSHA     [32]byte
	ProfileID    string
	ProfileRev   int64
	BindingSHA   [32]byte
	BootRef      [32]byte
}

type otaFixtureDevice struct {
	tokenSHA, boot, cert            [32]byte
	enrollmentID                    int64
	approvedAt, observedAt          time.Time
	version                         string
	free                            int64
	external, idle, online, capable bool
}

func otaReadFixtureDevice(ctx context.Context, tx *sql.Tx, deviceID string, profile OTAProfile) (otaFixtureDevice, error) {
	var out otaFixtureDevice
	var token, boot, cert []byte
	err := tx.QueryRowContext(ctx, `SELECT f.enrollment_token_sha256,f.boot_ref,f.certificate_sha256,f.enrollment_id,
		f.enrollment_approved_at,f.observed_at,f.installed_version,f.free_bytes,f.externally_powered,f.is_idle,
		d.status='online',COALESCE((d.capabilities->'supportedFeatures') ? 'ota_v1',false)
		FROM delivery.terminal_ota_fixture_devices f JOIN fleet.devices d ON d.id=f.device_id WHERE f.device_id=$1
		AND f.profile_id=$2 AND f.profile_revision=$3 AND d.platform=$4 AND d.os_arch=$5`,
		deviceID, profile.ID, profile.Revision, profile.Platform, profile.Arch).
		Scan(&token, &boot, &cert, &out.enrollmentID, &out.approvedAt, &out.observedAt, &out.version,
			&out.free, &out.external, &out.idle, &out.online, &out.capable)
	if err != nil {
		return out, err
	}
	for _, pair := range []struct {
		value []byte
		out   *[32]byte
	}{{token, &out.tokenSHA}, {boot, &out.boot}, {cert, &out.cert}} {
		if err = otaCopySHA(pair.value, pair.out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func otaWindowInput(in OTAJobInput) (OTAJobInput, error) {
	if !canonicalAccountUUID(in.ArtifactID) || len(in.DeviceIDs) < 1 || len(in.DeviceIDs) > 25 ||
		in.BatchSize < 1 || in.BatchSize > 5 || !otaText(in.IANATimeZone, 80) || in.IANATimeZone == "Local" ||
		in.WindowStart.IsZero() || !in.WindowEnd.After(in.WindowStart) || in.WindowEnd.Sub(in.WindowStart) > 24*time.Hour ||
		in.WindowStart.Nanosecond()%int(time.Millisecond) != 0 || in.WindowEnd.Nanosecond()%int(time.Millisecond) != 0 {
		return in, ErrOTAInvalid
	}
	zone, err := time.LoadLocation(in.IANATimeZone)
	if err != nil {
		return in, ErrOTAInvalid
	}
	for _, stamp := range []time.Time{in.WindowStart, in.WindowEnd} {
		_, supplied := stamp.Zone()
		_, actual := stamp.In(zone).Zone()
		if supplied != actual {
			return in, ErrOTAInvalid
		}
	}
	in.DeviceIDs = slices.Clone(in.DeviceIDs)
	slices.Sort(in.DeviceIDs)
	if len(slices.Compact(slices.Clone(in.DeviceIDs))) != len(in.DeviceIDs) {
		return in, ErrOTAInvalid
	}
	for _, id := range in.DeviceIDs {
		if !moleValidDeviceID(id) {
			return in, ErrOTAInvalid
		}
	}
	in.WindowStart, in.WindowEnd = in.WindowStart.UTC(), in.WindowEnd.UTC()
	return in, nil
}

func otaValidateArtifactTrust(ctx context.Context, tx *sql.Tx, artifact OTAArtifact, file File, now time.Time, locking bool) (otaManifest, error) {
	if artifact.TrustState != "verified" || artifact.Environment != OTAEnvironmentFixture {
		return otaManifest{}, ErrOTAUnavailable
	}
	trust, err := otaTrust(ctx, tx, artifact.Environment, artifact.KeyID, artifact.Profile.ID, artifact.Profile.Revision, locking)
	if err != nil {
		return otaManifest{}, err
	}
	return otaVerifyManifest(artifact, file, trust, now)
}

func otaPreflight(ctx context.Context, tx *sql.Tx, artifact OTAArtifact, manifest otaManifest, file File, deviceID string, now time.Time) (otaTargetSnapshot, string, error) {
	var out otaTargetSnapshot
	if file.CatalogMode() == FileRestricted {
		rows, err := readRBACDeviceTargets(ctx, tx, []string{deviceID})
		if err != nil {
			return out, "", err
		}
		if len(rows) != 1 || rows[0].labels[file.ScopeKey] != file.ScopeValue {
			return out, "ARTIFACT_SCOPE_MISMATCH", nil
		}
	}
	fixture, err := otaReadFixtureDevice(ctx, tx, deviceID, artifact.Profile)
	if errors.Is(err, sql.ErrNoRows) {
		return out, "UNSUPPORTED", nil
	}
	if err != nil {
		return out, "", err
	}
	if !fixture.online || !fixture.capable {
		return out, "OFFLINE_OR_UNSUPPORTED", nil
	}
	enrollment, err := moleReadEnrollment(ctx, tx, deviceID, false)
	if err != nil {
		return out, "", otaErrNotFound(err)
	}
	if !enrollment.valid || enrollment.id != fixture.enrollmentID || !enrollment.approved.Equal(fixture.approvedAt) ||
		enrollment.digest != fixture.tokenSHA {
		return out, "ENROLLMENT_CHANGED", nil
	}
	if fixture.free < artifact.Profile.RequiredFreeBytes || !fixture.idle ||
		(artifact.Profile.RequiresExternalPower && !fixture.external) || fixture.observedAt.Before(now.Add(-5*time.Minute)) ||
		fixture.observedAt.After(now.Add(2*time.Second)) {
		return out, "PREFLIGHT_UNAVAILABLE", nil
	}
	if !slices.Contains(manifest.SourceVersions, fixture.version) {
		return out, "SOURCE_VERSION_MISMATCH", nil
	}
	var last int64
	err = tx.QueryRowContext(ctx, `SELECT coalesce(max(a.release_seq),0)
		FROM delivery.terminal_ota_attempts x JOIN delivery.terminal_ota_jobs j ON j.job_id=x.job_id
		JOIN delivery.terminal_ota_artifacts a ON a.file_id=j.file_id
		WHERE x.device_id=$1 AND x.status='VERIFIED' AND a.category=$2`, deviceID, artifact.Category).Scan(&last)
	if err != nil {
		return out, "", err
	}
	if artifact.ReleaseSequence <= last {
		return out, "RELEASE_SEQUENCE_REJECTED", nil
	}
	out = otaTargetSnapshot{DeviceID: deviceID, EnrollmentID: enrollment.id, ApprovedAt: enrollment.approved.UTC(),
		TokenSHA: enrollment.digest, ProfileID: artifact.Profile.ID, ProfileRev: artifact.Profile.Revision, BootRef: fixture.boot}
	out.BindingSHA, err = otaDigest(struct {
		DeviceID     string
		EnrollmentID int64
		ApprovedAt   time.Time
		ProfileID    string
		ProfileRev   int64
		PolicySHA    [32]byte
	}{out.DeviceID, out.EnrollmentID, out.ApprovedAt, out.ProfileID, out.ProfileRev, artifact.Profile.PolicyDigest})
	return out, "", err
}

func otaJobPreview(ctx context.Context, tx *sql.Tx, actor otaActor, in OTAJobInput, lock bool) (OTAJobPreview, []otaTargetSnapshot, error) {
	action := otaActionPreview
	if lock {
		action = otaActionCreate
	}
	return otaJobPreviewForAction(ctx, tx, actor, in, action, lock)
}

func otaJobPreviewForAction(ctx context.Context, tx *sql.Tx, actor otaActor, in OTAJobInput, action string, lock bool) (OTAJobPreview, []otaTargetSnapshot, error) {
	out := OTAJobPreview{ArtifactID: in.ArtifactID, WindowStart: in.WindowStart, WindowEnd: in.WindowEnd,
		IANATimeZone: in.IANATimeZone, BatchSize: in.BatchSize, Targets: []OTATarget{}, Excluded: []OTAExcludedTarget{}}
	now, err := otaNow(ctx, tx)
	if err != nil {
		return out, nil, err
	}
	if !in.WindowEnd.After(now) || in.WindowStart.After(now.Add(30*24*time.Hour)) {
		return out, nil, ErrOTAConflict
	}
	a, file, err := otaLoadArtifact(ctx, tx, in.ArtifactID, lock)
	if err != nil {
		return out, nil, err
	}
	if err := otaFileACL(ctx, tx, actor, action, file); err != nil {
		return out, nil, err
	}
	manifest, err := otaValidateArtifactTrust(ctx, tx, a, file, now, lock)
	if err != nil {
		return out, nil, err
	}
	var kept []otaTargetSnapshot
	for _, id := range in.DeviceIDs {
		probe, exclude, err := otaPreflight(ctx, tx, a, manifest, file, id, now)
		if err != nil {
			return out, nil, err
		}
		if exclude != "" {
			out.Excluded = append(out.Excluded, OTAExcludedTarget{id, exclude})
			continue
		}
		kept = append(kept, probe)
		out.Targets = append(out.Targets, OTATarget{DeviceID: id, Platform: a.Profile.Platform,
			Status: "APPROVED_FOR_STAGE", Order: len(kept), IsCanary: len(kept) == 1, RecoveryPolicy: a.Profile.NativeRecovery})
	}
	bindings := make([][32]byte, 0, len(kept))
	for _, item := range kept {
		bindings = append(bindings, item.BindingSHA)
	}
	out.FrozenTargetDigest, err = otaDigest(bindings)
	if err != nil {
		return out, nil, err
	}
	out.PreviewDigest, err = otaDigest(struct {
		Job               OTAJobInput
		Artifact, Targets [32]byte
		Excluded          []OTAExcludedTarget
	}{in, a.ManifestSHA256, out.FrozenTargetDigest, out.Excluded})
	return out, kept, err
}

func (s *PGStore) PreviewOTAJob(ctx context.Context, actorID string, in OTAJobInput) (OTAJobPreview, error) {
	in, err := otaWindowInput(in)
	if err != nil {
		return OTAJobPreview{}, err
	}
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTAJobPreview, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAJobPreview{}, err
		}
		if _, err := otaAuthority(ctx, tx, actor, otaActionPreview, in.DeviceIDs); err != nil {
			return OTAJobPreview{}, err
		}
		out, _, err := otaJobPreview(ctx, tx, actor, in, false)
		return out, err
	})
}

// The old signature has no unified operation proof and cannot schedule STAGE.
func (s *PGStore) CreateOTAJob(context.Context, string, OTAJobInput, [32]byte, string) (OTAJob, error) {
	return OTAJob{}, ErrOperationDenied
}

func otaTargetIDs(targets []OTATarget) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.DeviceID)
	}
	return out
}

func otaLoadJob(ctx context.Context, tx *sql.Tx, id string, lock bool) (OTAJob, string, error) {
	var j OTAJob
	var creator string
	var digest []byte
	if !canonicalAccountUUID(id) {
		return j, "", ErrOTANotFound
	}
	query := `SELECT job_id::text,file_id::text,created_by,created_at,row_version,window_rev,
		window_start,window_end,iana_zone,target_set_digest,batch_size,status FROM delivery.terminal_ota_jobs WHERE job_id=$1`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&j.ID, &j.ArtifactID, &creator, &j.CreatedAt, &j.RowVersion, &j.WindowRevision,
		&j.WindowStart, &j.WindowEnd, &j.IANATimeZone, &digest, &j.BatchSize, &j.Status)
	if err != nil {
		return j, "", otaErrNotFound(err)
	}
	j.WindowStart, j.WindowEnd, j.CreatedAt = j.WindowStart.UTC(), j.WindowEnd.UTC(), j.CreatedAt.UTC()
	return j, creator, otaCopySHA(digest, &j.TargetSetDigest)
}

func otaLoadJobTargets(ctx context.Context, tx *sql.Tx, id string, a OTAArtifact) ([]OTATarget, error) {
	rows, err := tx.QueryContext(ctx, `SELECT t.device_id,t.target_order,t.is_canary,COALESCE(x.attempt_id::text,''),
		CASE WHEN t.removed_at IS NOT NULL THEN 'REMOVED' ELSE COALESCE(x.status,'APPROVED_FOR_STAGE') END,
		COALESCE(x.observed_version,''),x.observed_at,COALESCE(x.restart_verified,false),COALESCE(x.reason_code,'')
		FROM delivery.terminal_ota_targets t LEFT JOIN LATERAL (
			SELECT attempt_id,status,observed_version,observed_at,restart_verified,reason_code FROM delivery.terminal_ota_attempts x
			WHERE x.job_id=t.job_id AND x.device_id=t.device_id ORDER BY x.row_version DESC,x.attempt_id DESC LIMIT 1) x ON true
		WHERE t.job_id=$1 ORDER BY t.target_order`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OTATarget{}
	for rows.Next() {
		t := OTATarget{Platform: a.Profile.Platform, RecoveryPolicy: a.Profile.NativeRecovery}
		if err = rows.Scan(&t.DeviceID, &t.Order, &t.IsCanary, &t.AttemptID, &t.Status, &t.ObservedVersion, &t.ObservedAt, &t.RestartVerified, &t.Reason); err != nil {
			return nil, err
		}
		if t.ObservedAt != nil {
			utc := t.ObservedAt.UTC()
			t.ObservedAt = &utc
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
