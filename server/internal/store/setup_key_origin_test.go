package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	setupOriginTestKey       = "setup-origin-test"
	setupOriginTestDevice    = "setup-origin-test-device"
	setupOriginPendingDevice = "setup-origin-test-pending"
	setupOriginTestLink      = "setup-origin-test-link"
	setupOriginTestLinkToken = "fixture-setup-origin-test-link"
	setupOriginTestFile      = "d137eb3e-02e8-4275-b2e1-bafdca712f56"
)

func TestSetupKeyOriginMock(t *testing.T) {
	s := NewMockStore()
	s.installerKeys[setupOriginTestKey] = EnrollmentInstallerKey{
		ID: setupOriginTestKey, KeyOrigin: InstallerKeyOriginSetupSession, Revoked: true,
	}
	s.installerEvents = append(s.installerEvents, EnrollmentInstallerKeyEvent{KeyID: setupOriginTestKey})
	for _, deviceID := range []string{setupOriginTestDevice, setupOriginPendingDevice} {
		status := EnrollmentStatusPending
		if deviceID == setupOriginTestDevice {
			status = EnrollmentStatusActive
		}
		s.enrollments[deviceID] = EnrollmentRecord{
			DeviceID: deviceID, InstallerKeyID: setupOriginTestKey, Status: status,
			HardwareFingerprintHash: "fixture-fingerprint", DeviceToken: mustTestInstallerSecret(t),
		}
	}
	s.bootstrapLinks[HashBootstrapToken(setupOriginTestLinkToken)] = &BootstrapLink{
		ID: setupOriginTestLink, InstallerKeyID: setupOriginTestKey,
	}
	s.bootstrapEvents = append(s.bootstrapEvents, BootstrapLinkEvent{LinkID: setupOriginTestLink})
	exerciseSetupLegacyIsolation(t, s)
}

func mustTestInstallerSecret(t *testing.T) string {
	t.Helper()
	value, err := GenerateInstallerKeySecret()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func exerciseSetupLegacyIsolation(t *testing.T, s Store) {
	t.Helper()
	ctx := t.Context()
	t.Setenv(enrollmentInstallerKeyEnv, mustTestInstallerSecret(t))
	now := time.Now().UTC()
	manual := EnrollmentInstallerKey{
		ID: "setup-origin-manual-test", SecretPlaintext: mustTestInstallerSecret(t), ExpiresAt: now.Add(time.Hour),
	}
	if err := s.CreateInstallerKey(ctx, manual); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ListInstallerKeys(ctx, EnrollmentInstallerKeyFilter{}); err != nil || len(rows) != 1 ||
		rows[0].ID != manual.ID || rows[0].KeyOrigin != InstallerKeyOriginManual || rows[0].Revoked {
		t.Fatalf("broad key projection: count=%d error=%v", len(rows), err)
	}
	revoked := true
	if rows, err := s.ListInstallerKeys(ctx, EnrollmentInstallerKeyFilter{ID: setupOriginTestKey, Revoked: &revoked}); err != nil || len(rows) != 0 {
		t.Fatalf("setup key projection: count=%d error=%v", len(rows), err)
	}
	shadow := manual
	shadow.ID = setupOriginTestKey
	if err := s.CreateInstallerKey(ctx, shadow); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy overwrite: %v", err)
	}
	if err := s.RotateInstallerKey(ctx, manual.ID, shadow, "fixture", "collision"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy rotate into setup key: %v", err)
	}
	if err := s.RotateInstallerKey(ctx, setupOriginTestKey, manual, "fixture", "collision"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy rotate from setup key: %v", err)
	}
	if err := s.RevokeInstallerKey(ctx, setupOriginTestKey, "fixture", "test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy revoke of setup key: %v", err)
	}
	if rows, err := s.ListInstallerKeys(ctx, EnrollmentInstallerKeyFilter{ID: manual.ID}); err != nil ||
		len(rows) != 1 || rows[0].Revoked {
		t.Fatalf("failed rotation modified manual key: count=%d error=%v", len(rows), err)
	}
	if rows, err := s.ListInstallerKeyEvents(ctx, setupOriginTestKey, 100); err != nil || len(rows) != 0 {
		t.Fatalf("setup key event projection: count=%d error=%v", len(rows), err)
	}
	if rows, err := s.ListInstallerKeyEvents(ctx, "", 100); err != nil || len(rows) != 1 || rows[0].Action != "create" {
		t.Fatalf("phantom legacy key audit: count=%d error=%v", len(rows), err)
	}

	link := BootstrapLink{ID: "manual-link-test", InstallerKeyID: setupOriginTestKey, TokenPlaintext: mustTestInstallerSecret(t)}
	if err := s.CreateBootstrapLink(ctx, link); err == nil {
		t.Fatal("legacy bootstrap accepted a setup key")
	}
	if rows, err := s.ListBootstrapLinks(ctx, BootstrapLinkFilter{ID: setupOriginTestLink}); err != nil || len(rows) != 0 {
		t.Fatalf("legacy bootstrap key isolation: count=%d error=%v", len(rows), err)
	}
	if rows, err := s.ListBootstrapLinkEvents(ctx, setupOriginTestLink, 10); err != nil || len(rows) != 0 {
		t.Fatalf("legacy bootstrap audit isolation: count=%d error=%v", len(rows), err)
	}
	if err := s.RevokeBootstrapLink(ctx, setupOriginTestLink, "fixture", "test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy bootstrap revoke: %v", err)
	}
	if _, err := s.ConsumeBootstrapLink(ctx, HashBootstrapToken(setupOriginTestLinkToken), ""); !errors.Is(err, ErrBootstrapLinkInvalid) {
		t.Fatalf("legacy bootstrap pull: %v", err)
	}

	artifact := File{
		FileID: setupOriginTestFile, FileName: "fixture.apk", FileSize: 1, FileType: "apk",
		SHA256: HashInstallerKey("synthetic-file"), StorageMode: "local", ScopeMode: FileGlobalShared, OwnerUserID: "fixture-owner", SetupOnly: true,
		FileMetadata: FileMetadata{Purpose: FilePurposeInstallerBundle, Platform: "android", ArtifactVersion: "fixture"},
	}
	if err := s.CreateFile(&artifact); err != nil {
		t.Fatal(err)
	}
	patcher := s.(FileMetadataUpdater)
	newVersion := "different"
	if _, err := patcher.UpdateFileMetadata(ctx, FileCatalogScope{Global: true}, artifact.FileID,
		FileMetadataPatch{ArtifactVersion: &newVersion}); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("metadata PATCH can change the signed artifact version: %v", err)
	}
	if err := ValidateReleaseFileBinding(&artifact, ""); !errors.Is(err, ErrInvalidReleaseFileBinding) {
		t.Fatalf("ordinary release accepted a signed setup-only artifact: %v", err)
	}
	link.FileID, link.InstallerKeyID = artifact.FileID, manual.ID
	if err := s.CreateBootstrapLink(ctx, link); !errors.Is(err, ErrBootstrapLinkInvalid) {
		t.Fatalf("legacy bootstrap bound setup-only file: %v", err)
	}
	link.FileID = ""
	if err := s.CreateBootstrapLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	render, err := s.ConsumeBootstrapLink(ctx, HashBootstrapToken(link.TokenPlaintext), "")
	if err != nil || render.InstallerKey != manual.SecretPlaintext {
		t.Fatalf("manual legacy bootstrap did not retain behavior: %v", err)
	}

	req := EnrollmentRequest{DeviceID: setupOriginTestDevice, HardwareFingerprintHash: "fixture-fingerprint",
		InstallerKeyID: manual.ID, Nonce: "fixture-new-nonce", Timestamp: now, ShortCode: "FIXTURE", Platform: "linux"}
	req.InstallerKeyProof = InstallerKeyProof(manual.SecretPlaintext, req.DeviceID, req.Nonce, now)
	if got, err := s.EnrollDevice(ctx, req); err != nil || got.Accepted || got.DeviceToken != "" || got.Status != EnrollmentStatusRejected {
		t.Fatalf("manual Enroll retrieved setup credential: status=%s error=%v", got.Status, err)
	}
	if rows, err := s.ListEnrollments(ctx, EnrollmentFilter{DeviceID: req.DeviceID, Status: EnrollmentStatusActive}); err != nil ||
		len(rows) != 1 || rows[0].DeviceToken == "" {
		t.Fatalf("runtime active identity lookup: count=%d error=%v", len(rows), err)
	}
	if rows, err := s.ListEnrollments(ctx, EnrollmentFilter{DeviceID: req.DeviceID, ManualOnly: true}); err != nil || len(rows) != 0 {
		t.Fatalf("legacy enrollment projection: count=%d error=%v", len(rows), err)
	}
	selector := EnrollmentSelector{DeviceIDs: []string{setupOriginPendingDevice}}
	if n, err := s.ApproveEnrollments(ctx, selector, "fixture"); err != nil || n != 0 {
		t.Fatalf("legacy approval acted on setup enrollment: changed=%d error=%v", n, err)
	}
	if n, err := s.RejectEnrollments(ctx, selector, "fixture", "fixture"); err != nil || n != 0 {
		t.Fatalf("legacy reject acted on setup enrollment: changed=%d error=%v", n, err)
	}
	if err := s.RevokeEnrollment(ctx, req.DeviceID, "fixture", "fixture"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("legacy revoke acted on setup enrollment: %v", err)
	}
	tooLong := req
	tooLong.DeviceID = strings.Repeat("a", 81)
	tooLong.InstallerKeyProof = InstallerKeyProof(manual.SecretPlaintext, tooLong.DeviceID, tooLong.Nonce, now)
	if got, err := s.EnrollDevice(ctx, tooLong); err != nil || got.Status != EnrollmentStatusRejected || got.Message != "invalid device_id" {
		t.Fatalf("legacy Enroll device_id limit: status=%s error=%v", got.Status, err)
	}
	req.DeviceID = "setup-origin-new-manual"
	req.InstallerKeyProof = InstallerKeyProof(manual.SecretPlaintext, req.DeviceID, req.Nonce, now)
	if got, err := s.EnrollDevice(ctx, req); err != nil || !got.Accepted || got.DeviceToken == "" {
		t.Fatalf("manual enrollment failed: status=%s error=%v", got.Status, err)
	}
}
