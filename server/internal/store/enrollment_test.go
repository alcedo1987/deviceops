package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEnrollDeviceAutoActiveIdempotentAndReplay(t *testing.T) {
	s := NewMockStore()
	ctx := context.Background()
	secret := "install-secret"
	if err := s.CreateInstallerKey(ctx, EnrollmentInstallerKey{
		ID:              "batch-auto",
		SecretPlaintext: secret,
		LabelKey:        "site",
		LabelValue:      "hospital-a",
		BatchLabel:      "batch-a",
		MaxEnrollments:  2,
		ExpiresAt:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	req := testEnrollmentRequest("enroll-dev-1", "fp-1", "batch-auto", secret, "nonce-1")
	got, err := s.EnrollDevice(ctx, req)
	if err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if got.Status != EnrollmentStatusActive || !got.Accepted || got.DeviceToken == "" {
		t.Fatalf("EnrollDevice = %+v, want active with token", got)
	}
	device, err := s.GetDevice("enroll-dev-1")
	if err != nil || device.Token != got.DeviceToken {
		t.Fatalf("GetDevice token = %q err=%v, want issued token", device.Token, err)
	}
	if device.Firmware != "" || device.AgentVersion != req.AgentVersion || device.Platform != req.Platform || device.OSArch != req.OSArch {
		t.Fatalf("enrollment version separation failed: %+v", device)
	}

	req.Nonce = "nonce-2"
	req.InstallerKeyProof = InstallerKeyProof(secret, req.DeviceID, req.Nonce, req.Timestamp)
	again, err := s.EnrollDevice(ctx, req)
	if err != nil {
		t.Fatalf("EnrollDevice idempotent: %v", err)
	}
	if again.DeviceToken != got.DeviceToken {
		t.Fatalf("idempotent token = %q, want %q", again.DeviceToken, got.DeviceToken)
	}
	forged := req
	forged.Nonce = "nonce-forged"
	forged.InstallerKeyProof = InstallerKeyProof("wrong-secret", forged.DeviceID, forged.Nonce, forged.Timestamp)
	bad, err := s.EnrollDevice(ctx, forged)
	if err != nil {
		t.Fatalf("forged idempotent proof err: %v", err)
	}
	if bad.Status != EnrollmentStatusRejected {
		t.Fatalf("forged idempotent proof = %+v, want rejected", bad)
	}
	if _, err := s.EnrollDevice(ctx, req); !errors.Is(err, ErrEnrollmentReplay) {
		t.Fatalf("replay err = %v, want ErrEnrollmentReplay", err)
	}
}

func TestEnrollDevicePendingApproveRejectRevokeAndLimit(t *testing.T) {
	s := NewMockStore()
	ctx := context.Background()
	secret := "manual-secret"
	if err := s.CreateInstallerKey(ctx, EnrollmentInstallerKey{
		ID:              "batch-manual",
		SecretPlaintext: secret,
		BatchLabel:      "batch-manual",
		RequireApproval: true,
		MaxEnrollments:  1,
		ExpiresAt:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	got, err := s.EnrollDevice(ctx, testEnrollmentRequest("pending-dev-1", "fp-p1", "batch-manual", secret, "nonce-p1"))
	if err != nil {
		t.Fatalf("EnrollDevice pending: %v", err)
	}
	if got.Status != EnrollmentStatusPending || got.DeviceToken != "" {
		t.Fatalf("pending result = %+v", got)
	}
	n, err := s.ApproveEnrollments(ctx, EnrollmentSelector{InstallerKeyID: "batch-manual"}, "op")
	if err != nil || n != 1 {
		t.Fatalf("ApproveEnrollments n=%d err=%v, want 1 nil", n, err)
	}
	active, _ := s.ListEnrollments(ctx, EnrollmentFilter{DeviceID: "pending-dev-1"})
	if len(active) != 1 || active[0].Status != EnrollmentStatusActive || active[0].DeviceToken == "" {
		t.Fatalf("active enrollment = %+v", active)
	}
	if err := s.RevokeEnrollment(ctx, "pending-dev-1", "op", "retired"); err != nil {
		t.Fatalf("RevokeEnrollment: %v", err)
	}
	revoked, _ := s.ListEnrollments(ctx, EnrollmentFilter{DeviceID: "pending-dev-1"})
	if revoked[0].Status != EnrollmentStatusRevoked || revoked[0].DeviceToken != "" {
		t.Fatalf("revoked enrollment = %+v", revoked[0])
	}
	over, err := s.EnrollDevice(ctx, testEnrollmentRequest("pending-dev-2", "fp-p2", "batch-manual", secret, "nonce-p2"))
	if err != nil {
		t.Fatalf("EnrollDevice over limit: %v", err)
	}
	if over.Status != EnrollmentStatusRejected {
		t.Fatalf("over limit = %+v, want rejected", over)
	}
}

func TestEnrollDeviceRejectsInvalidKeyAndFingerprintMismatch(t *testing.T) {
	s := NewMockStore()
	ctx := context.Background()
	if err := s.CreateInstallerKey(ctx, EnrollmentInstallerKey{
		ID:              "batch-fp",
		SecretPlaintext: "good",
		ExpiresAt:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	bad, err := s.EnrollDevice(ctx, testEnrollmentRequest("fp-dev-1", "fp-a", "batch-fp", "bad", "nonce-bad"))
	if err != nil {
		t.Fatalf("bad key err: %v", err)
	}
	if bad.Status != EnrollmentStatusRejected {
		t.Fatalf("bad key = %+v, want rejected", bad)
	}
	if _, err := s.EnrollDevice(ctx, testEnrollmentRequest("fp-dev-1", "fp-a", "batch-fp", "good", "nonce-a")); err != nil {
		t.Fatalf("first enroll: %v", err)
	}
	mismatch, err := s.EnrollDevice(ctx, testEnrollmentRequest("fp-dev-1", "fp-b", "batch-fp", "good", "nonce-b"))
	if err != nil {
		t.Fatalf("mismatch err: %v", err)
	}
	if mismatch.Status != EnrollmentStatusRejected {
		t.Fatalf("mismatch = %+v, want rejected", mismatch)
	}
}

func TestEnrollDeviceRejectsExpiredInstallerKey(t *testing.T) {
	s := NewMockStore()
	ctx := context.Background()
	if err := s.CreateInstallerKey(ctx, EnrollmentInstallerKey{
		ID:              "batch-expired",
		SecretPlaintext: "expired",
		ExpiresAt:       time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	got, err := s.EnrollDevice(ctx, testEnrollmentRequest("expired-dev-1", "fp-expired", "batch-expired", "expired", "nonce-expired"))
	if err != nil {
		t.Fatalf("EnrollDevice expired: %v", err)
	}
	if got.Status != EnrollmentStatusRejected {
		t.Fatalf("expired key = %+v, want rejected", got)
	}
}

func testEnrollmentRequest(deviceID, fp, keyID, secret, nonce string) EnrollmentRequest {
	ts := time.Now()
	return EnrollmentRequest{
		DeviceID:                deviceID,
		HardwareFingerprintHash: fp,
		InstallerKeyID:          keyID,
		InstallerKeyProof:       InstallerKeyProof(secret, deviceID, nonce, ts),
		Nonce:                   nonce,
		Timestamp:               ts,
		ShortCode:               "ABCD-1234",
		Hostname:                "host-" + deviceID,
		Platform:                "linux",
		OSArch:                  "amd64",
		AgentVersion:            "test",
	}
}
