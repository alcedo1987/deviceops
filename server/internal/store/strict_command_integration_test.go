//go:build integration

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func strictPGEnrollment(t *testing.T, st *PGStore) (string, string) {
	t.Helper()
	var cipherKey [32]byte
	if _, err := rand.Read(cipherKey[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv(enrollmentInstallerKeyEnv, hex.EncodeToString(cipherKey[:]))
	ctx := context.Background()
	id, key, nonce := testUUID(t), testUUID(t), testUUID(t)
	now := time.Now().UTC()
	if err := st.CreateInstallerKey(ctx, EnrollmentInstallerKey{
		ID: key, SecretPlaintext: "integration-fixture", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	result, err := st.EnrollDevice(ctx, EnrollmentRequest{
		DeviceID: id, InstallerKeyID: key, HardwareFingerprintHash: id, Nonce: nonce,
		Timestamp: now, InstallerKeyProof: InstallerKeyProof("integration-fixture", id, nonce, now), ShortCode: "PG-0001",
	})
	if err != nil || result.DeviceToken == "" {
		t.Fatalf("enroll integration fixture: %v", err)
	}
	return id, result.DeviceToken
}

func TestStrictCommandReceiptPGStoreIntegration(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	st := NewPGStore(db)
	ctx := context.Background()
	id, token := strictPGEnrollment(t, st)
	cmd := device.Command{
		ID: testUUID(t), CommandID: testUUID(t), DeviceID: id,
		Status: device.CommandStatusPending, CommandType: device.CommandTypeUpdateConfig,
		PayloadJSON: "{}", TimeoutSeconds: 15, IssuedAt: time.Now().UnixMilli(), CreatedBy: "test",
	}
	if err := st.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	firstID := cmd.ID
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM ops.commands WHERE id = $1", firstID); err != nil {
			t.Errorf("delete test command: %v", err)
		}
	})
	otherID, otherToken := strictPGEnrollment(t, st)
	if err := st.RecordStrictCommandReceipt(ctx, otherID, otherToken, cmd.CommandID, device.CommandStatusCompleted, "wrong device"); !errors.Is(err, ErrStrictCommandNotOwned) {
		t.Fatalf("wrong owner: %v", err)
	}
	first, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || first.Status != device.CommandStatusPending || first.ExecutedAt != nil {
		t.Fatalf("wrong owner changed row: %+v, %v", first, err)
	}
	if err := st.RecordStrictCommandReceipt(ctx, cmd.DeviceID, token, cmd.CommandID, device.CommandStatusCompleted, "early"); !errors.Is(err, ErrStrictCommandNotDispatched) {
		t.Fatalf("undispatched receipt: %v", err)
	}
	if _, err := st.ReserveStrictCommandDelivery(ctx, id, token, cmd.CommandID, cmd.PayloadJSON); err != nil {
		t.Fatal(err)
	}
	// Two independent DB transactions race to settle the same row.
	results := make(chan error, 2)
	start := make(chan struct{})
	for _, outcome := range []string{device.CommandStatusCompleted, device.CommandStatusFailed} {
		go func() {
			<-start
			results <- st.RecordStrictCommandReceipt(ctx, cmd.DeviceID, token, cmd.CommandID, outcome, outcome)
		}()
	}
	close(start)
	a, b := <-results, <-results
	if !((a == nil && errors.Is(b, ErrStrictCommandSettled)) || (b == nil && errors.Is(a, ErrStrictCommandSettled))) {
		t.Fatalf("expected one successful settlement and one conflict, got %v and %v", a, b)
	}
	first, err = st.GetCommandByUUID(cmd.CommandID)
	if err != nil || first.ExecutedAt == nil {
		t.Fatalf("read first settlement: %+v, %v", first, err)
	}
	if err := st.RecordStrictCommandReceipt(ctx, cmd.DeviceID, token, cmd.CommandID, first.Status, first.ResultMessage); err != nil {
		t.Fatalf("repeat first receipt: %v", err)
	}
	if _, err := st.ReserveStrictCommandDelivery(ctx, id, token, cmd.CommandID, cmd.PayloadJSON); !errors.Is(err, ErrStrictCommandNotDeliverable) {
		t.Fatalf("settled command was reserved again: %v", err)
	}
	got, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || got.Status != first.Status || got.ResultMessage != first.ResultMessage ||
		got.SentAt != nil || got.ExecutedAt == nil || !got.ExecutedAt.Equal(*first.ExecutedAt) || !got.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("terminal command changed: %+v, %v", got, err)
	}
	pending, err := st.GetPendingCommands(cmd.DeviceID)
	if err != nil || len(pending) != 0 {
		t.Fatalf("settled command returned to queue: %+v, %v", pending, err)
	}

	cmd.ID, cmd.CommandID = testUUID(t), testUUID(t)
	if err := st.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM ops.commands WHERE id = $1", cmd.ID); err != nil {
			t.Errorf("delete test command: %v", err)
		}
	})
	unknown, err := st.ReserveStrictCommandDelivery(ctx, id, token, cmd.CommandID, cmd.PayloadJSON)
	if err != nil || unknown.Status != device.CommandStatusEffectUnknown || unknown.SentAt != nil || unknown.ExecutedAt != nil {
		t.Fatalf("invalid reserved row: %+v, %v", unknown, err)
	}
	reopenedStore := NewPGStore(db)
	if _, err := reopenedStore.ReserveStrictCommandDelivery(ctx, id, token, cmd.CommandID, cmd.PayloadJSON); !errors.Is(err, ErrStrictCommandNotDeliverable) {
		t.Fatalf("reserved command survived only in memory: %v", err)
	}
	if err := reopenedStore.UpdateCommandStatus(cmd.ID, device.CommandStatusSent, ""); err == nil {
		t.Fatal("legacy send overwrote unknown state")
	}
	if err := reopenedStore.UpdateCommandResultByUUID(cmd.CommandID, device.CommandStatusCompleted, "unverified"); err == nil {
		t.Fatal("legacy receipt overwrote unknown state")
	}
	pending, err = reopenedStore.GetPendingCommands(id)
	if err != nil || len(pending) != 0 {
		t.Fatalf("unknown effect returned to backlog: %+v, %v", pending, err)
	}
	// A fresh command must stay pending after revocation commits.
	queued := cmd
	queued.ID, queued.CommandID = testUUID(t), testUUID(t)
	if err := st.CreateCommand(queued); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM ops.commands WHERE id = $1", queued.ID); err != nil {
			t.Errorf("delete test command: %v", err)
		}
	})
	if err := st.RevokeEnrollment(ctx, id, "test-operator", "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopenedStore.ReserveStrictCommandDelivery(ctx, id, token, queued.CommandID, queued.PayloadJSON); !errors.Is(err, ErrStrictEnrollmentInactive) {
		t.Fatalf("revoked device still eligible: %v", err)
	}
	if err := reopenedStore.RecordStrictCommandReceipt(ctx, id, token, cmd.CommandID, device.CommandStatusCompleted, "late"); !errors.Is(err, ErrStrictEnrollmentInactive) {
		t.Fatalf("revoked credential settled a reserved row: %v", err)
	}
	unsent, err := reopenedStore.GetCommandByUUID(queued.CommandID)
	if err != nil || unsent.Status != device.CommandStatusPending {
		t.Fatalf("post-revoke delivery advanced queued command: %+v, %v", unsent, err)
	}
	got, err = reopenedStore.GetCommandByUUID(cmd.CommandID)
	if err != nil || got.Status != device.CommandStatusEffectUnknown || got.ExecutedAt != nil || !got.UpdatedAt.Equal(unknown.UpdatedAt) {
		t.Fatalf("unknown effect did not remain in the ledger: %+v, %v", got, err)
	}
}
