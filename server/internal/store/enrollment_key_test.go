package store

import (
	"context"
	"testing"
	"time"
)

func TestInstallerKeyLifecycleCreateRotateRevokeAudit(t *testing.T) {
	ctx := context.Background()
	st := NewMockStore()

	old := EnrollmentInstallerKey{
		ID:              "ik_old",
		SecretPlaintext: "old-secret",
		LabelKey:        "region",
		LabelValue:      "华东",
		BatchLabel:      "batch-a",
		MaxEnrollments:  2,
		ExpiresAt:       time.Now().Add(time.Hour),
		CreatedBy:       "tester",
	}
	if err := st.CreateInstallerKey(ctx, old); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	keys, err := st.ListInstallerKeys(ctx, EnrollmentInstallerKeyFilter{ID: "ik_old"})
	if err != nil {
		t.Fatalf("ListInstallerKeys: %v", err)
	}
	if len(keys) != 1 || keys[0].SecretHash == "" || keys[0].SecretHash == "old-secret" {
		t.Fatalf("created key missing hashed secret: %+v", keys)
	}
	if keys[0].SecretCipher != nil {
		t.Fatalf("mock store 不应生成 secret_cipher: %+v", keys[0].SecretCipher)
	}

	newKey := EnrollmentInstallerKey{
		ID:              "ik_new",
		SecretPlaintext: "new-secret",
		RequireApproval: true,
		MaxEnrollments:  1,
		ExpiresAt:       time.Now().Add(2 * time.Hour),
		CreatedBy:       "tester",
	}
	if err := st.RotateInstallerKey(ctx, "ik_old", newKey, "tester", "rollover"); err != nil {
		t.Fatalf("RotateInstallerKey: %v", err)
	}
	keys, err = st.ListInstallerKeys(ctx, EnrollmentInstallerKeyFilter{})
	if err != nil {
		t.Fatalf("ListInstallerKeys after rotate: %v", err)
	}
	seen := map[string]EnrollmentInstallerKey{}
	for _, key := range keys {
		seen[key.ID] = key
	}
	if !seen["ik_old"].Revoked {
		t.Fatalf("old key 未吊销: %+v", seen["ik_old"])
	}
	if !seen["ik_new"].RequireApproval || seen["ik_new"].SecretHash == "" {
		t.Fatalf("new key 未创建完整: %+v", seen["ik_new"])
	}

	if err := st.RevokeInstallerKey(ctx, "ik_new", "tester", "cleanup"); err != nil {
		t.Fatalf("RevokeInstallerKey: %v", err)
	}
	events, err := st.ListInstallerKeyEvents(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListInstallerKeyEvents: %v", err)
	}
	actions := map[string]bool{}
	for _, ev := range events {
		actions[ev.Action] = true
	}
	for _, want := range []string{"create", "rotate_old", "rotate_new", "revoke"} {
		if !actions[want] {
			t.Fatalf("missing audit action %s in %+v", want, events)
		}
	}
}
