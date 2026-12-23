//go:build integration

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRBACPrincipalAndGroupingMutationsPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-W3a-fixture")
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	s := NewPGStore(db)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	version := func() int64 {
		t.Helper()
		var v int64
		if err := db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	const member = "step4a-zero-role"
	if err := s.CreateUserContext(ctx, User{ID: member, Username: member, Role: "viewer", ScopeMode: ScopeRestricted}, nil); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "new account has no implicit binding", `SELECT NOT EXISTS
		(SELECT FROM iam.rbac_bindings WHERE user_id=$1)`, member)
	before := version()
	if err := s.SetUserRBACDisabled(ctx, "user-admin", true); !errors.Is(err, ErrRBACLastAdmin) {
		t.Fatalf("protected administrator disable: %v", err)
	}
	if err := s.DeleteRBACUser(ctx, "user-admin"); !errors.Is(err, ErrRBACLastAdmin) {
		t.Fatalf("protected administrator deletion: %v", err)
	}
	if version() != before {
		t.Fatal("rejected administrator mutations advanced the version")
	}

	digest := strings.Repeat("a", 64)
	if err := s.CreateToken(AuthToken{UserID: member, TokenHash: digest, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRBACDisabled(ctx, member, true); err != nil {
		t.Fatal(err)
	}
	if version() != before+1 {
		t.Fatal("disabling a member must advance the committed authority version exactly once")
	}
	if _, err := s.GetUserByToken(digest); !errors.Is(err, ErrAuthTokenNotFound) {
		t.Fatalf("disabled account still authenticates: %v", err)
	}
	if err := s.SetUserRBACDisabled(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if version() != before+2 {
		t.Fatal("reenabling a member must advance the committed authority version exactly once")
	}
	if _, err := s.GetUserByToken(digest); !errors.Is(err, ErrAuthTokenNotFound) {
		t.Fatalf("reenable resurrected old token: %v", err)
	}

	// A single open connection catches accidental reacquisition or pool use
	// under an existing advisory lease.
	db.SetMaxOpenConns(1)
	before = version()
	var writeErr error
	if err := s.WithScopeAuthorityContext(ctx, true, func(held context.Context) {
		writeErr = s.UpsertLabelValue(held, LabelValue{Key: "region", Value: "w3a-fixture-region"})
	}); err != nil || writeErr != nil {
		t.Fatalf("grouping under existing scope lease: %v, %v", err, writeErr)
	}
	if version() != before+1 {
		t.Fatal("grouping update and authorization version did not commit together")
	}
	before = version()
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "region", Value: "w3a-fixture-region"}); err != nil || version() != before {
		t.Fatalf("grouping no-op changed effective authorization: %v", err)
	}
	if err := s.WithScopeAuthorityContext(ctx, false, func(held context.Context) {
		writeErr = s.UpsertLabelValue(held, LabelValue{Key: "region", Value: "w3a-forbidden-upgrade"})
	}); err != nil || writeErr == nil {
		t.Fatalf("shared lease write must fail without blocking: %v, %v", err, writeErr)
	}
}
