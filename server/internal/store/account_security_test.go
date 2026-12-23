package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMockAccountSecuritySessionIsolationAndRotation(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	for _, u := range []User{
		{ID: "alice", Username: "alice", PasswordHash: "account-old", Role: "viewer"},
		{ID: "bob", Username: "bob", PasswordHash: "other-old", Role: "viewer"},
		{ID: "service", Username: "service", PasswordHash: "service", Role: "viewer", PrincipalKind: PrincipalService, ServiceTarget: "/dashboard"},
	} {
		if err := s.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	exp := time.Now().Add(time.Hour)
	for _, in := range []struct {
		digest, owner, kind, summary, prefix, verified string
	}{
		{"dashboard-digest", "alice", AuthSessionBrowser, "Firefox / Linux", "192.0.2.0/24", "account-old"},
		{"cli-digest", "alice", AuthSessionCLI, "CLI", "2001:db8:7::/48", "account-old"},
		{"another-dashboard", "alice", AuthSessionBrowser, "Browser", "", "account-old"},
		{"other-account-digest", "bob", AuthSessionBrowser, "Chrome / Windows", "", "other-old"},
	} {
		err := s.CreateHumanLoginToken(ctx, AuthToken{
			TokenHash: in.digest, UserID: in.owner, SessionKind: in.kind, ClientSummary: in.summary,
			ClientIPPrefix: in.prefix, ExpiresAt: exp,
		}, in.verified)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, in := range []AuthToken{
		{TokenHash: "share-digest", UserID: "alice", ShareScope: &ShareScope{}, ExpiresAt: exp},
		{TokenHash: "service-digest", UserID: "service", ExpiresAt: exp},
		{TokenHash: "legacy-digest", UserID: "alice", ExpiresAt: exp},
		{TokenHash: "expired-digest", UserID: "alice", ExpiresAt: time.Now().Add(-time.Hour)},
	} {
		if err := s.CreateToken(in); err != nil {
			t.Fatal(err)
		}
	}
	// Explicit old-writer row compatibility: no public ID, so revocation must
	// delete it rather than create an illegal tracked/soft-revoked shape.
	s.tokens = append(s.tokens, AuthToken{TokenHash: "late-baseline-digest", UserID: "alice", ExpiresAt: exp})

	page, err := s.ListOwnSessions(ctx, "dashboard-digest", 1, 10)
	if err != nil || page.Total != 4 || len(page.Sessions) != 4 || !page.Sessions[0].Current ||
		page.Sessions[0].SessionID != page.CurrentSessionID || *page.Sessions[0].ClientIPPrefix != "192.0.2.0/24" {
		t.Fatalf("unexpected self projection: %+v (%v)", page, err)
	}
	out, err := json.Marshal(page)
	if err != nil || strings.Contains(string(out), "dashboard-digest") || strings.Contains(string(out), "account-old") {
		t.Fatalf("invalid public serialization (%v)", err)
	}
	offPage, err := s.ListOwnSessions(ctx, "dashboard-digest", 2, 10)
	if err != nil || len(offPage.Sessions) != 0 || offPage.Sessions == nil || offPage.CurrentSessionID != page.CurrentSessionID || offPage.Total != page.Total {
		t.Fatalf("unexpected empty page: %+v (%v)", offPage, err)
	}
	for _, notBrowser := range []string{"cli-digest", "share-digest", "service-digest", "expired-digest", "missing"} {
		if _, err := s.ListOwnSessions(ctx, notBrowser, 1, 10); !errors.Is(err, ErrAuthTokenNotFound) || !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("accepted non-browser or changed missing-token error: %v", err)
		}
	}
	bob, err := s.ListOwnSessions(ctx, "other-account-digest", 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeOwnSession(ctx, "dashboard-digest", bob.CurrentSessionID, ""); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("cross-user existence leak: %v", err)
	}
	if err := s.RevokeOwnSession(ctx, "dashboard-digest", page.CurrentSessionID, ""); !errors.Is(err, ErrCurrentSession) {
		t.Fatalf("allowed current session to be remotely revoked: %v", err)
	}
	cli := slices.IndexFunc(page.Sessions, func(s AccountSession) bool { return s.Kind == AuthSessionCLI })
	if cli < 0 {
		t.Fatal("CLI session missing")
	}
	if err := s.RevokeOwnSession(ctx, "dashboard-digest", page.Sessions[cli].SessionID, "private-data"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeOwnSession(ctx, "dashboard-digest", page.Sessions[cli].SessionID, ""); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("replayed revoke: %v", err)
	}
	snapshot, err := s.ReservePasswordChange(ctx, "dashboard-digest")
	if err != nil {
		t.Fatal(err)
	}
	replacement := AuthToken{TokenHash: "replacement-digest", UserID: "alice", SessionKind: AuthSessionBrowser, ExpiresAt: exp}
	if n, err := s.ChangeOwnPassword(ctx, "dashboard-digest", snapshot, "account-new", replacement, ""); err != nil || n != 3 {
		t.Fatalf("rotation failed: %d, %v", n, err)
	}
	for _, digest := range []string{"dashboard-digest", "another-dashboard", "legacy-digest", "cli-digest", "late-baseline-digest"} {
		if _, err := s.GetUserByToken(digest); !errors.Is(err, ErrAuthTokenNotFound) {
			t.Fatalf("old token accepted after rotation: %v", err)
		}
		if i := s.accountTokenIndex(digest); i >= 0 {
			nowRevoked := s.tokens[i]
			if nowRevoked.revokedAt == nil || nowRevoked.ExpiresAt.After(*nowRevoked.revokedAt) {
				t.Fatal("revoked row remains valid to a baseline reader")
			}
		}
	}
	for _, digest := range []string{"share-digest", "service-digest", "other-account-digest", "replacement-digest"} {
		if _, err := s.GetUserByToken(digest); err != nil {
			t.Fatalf("unrelated or replacement token did not survive: %v", err)
		}
	}
	stale := replacement
	stale.TokenHash = "stale-login-digest"
	if err := s.CreateHumanLoginToken(ctx, stale, "account-old"); !errors.Is(err, ErrPasswordStateChanged) {
		t.Fatalf("stale login issuance accepted: %v", err)
	}
	newPage, err := s.ListOwnSessions(ctx, replacement.TokenHash, 1, 10)
	if err != nil || newPage.Total != 1 || newPage.CurrentSessionID == page.CurrentSessionID || !newPage.Sessions[0].Current {
		t.Fatalf("replacement is not the current session: %+v (%v)", newPage, err)
	}
	if len(s.securityAudit) != 2 || s.securityAudit[0].requestID != "" || s.securityAudit[1].revokedCount == nil || *s.securityAudit[1].revokedCount != 3 {
		t.Fatal("invalid non-secret audit projection")
	}
}

func TestMockAccountSecurityRateReservationAndTouch(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.CreateUser(User{ID: "owner", Username: "owner", PasswordHash: "hash", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	for _, digest := range []string{"first", "second"} {
		if err := s.CreateHumanLoginToken(ctx, AuthToken{
			TokenHash: digest, UserID: "owner", SessionKind: AuthSessionBrowser, ExpiresAt: exp,
		}, "hash"); err != nil {
			t.Fatal(err)
		}
	}
	i := s.accountTokenIndex("first")
	inactive := time.Now().Add(-6 * time.Minute)
	s.tokens[i].lastSeenAt = &inactive
	if err := s.TouchAccountSession(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	firstTouch := *s.tokens[i].lastSeenAt
	if err := s.TouchAccountSession(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	if !firstTouch.After(inactive) || !s.tokens[i].lastSeenAt.Equal(firstTouch) || !s.tokens[i].ExpiresAt.Equal(exp) {
		t.Fatal("touch did not move past the 5-minute gate once without extending expiry")
	}
	u, err := s.GetUserByToken("first")
	if err != nil || u.SessionLastSeenAt == nil || !u.SessionLastSeenAt.Equal(firstTouch) {
		t.Fatal("middleware snapshot excludes updated time")
	}
	for n := 0; n < passwordAttemptLimit; n++ {
		digest := []string{"first", "second"}[n%2]
		snapshot, err := s.ReservePasswordChange(ctx, digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.RecordPasswordRejection(ctx, digest, snapshot, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ReservePasswordChange(ctx, "second"); err == nil {
		t.Fatal("account limit did not apply across browsers")
	} else {
		var rate *PasswordRateLimitError
		if !errors.As(err, &rate) || rate.RetryAfter <= 0 || rate.RetryAfter > 15*time.Minute {
			t.Fatalf("unexpected Retry-After: %v", err)
		}
	}
	s.passwordAttempts["owner"] = passwordAttemptWindow{started: time.Now().Add(-16 * time.Minute), count: 5}
	if _, err := s.ReservePasswordChange(ctx, "first"); err != nil || s.passwordAttempts["owner"].count != 1 {
		t.Fatalf("expired rate window not reopened: %v", err)
	}
}

func TestAccountSecurityMetadataCoarsening(t *testing.T) {
	base := AuthToken{TokenHash: "digest", UserID: "owner", SessionKind: AuthSessionBrowser, ClientSummary: "Chrome / Windows"}
	for _, prefix := range []string{"", "192.0.2.0/24", "2001:db8:1234::/48"} {
		base.ClientIPPrefix = prefix
		if err := validateHumanLoginToken(base); err != nil {
			t.Fatalf("valid prefix rejected: %v", err)
		}
	}
	for _, prefix := range []string{"192.0.2.23/24", "192.0.2.0/25", "2001:db8:1234::23/48", "2001:db8:1234::/64", "::ffff:0:0/48"} {
		base.ClientIPPrefix = prefix
		if err := validateHumanLoginToken(base); err == nil {
			t.Fatal("unmasked or unsupported prefix accepted")
		}
	}
	base.ClientIPPrefix, base.ClientSummary = "", "Chrome/123.4 full agent"
	if err := validateHumanLoginToken(base); err == nil {
		t.Fatal("full user-agent was accepted as a client summary")
	}
}
