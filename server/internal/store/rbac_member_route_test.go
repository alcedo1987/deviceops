package store

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRBACMemberRouteCanonicalIdentity(t *testing.T) {
	for _, raw := range []string{"user-admin", "plain.A_B:C-22", ".", "..", "user-中文 空格/%\\~ ", "user/alpha", "one%2Ftwo", "~legacy", strings.Repeat("𠮷", 50)} {
		t.Run(raw, func(t *testing.T) {
			alias, ok := RBACMemberRouteID(raw)
			if !ok || alias == "" || strings.ContainsAny(alias, ` /%\=`) {
				t.Fatalf("canonical path missing or unexpectedly escaped: %q", alias)
			}
			resolved, ok := ParseRBACMemberRouteID(alias)
			if !ok || resolved != raw {
				t.Fatalf("route representation did not preserve the exact ID: %q => %q", alias, resolved)
			}
		})
	}
	for _, raw := range []string{"", "user-\x00", "user-\n", "user-\u0085", "broken\xff", strings.Repeat("中", 51)} {
		if alias, ok := RBACMemberRouteID(raw); ok || alias != "" {
			t.Fatalf("invalid raw ID accepted: %q", raw)
		}
	}
	if alias, _ := RBACMemberRouteID("user-admin"); alias != "user-admin" {
		t.Fatalf("ordinary member route changed: %q", alias)
	}
	if alias, _ := RBACMemberRouteID("一 /"); alias != "~5LiAIC8" {
		t.Fatalf("base64url UTF-8 vector differs: %q", alias)
	}
}

func TestRBACMemberRouteRejectsAlternateAliases(t *testing.T) {
	alias, _ := RBACMemberRouteID("一 /")
	for _, segment := range []string{
		"~" + base64.RawURLEncoding.EncodeToString([]byte("user-admin")), // ordinary ASCII is its only representation
		alias + "=", alias + "\n", "~" + alias[2:] + " ", "~", "~_w", "~5LiAIC9", // invalid UTF-8 and noncanonical trailing bits
		"user-中文", "one%2Ftwo", "one/two", ".", "..", strings.Repeat("x", 51),
	} {
		if raw, ok := ParseRBACMemberRouteID(segment); ok || raw != "" {
			t.Fatalf("noncanonical path representation accepted: %q => %q", segment, raw)
		}
	}
}
