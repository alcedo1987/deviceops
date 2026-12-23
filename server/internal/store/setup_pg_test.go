//go:build integration

package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func openSetupStoreFixture(t *testing.T) (*sql.DB, *SetupStore) {
	t.Helper()
	db := openVersionedPostgresFixture(t)
	var pepper, derived [32]byte
	if _, err := rand.Read(pepper[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(derived[:]); err != nil {
		t.Fatal(err)
	}
	st, err := NewSetupStore(NewPGStore(db), SetupStoreConfig{PepperID: "synthetic", Pepper: pepper[:], SessionKey: derived[:]})
	if err != nil {
		t.Fatal(err)
	}
	return db, st
}

func setupFixtureExec(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatal(err)
	}
}

func TestSetupPersistencePG(t *testing.T) {
	db, s := openSetupStoreFixture(t)
	ctx := t.Context()
	setupFixtureExec(t, db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode) VALUES
		('global_admin','global-admin','fixture','admin','global'),
		('operator_a','operator-a','fixture','operator','restricted'),
		('operator_b','operator-b','fixture','operator','restricted'),
		('viewer_a','viewer-a','fixture','viewer','restricted');
		INSERT INTO fleet.label_keys(key,kind,controlled) VALUES ('site','dimension',true),('area','dimension',true);
		INSERT INTO fleet.label_values(key,value) VALUES ('site','A'),('site','B'),('area','initial'),('area','moved');
		INSERT INTO fleet.projects(id,display_name,dimensions) VALUES ('setup-project','Setup Fixture',ARRAY['site','area']);`)
	pathA := []LabelValue{{Key: "site", Value: "A"}, {Key: "area", Value: "initial"}}
	pathMoved := []LabelValue{{Key: "site", Value: "A"}, {Key: "area", Value: "moved"}}
	pathB := []LabelValue{{Key: "site", Value: "B"}, {Key: "area", Value: "initial"}}
	for _, p := range [][]LabelValue{pathA[:1], pathB[:1], pathA, pathMoved, pathB} {
		if _, _, err := s.pg.RegisterOrganizationPath(ctx, "setup-project", p); err != nil {
			t.Fatal(err)
		}
	}
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	role, viewerRole := uuid.NewString(), uuid.NewString()
	setupFixtureExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic setup operator'),($2,'Synthetic setup reader')`, role, viewerRole)
	setupFixtureExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES ($1,'setup.issue'),($1,'setup.approve'),($1,'setup.read'),($1,'setup.kit.upload'),($1,'device.read'),($2,'setup.read')`,
		role, viewerRole)
	setupFixtureExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES('global_admin',$1,'global')`, role)
	for _, grant := range []struct{ subject, roleID, zone string }{
		{"operator_a", role, "A"}, {"operator_b", role, "B"}, {"viewer_a", viewerRole, "A"},
	} {
		root := OrganizationNodeID("setup-project", []LabelValue{{Key: "site", Value: grant.zone}})
		setupFixtureExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
			VALUES($1,$2,'device_node','setup-project',$3,true)`, grant.subject, grant.roleID, root)
	}
	node := OrganizationNodeID("setup-project", pathA)
	nodeMoved := OrganizationNodeID("setup-project", pathMoved)
	sha := strings.Repeat("a", 64)
	apk := uuid.NewString()
	win := uuid.NewString()
	for f, p := range map[string]string{apk: "android", win: "windows"} {
		setupFixtureExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,
			scope_mode,scope_key,scope_value,owner_user_id,purpose,platform,artifact_version,setup_only)
			VALUES($1,'fixture-kit',10,'system',$2,'fixture-kit','restricted','site','A','global_admin','installer_bundle',$3,'1.0.0',true)`,
			f, sha, p)
	}
	issue := func(actor, mode, file string, max int) SetupCode {
		t.Helper()
		c, err := s.Issue(ctx, actor, SetupIssue{OrgNodeID: node, KitMode: "single", ApprovalMode: mode, FileID: file, MaxUses: max})
		if err != nil {
			t.Fatal(err)
		}
		if NormalizeSetupCode(c.Code) == "" || c.ExpiresAt.Sub(c.IssuedAt) != 15*time.Minute {
			t.Fatal("unexpected issuing defaults")
		}
		return c
	}
	redeem := func(c SetupCode, platform, ip string) SetupSession {
		t.Helper()
		v, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: c.Code, Platform: platform, PeerIP: ip})
		if err != nil {
			t.Fatal(err)
		}
		if v.Kit == nil || v.BundleSHA256 != sha || v.Stage != "pull" {
			t.Fatal("unexpected redemption projection")
		}
		return v
	}
	prepare := func(v SetupSession, h SetupHandoff) EnrollmentRequest {
		t.Helper()
		event := SetupReport{EventID: uuid.NewString(), Stage: "verify", BundleSHA256: sha}
		if _, err := s.Report(ctx, v.SessionID, h.InstallToken, event); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("accepted cross-purpose ticket: %v", err)
		}
		if _, err := s.Report(ctx, v.SessionID, h.VerifyToken, event); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Report(ctx, v.SessionID, h.VerifyToken, event); err != nil {
			t.Fatalf("identical report receipt: %v", err)
		}
		event.BundleSHA256 = strings.Repeat("b", 64)
		if _, err := s.Report(ctx, v.SessionID, h.VerifyToken, event); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("changed report receipt: %v", err)
		}
		if _, err := s.Report(ctx, v.SessionID, h.InstallToken, SetupReport{EventID: uuid.NewString(), Stage: "install"}); err != nil {
			t.Fatal(err)
		}
		id := v.Platform + "-fixture-" + v.SessionID
		now := time.Now().Truncate(time.Second)
		req := EnrollmentRequest{DeviceID: id, HardwareFingerprintHash: fmtSetupHex(setupRequestSHA(v.SessionID)),
			InstallerKeyID: h.InstallerKeyID, Nonce: uuid.NewString(), Timestamp: now, ShortCode: "CHECK-ME", Platform: v.Platform, AgentVersion: "1.0.0"}
		req.InstallerKeyProof = InstallerKeyProof(h.InstallerKey, id, req.Nonce, now)
		return req
	}
	if _, err := s.Issue(ctx, "operator_a", SetupIssue{OrgNodeID: node, KitMode: "single", ApprovalMode: "auto", FileID: apk, MaxUses: 1}); !errors.Is(err, ErrSetupForbidden) {
		t.Fatalf("restricted auto issuance: %v", err)
	}
	if _, err := s.ListKits(ctx, "operator_b", node); !errors.Is(err, ErrSetupUnavailable) {
		t.Fatalf("cross-scope catalog: %v", err)
	}
	if _, err := s.ListCodes(WithSetupCredential(ctx, strings.Repeat("a", 64)), "global_admin"); !errors.Is(err, ErrSetupForbidden) {
		t.Fatalf("unbound browser credential: %v", err)
	}
	t.Run("android-pair-scope-manual-auto-and-heartbeat", func(t *testing.T) {
		code := issue("global_admin", "auto", apk, 3)
		a := redeem(code, "android", "127.10.0.1")
		b := redeem(code, "android", "127.10.0.1")
		for _, v := range []SetupSession{a, b} {
			if v.APKToken == "" || v.PairingTicket == "" {
				t.Fatal("missing android exchange tokens")
			}
			if _, err := s.ClaimArtifact(ctx, v.SessionID, v.APKToken); err != nil {
				t.Fatal(err)
			}
		}
		input := SetupPair{SessionID: a.SessionID, Code: code.Code, APKSHA256: sha, PairingTicket: b.PairingTicket, PeerIP: "127.10.0.1"}
		if _, err := s.Pair(ctx, input); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("cross-session pair exchanged: %v", err)
		}
		input.PairingTicket = a.PairingTicket
		type result struct {
			h   SetupHandoff
			err error
		}
		results := make(chan result, 2)
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { h, err := s.Pair(ctx, input); results <- result{h, err} })
		}
		wg.Wait()
		close(results)
		var handoff SetupHandoff
		accepted := 0
		for r := range results {
			if r.err == nil {
				accepted++
				handoff = r.h
			} else if !errors.Is(r.err, ErrSetupUnavailable) {
				t.Fatal(r.err)
			}
		}
		if accepted != 1 {
			t.Fatalf("pair receipt winners: %d", accepted)
		}
		if handoff.ArtifactToken != "" || !IsSetupInstallerKey(handoff.InstallerKeyID) {
			t.Fatal("pair advertised wrong key/receipt domain")
		}
		req := prepare(a, handoff)
		resultEnroll, err := s.Enroll(ctx, req)
		if err != nil || !resultEnroll.Accepted || resultEnroll.Status != EnrollmentStatusActive || resultEnroll.DeviceToken == "" {
			t.Fatalf("auto Enroll status %q: %v", resultEnroll.Status, err)
		}
		if _, err = s.Enroll(ctx, req); !errors.Is(err, ErrEnrollmentReplay) {
			t.Fatalf("Enroll nonce replay: %v", err)
		}
		public, err := s.Status(ctx, a.SessionID, a.ReadToken, 0)
		if err != nil || public.Stage != "pending" || public.ApprovedAt == nil || public.FirstHeartbeatAt != nil || public.DeviceID != "" || public.CodeID != "" {
			t.Fatalf("auto approved session before authenticated heartbeat: stage=%q err=%v", public.Stage, err)
		}
		if err = s.pg.RecordSetupHeartbeat(ctx, req.DeviceID, strings.Repeat("0", 64), nil); !errors.Is(err, ErrSetupForbidden) {
			t.Fatalf("fake heartbeat: %v", err)
		}
		if isSetup, ok, err := s.pg.AuthorizeSetupDevice(ctx, req.DeviceID, resultEnroll.DeviceToken); err != nil || !isSetup || !ok {
			t.Fatalf("setup credential readback: %v %v %v", isSetup, ok, err)
		}
		for range 2 {
			if err = s.pg.RecordSetupHeartbeat(ctx, req.DeviceID, resultEnroll.DeviceToken, nil); err != nil {
				t.Fatal(err)
			}
		}
		public, err = s.Status(ctx, a.SessionID, a.ReadToken, 0)
		if err != nil || public.Stage != "complete" || public.FirstHeartbeatAt == nil || !public.FirstHeartbeatAt.After(*public.ApprovedAt) {
			t.Fatalf("missing authenticated first heartbeat: stage=%q err=%v", public.Stage, err)
		}
		first := 0
		for _, event := range public.Events {
			if event.Type == "first_heartbeat" {
				first++
			}
		}
		if first != 1 {
			t.Fatal("repeat heartbeat duplicated terminal event")
		}

		code = issue("operator_a", "manual", win, 1)
		w := redeem(code, "windows", "127.10.0.2")
		if _, err = s.ClaimArtifact(ctx, w.SessionID, w.HandoffToken); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatal("handoff usable as artifact")
		}
		h, err := s.Handoff(ctx, w.SessionID, w.HandoffToken)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.ClaimArtifact(ctx, w.SessionID, h.ArtifactToken); err != nil {
			t.Fatal(err)
		}
		req = prepare(w, h)
		resultEnroll, err = s.Enroll(ctx, req)
		if err != nil || resultEnroll.Accepted || resultEnroll.Status != EnrollmentStatusPending {
			t.Fatalf("manual Enroll: %v", err)
		}
		if _, err = s.Session(ctx, "operator_b", w.SessionID, 0); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("other Scope saw session: %v", err)
		}
		managed, err := s.Session(ctx, "viewer_a", w.SessionID, 0)
		if err != nil || managed.Stage != "pending" || managed.DeviceShortCode != "" {
			t.Fatalf("viewer projection: %v", err)
		}
		approval := SetupApproval{Items: []SetupApprovalItem{{SessionID: w.SessionID, ExpectedVersion: managed.Version, DeviceShortCode: req.ShortCode}},
			OverrideOrgNodeID: nodeMoved, Reason: "synthetic approval"}
		if _, err = s.Approve(ctx, "viewer_a", approval); !errors.Is(err, ErrSetupForbidden) {
			t.Fatalf("viewer approved: %v", err)
		}
		if n, err := s.Approve(ctx, "operator_a", approval); err != nil || n != 1 {
			t.Fatalf("manual correction: %d %v", n, err)
		}
		page, err := s.ListSessions(ctx, "operator_a", SetupSessionFilter{Stage: "active", OrgNodeID: nodeMoved})
		if err != nil || page.Total != 1 || len(page.Sessions) != 1 || page.Sessions[0].OrgNodeID != nodeMoved || page.Sessions[0].ApprovedAt == nil {
			t.Fatalf("scoped corrected pagination: count=%d %v", page.Total, err)
		}
	})

	t.Run("quota-and-lockout-across-connections", func(t *testing.T) {
		code := issue("global_admin", "manual", apk, 1)
		var wg sync.WaitGroup
		result := make(chan error, 4)
		for i := range 4 {
			wg.Go(func() {
				_, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: code.Code, Platform: "android",
					PeerIP: fmt.Sprintf("127.20.0.%d", i+1)})
				result <- err
			})
		}
		wg.Wait()
		close(result)
		accepted := 0
		for err := range result {
			if err == nil {
				accepted++
			} else if !errors.Is(err, ErrSetupUnavailable) {
				t.Fatal(err)
			}
		}
		if accepted != 1 {
			t.Fatalf("quota winners: %d", accepted)
		}
		code = issue("global_admin", "manual", win, 1)
		for n := range 6 {
			_, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: code.Code, Platform: "android", PeerIP: fmt.Sprintf("127.21.0.%d", n+1)})
			if n < 4 && !errors.Is(err, ErrSetupUnavailable) {
				t.Fatalf("attempt %d: %v", n, err)
			}
			if n >= 4 {
				var limit *SetupLimitError
				if !errors.As(err, &limit) || limit.RetryAfter <= 0 || limit.RetryAfter > 30*time.Second {
					t.Fatalf("expected code lock, got %v", err)
				}
			}
		}
		// Forced fixture clock advancement keeps this test deterministic without
		// puncturing the operator-visible limiter or sleeping for 30 seconds.
		setupFixtureExec(t, db, `UPDATE fleet.setup_attempt_buckets SET locked_until=clock_timestamp()-INTERVAL '1 second'
			WHERE bucket_digest=$1 AND dimension='code'`, s.setupMACForTest(code.Code))
		redeem(code, "windows", "127.22.0.1")
	})
	t.Run("approval-revoke-real-transaction-orderings", func(t *testing.T) {
		for _, approvalFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("approval-first-%t", approvalFirst), func(t *testing.T) {
				code := issue("operator_a", "manual", win, 1)
				session := redeem(code, "windows", "127.40.0.1")
				handoff, err := s.Handoff(ctx, session.SessionID, session.HandoffToken)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.ClaimArtifact(ctx, session.SessionID, handoff.ArtifactToken); err != nil {
					t.Fatal(err)
				}
				req := prepare(session, handoff)
				pending, err := s.Enroll(ctx, req)
				if err != nil || pending.Status != EnrollmentStatusPending {
					t.Fatalf("prepare manual enrollment: %v, %q", err, pending.Status)
				}
				managed, err := s.Session(ctx, "operator_a", session.SessionID, 0)
				if err != nil {
					t.Fatal(err)
				}
				var approved int
				approve := func() error {
					var err error
					approved, err = s.Approve(ctx, "operator_a", SetupApproval{
						Items:             []SetupApprovalItem{{SessionID: session.SessionID, ExpectedVersion: managed.Version, DeviceShortCode: req.ShortCode}},
						OverrideOrgNodeID: nodeMoved, Reason: "concurrent fixture correction",
					})
					return err
				}
				revoke := func() error { return s.Revoke(ctx, "operator_a", code.CodeID, code.Version+1) }
				var approveErr, revokeErr error
				if approvalFirst {
					approveErr, revokeErr = runSetupPGContended(t, db, approve, revoke)
				} else {
					revokeErr, approveErr = runSetupPGContended(t, db, revoke, approve)
				}
				if revokeErr != nil {
					t.Fatalf("revoke: %v", revokeErr)
				}
				got, err := s.Session(ctx, "operator_a", session.SessionID, 0)
				if err != nil {
					t.Fatal(err)
				}
				var state string
				var activeCredentials, auditApprovals, auditExpires, auditRevokes int
				err = db.QueryRowContext(ctx, `SELECT e.status,
					(SELECT count(*) FROM fleet.devices d WHERE d.id=e.device_id AND d.token=e.device_token),
					(SELECT count(*) FROM fleet.setup_audit a WHERE a.install_session_id=$2 AND a.event_type='approved'),
					(SELECT count(*) FROM fleet.setup_audit a WHERE a.install_session_id=$2 AND a.event_type='expired'),
					(SELECT count(*) FROM fleet.setup_audit a WHERE a.code_id=$3 AND a.event_type='revoked')
					FROM fleet.device_enrollments e WHERE e.device_id=$1`, req.DeviceID, session.SessionID, code.CodeID).
					Scan(&state, &activeCredentials, &auditApprovals, &auditExpires, &auditRevokes)
				if err != nil || auditRevokes != 1 {
					t.Fatalf("revoke audit count=%d err=%v", auditRevokes, err)
				}
				if approvalFirst {
					if approveErr != nil || approved != 1 || got.ApprovedAt == nil || got.FirstHeartbeatAt != nil ||
						got.Stage != "pending" || got.OrgNodeID != nodeMoved || state != EnrollmentStatusActive ||
						activeCredentials != 1 || auditApprovals != 1 || auditExpires != 0 {
						t.Fatalf("approval-first lost atomic approval: n=%d err=%v stage=%q state=%q credential=%d approval=%d expiry=%d",
							approved, approveErr, got.Stage, state, activeCredentials, auditApprovals, auditExpires)
					}
				} else if !errors.Is(approveErr, ErrSetupConflict) || approved != 0 || got.ApprovedAt != nil ||
					got.Stage != "failed" || got.FailureCode != "revoked" || got.OrgNodeID != node || state != EnrollmentStatusPending ||
					activeCredentials != 0 || auditApprovals != 0 || auditExpires != 1 {
					t.Fatalf("revoke-first allowed a partial approval: n=%d err=%v stage=%q state=%q credential=%d approval=%d expiry=%d",
						approved, approveErr, got.Stage, state, activeCredentials, auditApprovals, auditExpires)
				}
			})
		}
	})

	t.Run("authenticated-first-heartbeat-vs-code-revoke", func(t *testing.T) {
		for _, heartbeatFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("heartbeat-first-%t", heartbeatFirst), func(t *testing.T) {
				code := issue("global_admin", "auto", win, 1)
				session := redeem(code, "windows", "127.40.0.2")
				handoff, err := s.Handoff(ctx, session.SessionID, session.HandoffToken)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.ClaimArtifact(ctx, session.SessionID, handoff.ArtifactToken); err != nil {
					t.Fatal(err)
				}
				req := prepare(session, handoff)
				active, err := s.Enroll(ctx, req)
				if err != nil || !active.Accepted || active.DeviceToken == "" {
					t.Fatalf("prepare active enrollment: %v, %q", err, active.Status)
				}
				heartbeat := func() error { return s.pg.RecordSetupHeartbeat(ctx, req.DeviceID, active.DeviceToken, nil) }
				revoke := func() error { return s.Revoke(ctx, "global_admin", code.CodeID, code.Version+1) }
				var heartbeatErr, revokeErr error
				if heartbeatFirst {
					heartbeatErr, revokeErr = runSetupPGContended(t, db, heartbeat, revoke)
				} else {
					revokeErr, heartbeatErr = runSetupPGContended(t, db, revoke, heartbeat)
				}
				if heartbeatErr != nil || revokeErr != nil {
					t.Fatalf("approved enrollment race: heartbeat=%v revoke=%v", heartbeatErr, revokeErr)
				}
				if err := heartbeat(); err != nil {
					t.Fatalf("authenticated duplicate heartbeat after code revoke: %v", err)
				}
				got, err := s.Session(ctx, "global_admin", session.SessionID, 0)
				if err != nil || got.Stage != "complete" || got.FirstHeartbeatAt == nil || got.ApprovedAt == nil ||
					!got.FirstHeartbeatAt.After(*got.ApprovedAt) {
					t.Fatalf("heartbeat race did not complete: stage=%q err=%v", got.Stage, err)
				}
				isSetup, ok, err := s.pg.AuthorizeSetupDevice(ctx, req.DeviceID, active.DeviceToken)
				if err != nil || !isSetup || !ok {
					t.Fatalf("code revoke changed active device authority: %t %t %v", isSetup, ok, err)
				}
				var firstEvent, revokedEvent int64
				var firstCount int
				err = db.QueryRowContext(ctx, `SELECT
					max(event_id) FILTER (WHERE event_type='first_heartbeat'),
					max(event_id) FILTER (WHERE event_type='revoked'),
					count(*) FILTER (WHERE event_type='first_heartbeat')
					FROM fleet.setup_audit WHERE code_id=$1`, code.CodeID).Scan(&firstEvent, &revokedEvent, &firstCount)
				if err != nil || firstCount != 1 || (firstEvent < revokedEvent) != heartbeatFirst {
					t.Fatalf("audit order/count inconsistent: first=%d revoke=%d count=%d err=%v", firstEvent, revokedEvent, firstCount, err)
				}
			})
		}
	})

	t.Run("rate-windows-idempotency-and-authority", func(t *testing.T) {
		a, b, c := issue("global_admin", "manual", apk, 20), issue("global_admin", "manual", apk, 20),
			issue("global_admin", "manual", apk, 20)
		ip := "127.30.0.1"
		for _, code := range []SetupCode{a, b} {
			for range 10 {
				redeem(code, "android", ip)
			}
			// Different IP proves the Code budget is shared independently.
			_, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: code.Code, Platform: "android", PeerIP: "127.30.0.2"})
			if !errors.Is(err, ErrSetupLimit) {
				t.Fatalf("Code 10/60s exceeded without rate limit: %v", err)
			}
		}
		_, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: c.Code, Platform: "android", PeerIP: ip})
		if !errors.Is(err, ErrSetupLimit) {
			t.Fatalf("IP 20/60s exceeded without rate limit: %v", err)
		}
		ipLock := "127.31.0.1"
		for i := range 5 {
			code := issue("global_admin", "manual", win, 2)
			_, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: code.Code, Platform: "android", PeerIP: ipLock})
			if i < 4 && !errors.Is(err, ErrSetupUnavailable) || i == 4 && !errors.Is(err, ErrSetupLimit) {
				t.Fatalf("IP lock attempt %d: %v", i, err)
			}
		}
		if _, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: c.Code, Platform: "android", PeerIP: ipLock}); !errors.Is(err, ErrSetupLimit) {
			t.Fatalf("fifth failure did not lock an independent valid code for IP: %v", err)
		}

		input := SetupRedeem{RequestID: uuid.NewString(), Code: c.Code, Platform: "android", PeerIP: "127.32.0.1"}
		session, err := s.Redeem(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.Redeem(ctx, input)
		if !errors.Is(err, ErrSetupProcessed) || again.SessionID != "" || again.ReadToken != "" || again.PairingTicket != "" {
			t.Fatalf("idempotent redemption returned secret material: %v", err)
		}
		if _, err := s.ClaimArtifact(ctx, session.SessionID, session.APKToken); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordArtifactTransfer(ctx, session.SessionID, false); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordArtifactTransfer(ctx, session.SessionID, false); err != nil {
			t.Fatalf("transfer audit retry: %v", err)
		}
		if _, err := s.Pair(ctx, SetupPair{SessionID: session.SessionID, Code: c.Code, APKSHA256: sha,
			PairingTicket: session.PairingTicket, PeerIP: input.PeerIP}); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("failed artifact transfer allowed pairing: %v", err)
		}
		setupFixtureExec(t, db, `UPDATE fleet.setup_install_sessions SET credential_deadline=clock_timestamp()-INTERVAL '1 second'
			WHERE install_session_id=$1`, session.SessionID)
		if count, err := s.Expire(ctx, 100); err != nil || count != 1 {
			t.Fatalf("bounded expiry count=%d: %v", count, err)
		}
		expired, err := s.Status(ctx, session.SessionID, session.ReadToken, 0)
		if err != nil || expired.Stage != "failed" || expired.FailureCode != "timeout" {
			t.Fatalf("expiry projection stage=%q: %v", expired.Stage, err)
		}

		code := issue("operator_a", "manual", win, 2)
		v := redeem(code, "windows", "127.33.0.1")
		if err := s.Revoke(ctx, "operator_b", code.CodeID, code.Version+1); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("out-of-scope revoke: %v", err)
		}
		if err := s.Revoke(ctx, "operator_a", code.CodeID, code.Version); !errors.Is(err, ErrSetupConflict) {
			t.Fatalf("stale revoke version: %v", err)
		}
		if err := s.Revoke(ctx, "operator_a", code.CodeID, code.Version+1); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Handoff(ctx, v.SessionID, v.HandoffToken); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("revoked handoff issued credentials: %v", err)
		}
		revoked, err := s.Status(ctx, v.SessionID, v.ReadToken, 0)
		if err != nil || revoked.Stage != "failed" || revoked.FailureCode != "revoked" {
			t.Fatalf("revoked readback stage=%q: %v", revoked.Stage, err)
		}

		auto := issue("global_admin", "auto", win, 1)
		issued := redeem(auto, "windows", "127.34.0.1")
		handoff, err := s.Handoff(ctx, issued.SessionID, issued.HandoffToken)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.ClaimArtifact(ctx, issued.SessionID, handoff.ArtifactToken); err != nil {
			t.Fatal(err)
		}
		req := prepare(issued, handoff)
		setupFixtureExec(t, db, "DELETE FROM iam.rbac_bindings WHERE user_id='global_admin'")
		if _, err := s.Enroll(ctx, req); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("issuer downgrade did not prevent auto enrollment: %v", err)
		}
		if _, err := s.Redeem(ctx, SetupRedeem{RequestID: uuid.NewString(), Code: auto.Code,
			Platform: "windows", PeerIP: "127.34.0.2"}); !errors.Is(err, ErrSetupUnavailable) {
			t.Fatalf("issuer downgrade did not prevent redemption: %v", err)
		}
	})

}
func (s *SetupStore) setupMACForTest(code string) []byte {
	return setupMAC(s.sessionKey, "rate/code", NormalizeSetupCode(code))
}

// Hold management authority before entering two separate PostgreSQL
// transactions. Observe both waiting for the advisory lock before release so
// tests exercise contention instead of depending on goroutine scheduling.
func runSetupPGContended(t *testing.T, db *sql.DB, first, second func() error) (error, error) {
	t.Helper()
	ctx := t.Context()
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	var application string
	if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid(), current_setting('application_name')").Scan(&pid, &application); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(scopeAuthorityLock)); err != nil {
		t.Fatal(err)
	}
	waitForBlocked := func(want int) {
		t.Helper()
		waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			var blocked int
			err := db.QueryRowContext(waitCtx, `SELECT count(*) FROM pg_stat_activity
				WHERE application_name=$1 AND wait_event='advisory'
				AND $2=ANY(pg_blocking_pids(pid))`, application, pid).Scan(&blocked)
			if err != nil {
				t.Fatal(err)
			}
			if blocked == want {
				return
			}
			select {
			case <-ticker.C:
			case <-waitCtx.Done():
				t.Fatalf("only %d of %d setup transactions queued behind fixture gate", blocked, want)
			}
		}
	}
	one, two := make(chan error, 1), make(chan error, 1)
	go func() { one <- first() }()
	waitForBlocked(1)
	go func() { two <- second() }()
	waitForBlocked(2)
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	return <-one, <-two
}
