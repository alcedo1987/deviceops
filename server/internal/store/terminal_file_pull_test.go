package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

const terminalFileTestDevice = "terminal-file-fixture"
const terminalFileTestActor = "terminal-file-writer"
const terminalFileTestViewer = "terminal-file-viewer"

func terminalFileTestStore(t *testing.T) (*MockStore, *TerminalFilePullPolicy) {
	t.Helper()
	s := NewMockStore()
	s.devices = append(s.devices, device.Device{ID: terminalFileTestDevice, Name: "fixture device", Platform: "linux"})
	s.enrollments[terminalFileTestDevice] = EnrollmentRecord{DeviceID: terminalFileTestDevice, DeviceToken: "fixture-credential", Status: EnrollmentStatusActive}
	for _, u := range []User{
		{ID: terminalFileTestActor, Username: "fixture admin", ScopeMode: ScopeGlobal, Role: "admin"},
		{ID: terminalFileTestViewer, Username: "fixture viewer", ScopeMode: ScopeGlobal, Role: "viewer"},
	} {
		if err := s.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	item, err := s.MutateTerminalPolicy(t.Context(), terminalFileTestActor, TerminalPolicyPull, TerminalPolicyMutation{
		Reason: "fixture policy", Item: &PullPolicyInput{Name: "fixture policy", Platform: "linux", Enabled: true,
			Path: "/opt/fixture/logs", OrgNodeID: json.RawMessage("null"), Extensions: []string{"*.log"}, MaxMB: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, item.(*TerminalFilePullPolicy)
}
func terminalFileTestDigest(t *testing.T, r *v1.CommandResult) [32]byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(r.GetTerminalFile())
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}
func terminalFileTestValidate(command *v1.Command, prior *v1.TerminalFileReceipt, r *v1.CommandResult) error {
	if command.GetCommandId() != r.GetCommandId() || command.GetDeviceId() != r.GetDeviceId() || r.GetTerminalFile().GetSeq() != prior.GetSeq()+1 {
		return ErrTerminalFileDispatchConflict
	}
	return nil
}
func terminalFileTestReadyListing(t *testing.T, s TerminalFileStore, policyID, generation string) TerminalFileListing {
	t.Helper()
	ctx := t.Context()
	list, err := s.CreateTerminalFileListing(ctx, TerminalFileListingRequest{ActorID: terminalFileTestActor, DeviceID: terminalFileTestDevice,
		PolicyID: policyID, Query: "*.log", IdempotencyKey: "fixture-listing-key"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := s.ReserveTerminalFileCommand(ctx, terminalFileTestDevice, generation)
	if err != nil || cmd.GetCommandId() != list.CommandID {
		t.Fatalf("reserve listing: %v", err)
	}
	l := cmd.GetTerminalFile().GetList()
	result := &v1.CommandResult{CommandId: cmd.GetCommandId(), DeviceId: terminalFileTestDevice, TerminalFile: &v1.TerminalFileReceipt{
		Version: 1, Seq: 1, Result: &v1.TerminalFileReceipt_Listing{Listing: &v1.TerminalFileListingReceipt{ListingId: l.GetListingId(),
			PolicyId: policyID, PolicyRevision: l.GetPolicy().GetPolicyRevision(), Entries: []*v1.TerminalFileEntry{
				{EntryId: uuid.NewString(), Name: "fixture.log", SizeBytes: 3, ModifiedAtUnixMs: time.Now().UnixMilli()},
			}}}},
	}
	// Early receipts are valid after reservation even before Send returns.
	digest := terminalFileTestDigest(t, result)
	for range 2 {
		if err := s.RecordTerminalFileReceipt(ctx, terminalFileTestDevice, generation, result, digest, terminalFileTestValidate); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.FinishTerminalFileDelivery(ctx, terminalFileTestDevice, generation, cmd.GetCommandId(), "sent"); err != nil {
		t.Fatal(err)
	}
	ready, err := s.GetTerminalFileListing(ctx, terminalFileTestActor, terminalFileTestDevice, list.ListingID)
	if err != nil || ready.Status != "ready" || len(ready.Entries) != 1 {
		t.Fatalf("listing %+v: %v", ready, err)
	}
	return ready
}
func terminalFileTestPreparedPull(t *testing.T, s TerminalFileStore, policyID string) (TerminalFilePullJob, TerminalFileUploadRequest) {
	t.Helper()
	ctx := t.Context()
	generation := uuid.NewString()
	list := terminalFileTestReadyListing(t, s, policyID, generation)
	req := TerminalFilePullRequest{ActorID: terminalFileTestActor, DeviceID: terminalFileTestDevice, PolicyID: policyID, ListingID: list.ListingID,
		Reason: "inspect log", EntryIDs: []string{list.Entries[0].EntryID}, IdempotencyKey: "fixture-pull-key"}
	job, err := s.CreateTerminalFilePull(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Preflight = func() error { return errors.New("device disconnected after initial request") }
	again, err := s.CreateTerminalFilePull(ctx, req)
	if err != nil || again.PullID != job.PullID {
		t.Fatalf("retry did not preserve original pull %v", err)
	}
	req.Reason = "different request"
	if _, err := s.CreateTerminalFilePull(ctx, req); !errors.Is(err, ErrTerminalFileIdempotencyConflict) {
		t.Fatalf("different inputs replayed: %v", err)
	}
	cmd, err := s.ReserveTerminalFileCommand(ctx, terminalFileTestDevice, generation)
	if err != nil || cmd.GetCommandId() != job.CommandID {
		t.Fatalf("reserve pull: %v", err)
	}
	if err := s.FinishTerminalFileDelivery(ctx, terminalFileTestDevice, generation, job.CommandID, "sent"); err != nil {
		t.Fatal(err)
	}
	p := cmd.GetTerminalFile().GetPull()
	g := p.GetUpload()
	raw, err := base64.RawURLEncoding.DecodeString(g.GetCredential())
	if err != nil || len(raw) != 32 || len(g.GetCredential()) != 43 {
		t.Fatal("expected a 32-byte grant encoded as 43 characters")
	}
	if g.GetExpiresUnixMs() > p.GetDeadlineUnixMs() || time.Until(time.UnixMilli(g.GetExpiresUnixMs())) > TerminalFileGrantLifetime {
		t.Fatal("grant extends beyond valid lifetime")
	}
	contentDigest := sha256.Sum256([]byte("abc"))
	r := &v1.TerminalFilePullReceipt{PullId: p.GetPullId(), PolicyId: policyID, PolicyRevision: p.GetPolicy().GetPolicyRevision(),
		AttemptId: g.GetAttemptId(), Phase: v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING}
	result := &v1.CommandResult{CommandId: job.CommandID, DeviceId: terminalFileTestDevice, TerminalFile: &v1.TerminalFileReceipt{
		Version: 1, Seq: 1, Result: &v1.TerminalFileReceipt_Pull{Pull: r}}}
	send := func() error {
		return s.RecordTerminalFileReceipt(ctx, terminalFileTestDevice, generation, result, terminalFileTestDigest(t, result), terminalFileTestValidate)
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	result.TerminalFile.Seq = 2
	r.Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED
	r.Bytes, r.Sha256, r.Manifest = 3, contentDigest[:], wireTerminalEntries(list.Entries)
	if err := send(); err != nil {
		t.Fatal(err)
	}
	return job, TerminalFileUploadRequest{PullID: job.PullID, DeviceID: terminalFileTestDevice,
		GrantDigest: sha256.Sum256([]byte(g.GetCredential())), SHA256: contentDigest, SizeBytes: 3}
}

func TestTerminalFilePullStoreGrantCASAndReadLease(t *testing.T) {
	s, p := terminalFileTestStore(t)
	ctx := t.Context()
	job, req := terminalFileTestPreparedPull(t, s, p.ID)
	wrong := req
	wrong.DeviceID = "other-device"
	if _, err := s.ClaimTerminalFileUpload(ctx, wrong); !errors.Is(err, ErrInvalidUploadGrant) {
		t.Fatalf("wrong device %v", err)
	}
	wrong = req
	wrong.SHA256[0] ^= 0xff
	if _, err := s.ClaimTerminalFileUpload(ctx, wrong); !errors.Is(err, ErrTerminalFileDigestMismatch) {
		t.Fatalf("wrong digest %v", err)
	}
	type result struct {
		claim TerminalFileUploadClaim
		err   error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() { c, e := s.ClaimTerminalFileUpload(ctx, req); results <- result{c, e} })
	}
	workers.Wait()
	close(results)
	var claim TerminalFileUploadClaim
	conflict := 0
	for r := range results {
		if r.err == nil {
			claim = r.claim
		}
		if errors.Is(r.err, ErrUploadGrantUsed) {
			conflict++
		}
	}
	if conflict != 1 || claim.ObjectKey == "" || claim.AttemptID == "" {
		t.Fatalf("wanted a single valid claim, got %v conflict(s)", conflict)
	}
	if _, err := s.AcquireTerminalFileRead(ctx, terminalFileTestActor, job.PullID, "download"); !errors.Is(err, ErrTerminalFileInvalidState) {
		t.Fatalf("partial upload readable: %v", err)
	}
	ready, err := s.FinalizeTerminalFileUpload(ctx, claim, "fixture-object-identity")
	if err != nil || ready.Stage != "ready" || ready.ReadyAt == nil || ready.ExpiresAt == nil ||
		ready.ExpiresAt.Sub(*ready.ReadyAt) != 24*time.Hour {
		t.Fatalf("ready not materialized: %+v %v", ready, err)
	}
	if _, err := s.ClaimTerminalFileUpload(ctx, req); !errors.Is(err, ErrUploadGrantUsed) {
		t.Fatalf("used credential accepted: %v", err)
	}
	view, err := s.GetTerminalFilePull(ctx, terminalFileTestViewer, job.PullID)
	if err != nil || view.PreviewAllowed || view.DownloadAllowed || view.DeleteAllowed {
		t.Fatalf("viewer content authority: %+v %v", view, err)
	}
	published, _ := json.Marshal(view)
	for _, secret := range []string{"fixture-object-identity", claim.ObjectKey, "fixture.log", "expected_sha256"} {
		if strings.Contains(string(published), secret) {
			t.Fatal("job response leaked storage or content metadata")
		}
	}
	if _, err := s.AcquireTerminalFileRead(ctx, terminalFileTestViewer, job.PullID, "download"); !errors.Is(err, ErrTerminalPolicyForbidden) {
		t.Fatalf("viewer acquired content: %v", err)
	}
	lease, err := s.AcquireTerminalFileRead(ctx, terminalFileTestActor, job.PullID, "download")
	if err != nil || lease.Job.ObjectKey != claim.ObjectKey || lease.Job.ObjectIdentity != "fixture-object-identity" {
		t.Fatalf("wrong lease: %v", err)
	}
	for range 2 {
		if err := s.DeleteTerminalFilePull(ctx, terminalFileTestActor, job.PullID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.GetTerminalFilePull(ctx, terminalFileTestActor, job.PullID); !errors.Is(err, ErrTerminalFilePullNotFound) {
		t.Fatalf("tombstone visible %v", err)
	}
	if batch, err := s.LeaseTerminalFileGC(ctx, 10, time.Minute); err != nil || len(batch) != 0 {
		t.Fatalf("GC ignored active read lease: %v", err)
	}
	if err := s.FinishTerminalFileRead(ctx, lease.AttemptID, "complete"); err != nil {
		t.Fatal(err)
	}
	batch, err := s.LeaseTerminalFileGC(ctx, 10, time.Minute)
	if err != nil || len(batch) != 1 || batch[0].ObjectKey != claim.ObjectKey {
		t.Fatalf("cleanup not released: %v", err)
	}
	if err := s.FinishTerminalFileGC(ctx, batch[0], true); err != nil {
		t.Fatal(err)
	}
	ledger, err := s.ListTerminalFilePullAudit(ctx, terminalFileTestActor, job.PullID, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range ledger.Items {
		counts[event.Action]++
	}
	for _, action := range []string{"pull_requested", "packing", "upload_prepared", "upload_claimed", "ready", "read_authorized", "read_complete", "deleted", "cleanup_complete"} {
		if counts[action] != 1 {
			t.Fatalf("ledger action %s count=%d", action, counts[action])
		}
	}
}

func TestTerminalFilePullStoreFinalizePolicyChange(t *testing.T) {
	s, p := terminalFileTestStore(t)
	ctx := context.Background()
	job, req := terminalFileTestPreparedPull(t, s, p.ID)
	claim, err := s.ClaimTerminalFileUpload(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.MutateTerminalPolicy(ctx, terminalFileTestActor, TerminalPolicyPull, TerminalPolicyMutation{Key: p.ID, Revision: p.Revision, Reason: "fixture policy disabled",
		Item: &PullPolicyInput{Name: p.Name, Platform: p.Platform, Path: p.Path, OrgNodeID: json.RawMessage("null"), Enabled: false, Extensions: p.Extensions, MaxMB: p.MaxMB}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinalizeTerminalFileUpload(ctx, claim, "fixture-object-identity"); !errors.Is(err, ErrInvalidUploadGrant) {
		t.Fatalf("policy revision allowed finalize: %v", err)
	}
	if err := s.FailTerminalFileUpload(ctx, claim, "CANCELLED"); err != nil {
		t.Fatal(err)
	}
	after, err := s.GetTerminalFilePull(ctx, terminalFileTestActor, job.PullID)
	if err != nil || after.Stage != "failed" || after.ReadyAt != nil || after.UploadingAt == nil {
		t.Fatalf("wrong final evidence %+v %v", after, err)
	}
	cleanup, err := s.LeaseTerminalFileGC(ctx, 10, time.Minute)
	if err != nil || len(cleanup) != 1 {
		t.Fatalf("orphan not marked %v", err)
	}
}

func TestTerminalFilePullStoreExpiresStaleQuotaOnCreate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		sameDevice   bool
		grantState   string
		grantExpired bool
		wantExpired  bool
	}{
		{name: "device quota released by job deadline", sameDevice: true, wantExpired: true},
		{name: "actor quota released by issued grant", grantState: "issued", grantExpired: true, wantExpired: true},
		{name: "actor quota released by in-use grant", grantState: "in_use", grantExpired: true, wantExpired: true},
		{name: "fresh device job remains active", sameDevice: true, grantState: "issued"},
		{name: "stale consumed grant does not release actor quota", grantState: "consumed", grantExpired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, p := terminalFileTestStore(t)
			ctx := t.Context()
			listing := terminalFileTestReadyListing(t, s, p.ID, uuid.NewString())
			now := time.Now().UTC()
			m := s.terminalFileData()
			seed := func(deviceID, actorID, stage string, deadline time.Time) TerminalFilePullJob {
				j := TerminalFilePullJob{PullID: uuid.NewString(), CommandID: uuid.NewString(), DeviceID: deviceID, ActorID: actorID,
					PolicyID: p.ID, PolicyRevision: p.Revision, Stage: stage, StageVersion: 1, DeadlineAt: deadline}
				m.jobs[j.PullID] = j
				m.dispatch[j.CommandID] = terminalFileDispatch{commandID: j.CommandID, kind: "pull", pullID: j.PullID, deviceID: deviceID, state: "queued"}
				return j
			}
			deadline := now.Add(time.Minute)
			if tc.grantState == "" {
				deadline = now.Add(-time.Second)
			}
			var old TerminalFilePullJob
			if tc.sameDevice {
				old = seed(terminalFileTestDevice, "other-writer", "sent", deadline)
			} else {
				_ = seed("other-active-device", terminalFileTestActor, "packing", now.Add(time.Minute))
				stage := "packing"
				if tc.grantState == "in_use" {
					stage = "uploading"
				}
				old = seed("other-candidate-device", terminalFileTestActor, stage, deadline)
			}
			if tc.grantState != "" {
				expires := now.Add(time.Minute)
				if tc.grantExpired {
					expires = now.Add(-time.Second)
				}
				grant := terminalFileGrant{pullID: old.PullID, state: tc.grantState, expiresAt: expires}
				if tc.grantState == "in_use" {
					grant.claimedAt = &now
					old.ObjectKey = uuid.NewString()
					m.jobs[old.PullID] = old
				}
				m.grants[old.PullID] = grant
			}
			unrelated := seed("unrelated-device", "unrelated-writer", "sent", now.Add(-time.Second))
			req := TerminalFilePullRequest{ActorID: terminalFileTestActor, DeviceID: terminalFileTestDevice, PolicyID: p.ID,
				ListingID: listing.ListingID, Reason: "inspect fixture", EntryIDs: []string{listing.Entries[0].EntryID}, IdempotencyKey: "quota-replacement"}
			created, err := s.CreateTerminalFilePull(ctx, req)
			if !tc.wantExpired {
				if !errors.Is(err, ErrTerminalFileQuotaExceeded) || m.jobs[old.PullID].Stage != old.Stage {
					t.Fatalf("active job failed to enforce quota: %v", err)
				}
				return
			}
			if err != nil || created.Stage != "sent" || created.PullID == old.PullID {
				t.Fatalf("stale job blocked a replacement pull: %v", err)
			}
			prior := m.jobs[old.PullID]
			if prior.Stage != "expired" || prior.StageVersion != old.StageVersion+1 || prior.ExpiredAt == nil || m.dispatch[old.CommandID].state != "blocked" {
				t.Fatalf("stale job was not settled: %+v", prior)
			}
			if tc.grantState != "" && m.grants[old.PullID].state != "expired" {
				t.Fatal("the old grant remained in an active state")
			}
			if old.ObjectKey != "" {
				cleanup, ok := m.gc[old.ObjectKey]
				if !ok || cleanup.item.PullID != old.PullID || cleanup.item.LeaseID != "" || cleanup.done {
					t.Fatal("the stale upload object was not queued for GC")
				}
			}
			if m.jobs[unrelated.PullID].Stage != "sent" {
				t.Fatal("new pull touched a job outside its device and actor quotas")
			}
			count := 0
			for _, a := range m.audit {
				if a.pullID == old.PullID && a.event.Action == "expired" {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("wanted one expiry audit entry, got %d", count)
			}
		})
	}
}
