//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func w1dLifecyclePG(t *testing.T) {
	w1dPGAuditRollback(t)
	w1dPGUploadAuthorityRace(t)
	w1dPGDeviceMoved(t)
	w1dPGReadLeaseAndRemoval(t)
	w1dPGOrphanRecovery(t)
	w1dPGExpiryReleasesQuota(t)
}

func w1dLifecycleFixture(t *testing.T) (w1cFixture, w1dTestFlow) {
	t.Helper()
	fixture := newW1cFixture(t)
	fixture.capability(t, true)
	return fixture, w1dTestFlow{store: fixture.st, actor: c5PGAdmin, device: w1cFixtureDevice, policy: fixture.policy.ID}
}

func w1dLifecycleUpload(t *testing.T, command *v1.Command, data []byte) *http.Request {
	t.Helper()
	r := w1dUploadRequest(t, command, data, command.DeviceId)
	r.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return r.WithContext(t.Context())
}

func w1dLifecycleObject(t *testing.T, storage *TerminalFilePullStorage, st *store.PGStore, command *v1.Command, data []byte) {
	t.Helper()
	w := w1aPGServe(NewTerminalFileUploadHandler(storage, st), w1dLifecycleUpload(t, command, data))
	if w.Code != http.StatusCreated {
		t.Fatalf("synthetic upload status %d: %s", w.Code, w.Body.String())
	}
}

func w1dPGAuditRollback(t *testing.T) {
	t.Run("audit-trigger-rolls-back-grant-claim-and-final-ready", func(t *testing.T) {
		f, flow := w1dLifecycleFixture(t)
		body := []byte("audit transaction fixture")
		job, cmd := flow.prepareRaw(t, body)
		files, dir := w1dTemporaryStorage(t)
		handler := NewTerminalFileUploadHandler(files, f.st)
		w1aPGExec(t, f.db, `
			CREATE FUNCTION reject_c4_upload_audit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.action = 'upload_claimed' THEN RAISE EXCEPTION 'synthetic test audit failure'; END IF;
				RETURN NEW;
			END;$$;
			CREATE TRIGGER reject_c4_upload_audit BEFORE INSERT ON ops.terminal_file_pull_audit
				FOR EACH ROW EXECUTE FUNCTION reject_c4_upload_audit()`)
		first := w1dLifecycleUpload(t, cmd, body)
		spy := &c4UploadBody{r: bytes.NewReader(body)}
		first.Body = io.NopCloser(spy)
		if w := w1aPGServe(handler, first); w.Code != http.StatusServiceUnavailable || spy.touched {
			t.Fatalf("claim audit failure read bytes or returned %d", w.Code)
		}
		w1aPGAssert(t, f.db, "failed claim audit rolled back grant, stage and cleanup queue", `SELECT
		  EXISTS(SELECT FROM ops.terminal_file_pull_grants WHERE pull_id=$1 AND state='issued' AND claimed_at IS NULL)
		  AND EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND stage='packing' AND object_key IS NULL)
		  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_gc WHERE pull_id=$1)`, job.PullID)
		w1aPGExec(t, f.db, `
			CREATE OR REPLACE FUNCTION reject_c4_upload_audit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.action = 'ready' THEN RAISE EXCEPTION 'synthetic test audit failure'; END IF;
				RETURN NEW;
			END;$$`)
		if w := w1aPGServe(handler, w1dLifecycleUpload(t, cmd, body)); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("final audit failure returned %d", w.Code)
		}
		w1aPGAssert(t, f.db, "failed ready audit did not publish ready state or reuse the consumed grant", `SELECT
		  EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND stage='failed'
			AND ready_at IS NULL AND object_identity IS NULL AND artifact_size_bytes IS NULL)
		  AND EXISTS(SELECT FROM ops.terminal_file_pull_grants WHERE pull_id=$1 AND state='revoked' AND claimed_at IS NOT NULL)
		  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='ready')`, job.PullID)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Fatalf("upload result uncertainty did not retain an object for GC: %v", err)
		}
		if err := terminalFileCleanupOnce(t.Context(), files, f.st); err != nil {
			t.Fatal(err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("audit-failure cleanup left an artifact: %v", err)
		}
		w1aPGAssert(t, f.db, "audit failure cleanup is recorded", `SELECT COUNT(*)=1 FROM ops.terminal_file_pull_audit
			WHERE pull_id=$1 AND action='cleanup_complete'`, job.PullID)
	})
}

type w1dBlockedUploadBody struct {
	reader  io.Reader
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *w1dBlockedUploadBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.reader.Read(p)
}

const w1dPGOperator = "w1d-fixture-operator"

func grantW1dActions(t *testing.T, f w1cFixture, id, project, node string, actions ...string) {
	t.Helper()
	role := uuid.NewString()
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, "File fixture "+id)
	for _, action := range actions {
		w1aPGExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	selector := "global"
	if project != "" {
		selector = "device_node"
	}
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,$3,$4,$5)`, id, role, selector, project, node)
}

func seedW1dOperator(t *testing.T, f w1cFixture, id string) {
	t.Helper()
	w1aPGExec(t, f.db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode)
		VALUES($1,$1,'synthetic-file-fixture','operator','restricted')`, id)
	grantW1dActions(t, f, id, "", "", "device.read", "terminal_file.read", "terminal_file.create",
		"terminal_file.listing.read", "terminal_file.content.read", "terminal_file.delete")
}

func revokeW1dOperator(ctx context.Context, db *sql.DB, id string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`); err != nil {
		return err
	}
	return tx.Commit()
}

func w1dPGUploadAuthorityRace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(context.Context, *store.PGStore, w1cFixture) error
	}{
		{"actor-revocation", func(ctx context.Context, _ *store.PGStore, f w1cFixture) error {
			return revokeW1dOperator(ctx, f.db, w1dPGOperator)
		}},
		{"policy-version", func(ctx context.Context, peer *store.PGStore, f w1cFixture) error {
			p := f.policy
			_, err := peer.MutateTerminalPolicy(ctx, c5PGAdmin, store.TerminalPolicyPull, store.TerminalPolicyMutation{
				Key: p.ID, Revision: p.Revision, Reason: "synthetic policy revision",
				Item: &store.PullPolicyInput{Name: "Revised fixture", Platform: p.Platform,
					OrgNodeID: []byte("null"), Path: p.Path, Extensions: p.Extensions, MaxMB: p.MaxMB, Enabled: true},
			})
			return err
		}},
	} {
		t.Run("upload-authority-changes-during-stream-"+tc.name, func(t *testing.T) {
			f, flow := w1dLifecycleFixture(t)
			seedW1dOperator(t, f, w1dPGOperator)
			flow.actor = w1dPGOperator
			data := []byte("synthetic in-flight upload")
			job, cmd := flow.prepareRaw(t, data)
			files, dir := w1dTemporaryStorage(t)
			src := &w1dBlockedUploadBody{reader: bytes.NewReader(data), entered: make(chan struct{}), release: make(chan struct{})}
			var once sync.Once
			release := func() { once.Do(func() { close(src.release) }) }
			defer release()
			r := w1dLifecycleUpload(t, cmd, data)
			r.Body = io.NopCloser(src)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- w1aPGServe(NewTerminalFileUploadHandler(files, f.st), r) }()
			select {
			case <-src.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("upload did not reach its first body read")
			}
			peer := store.NewPGStore(pgtest.Peer(t, f.db))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var changed error
			if err := peer.WithScopeAuthorityContext(ctx, true, func(held context.Context) { changed = tc.change(held, peer, f) }); err != nil || changed != nil {
				t.Fatalf("upload body prevented concurrent authority change: %v / %v", err, changed)
			}
			release()
			select {
			case w := <-done:
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("stale upload yielded %d, want invalid grant: %s", w.Code, w.Body.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("upload did not settle after authority change")
			}
			w1aPGAssert(t, f.db, "authority changes prevent ready publication", `SELECT
			  EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND stage='failed' AND ready_at IS NULL)
			  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_grants WHERE pull_id=$1 AND state IN('issued','in_use'))
			  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='ready')`, job.PullID)
			if err := terminalFileCleanupOnce(t.Context(), files, peer); err != nil {
				t.Fatal(err)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatalf("cleanup after revoked finalize left an object: %v", err)
			}
		})
	}
}

func w1dPGDeviceMoved(t *testing.T) {
	t.Run("device-move-invalidates-bound-policy-and-viewer-record", func(t *testing.T) {
		f, flow := w1dLifecycleFixture(t)
		project, nodeA, _ := c5PGOrganization(t, f.st)
		label := func(key, value string) store.DeviceLabel {
			return store.DeviceLabel{DeviceID: flow.device, Key: key, Value: value}
		}
		for _, item := range []store.DeviceLabel{label("c5_area", "west"), label("c5_site", "A")} {
			if err := f.st.UpsertDeviceLabel(t.Context(), item); err != nil {
				t.Fatal(err)
			}
		}
		policy := c5PGCreatePull(t, f.st, c5PGPull("Site A", "/opt/deviceops-w1d/fixture", nodeA, true))
		flow.policy = policy.ID
		const viewer = "synthetic-w1d-viewer"
		w1aPGAddUser(t, f.db, viewer, store.ScopeRestricted)
		grantW1dActions(t, f, viewer, project.ID, nodeA, "terminal_file.read")
		data := []byte("site fixture")
		job, cmd := flow.prepareRaw(t, data)
		if before, err := f.st.GetTerminalFilePull(t.Context(), viewer, job.PullID); err != nil || before.PullID != job.PullID {
			t.Fatalf("viewer should see current site metadata: %v", err)
		}
		if _, err := f.st.AcquireTerminalFileRead(t.Context(), viewer, job.PullID, "download"); !errors.Is(err, store.ErrTerminalPolicyForbidden) {
			t.Fatalf("viewer acquired a content lease: %v", err)
		}
		peer := store.NewPGStore(pgtest.Peer(t, f.db))
		if err := peer.UpsertDeviceLabel(t.Context(), label("c5_site", "B")); err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.GetTerminalFilePull(t.Context(), viewer, job.PullID); !errors.Is(err, store.ErrTerminalFilePullNotFound) {
			t.Fatalf("moved device still exposes historical job: %v", err)
		}
		list, err := f.st.ListTerminalFilePulls(t.Context(), viewer, store.TerminalFilePullQuery{DeviceID: flow.device})
		if err != nil || list.Total != 0 || len(list.Items) != 0 {
			t.Fatalf("moved device still in viewer's job list: %v", err)
		}
		files, dir := w1dTemporaryStorage(t)
		request := w1dLifecycleUpload(t, cmd, data)
		body := &c4UploadBody{r: bytes.NewReader(data)}
		request.Body = io.NopCloser(body)
		if w := w1aPGServe(NewTerminalFileUploadHandler(files, f.st), request); w.Code != 401 || body.touched {
			t.Fatalf("moved target accepted stale upload: %d", w.Code)
		}
		if objects, err := os.ReadDir(dir); err != nil || len(objects) != 0 {
			t.Fatalf("moved target created staging content: %v", err)
		}
	})
}

func w1dPGReadLeaseAndRemoval(t *testing.T) {
	t.Run("manual-deletion-preserves-leased-stream-and-permanent-audit", func(t *testing.T) {
		f, flow := w1dLifecycleFixture(t)
		data := []byte("leased read fixture")
		job, cmd := flow.prepareRaw(t, data)
		files, dir := w1dTemporaryStorage(t)
		w1dLifecycleObject(t, files, f.st, cmd, data)
		lease, err := f.st.AcquireTerminalFileRead(t.Context(), flow.actor, job.PullID, "download")
		if err != nil {
			t.Fatal(err)
		}
		if lease.Job.ObjectKey == "" || lease.Job.ArtifactSizeBytes == nil {
			t.Fatal("lease did not bind actual immutable object")
		}
		bound, err := files.Open(lease.Job.ObjectKey, *lease.Job.ArtifactSizeBytes, lease.Job.ObjectIdentity)
		if err != nil {
			t.Fatal(err)
		}
		defer bound.Close()
		peer := store.NewPGStore(pgtest.Peer(t, f.db))
		for range 2 {
			if err := peer.DeleteTerminalFilePull(t.Context(), flow.actor, job.PullID); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.st.AcquireTerminalFileRead(t.Context(), flow.actor, job.PullID, "download"); !errors.Is(err, store.ErrTerminalFilePullNotFound) {
			t.Fatalf("tombstoned object still grants readers: %v", err)
		}
		if err := terminalFileCleanupOnce(t.Context(), files, peer); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, lease.Job.ObjectKey+".blob")
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("garbage-collected object with an active reader: %v", err)
		}
		if actual, err := io.ReadAll(bound); err != nil || !bytes.Equal(actual, data) {
			t.Fatalf("known short reader could not finish after tombstone: %v", err)
		}
		if err := f.st.FinishTerminalFileRead(t.Context(), lease.AttemptID, "complete"); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := terminalFileCleanupOnce(t.Context(), files, peer); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reader release did not permit physical unlink: %v", err)
		}
		w1aPGAssert(t, f.db, "cleanup and deletion are each audited once", `SELECT
		  (SELECT count(*)=1 FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='cleanup_complete')
		  AND (SELECT count(*)=1 FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='deleted')
		  AND EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND deleted_at IS NOT NULL)`, job.PullID)
		audit, err := f.st.ListTerminalFilePullAudit(t.Context(), flow.actor, job.PullID, 1, 20)
		if err != nil || audit.Total < 5 {
			t.Fatalf("deleted object lost its audit trail: %v", err)
		}
	})

	t.Run("online-read-rejects-expired-ready-before-worker", func(t *testing.T) {
		f, flow := w1dLifecycleFixture(t)
		data := []byte("ttl fixture")
		job, cmd := flow.prepareRaw(t, data)
		files, dir := w1dTemporaryStorage(t)
		w1dLifecycleObject(t, files, f.st, cmd, data)
		ready, err := f.st.GetTerminalFilePull(t.Context(), flow.actor, job.PullID)
		if err != nil || ready.ReadyAt == nil || ready.ExpiresAt == nil || ready.ExpiresAt.Sub(*ready.ReadyAt) != 24*time.Hour {
			t.Fatalf("ready TTL was not frozen at commit: %v", err)
		}
		if !ready.PreviewAllowed || !ready.DownloadAllowed || !ready.DeleteAllowed {
			t.Fatal("ready job did not project the operator's explicit content and delete actions")
		}
		const metadataReader = "synthetic-w1d-metadata-reader"
		w1aPGAddUser(t, f.db, metadataReader, store.ScopeRestricted)
		grantW1dActions(t, f, metadataReader, "", "", "terminal_file.read")
		metadata, err := f.st.GetTerminalFilePull(t.Context(), metadataReader, job.PullID)
		if err != nil || metadata.PullID != job.PullID || metadata.PreviewAllowed || metadata.DownloadAllowed || metadata.DeleteAllowed {
			t.Fatalf("metadata-only permission projected content or delete access: %v", err)
		}
		w1aPGExec(t, f.db, `UPDATE ops.terminal_file_pull_jobs SET ready_at=clock_timestamp()-interval '25 hours',
			expires_at=clock_timestamp()-interval '1 hour' WHERE pull_id=$1`, job.PullID)
		if _, err := f.st.AcquireTerminalFileRead(t.Context(), flow.actor, job.PullID, "preview"); !errors.Is(err, store.ErrTerminalFilePullExpired) {
			t.Fatalf("online TTL allowed a new read: %v", err)
		}
		w1aPGAssert(t, f.db, "logical expiry must not rely on the worker", `SELECT stage='ready' FROM ops.terminal_file_pull_jobs WHERE pull_id=$1`, job.PullID)
		if err := terminalFileCleanupOnce(t.Context(), files, f.st); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, ready.ObjectKey+".blob")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("TTL worker failed to clean expired object: %v", err)
		}
		w1aPGAssert(t, f.db, "actual ready history preserved after expiry", `SELECT stage='expired' AND expired_at IS NOT NULL
			AND ready_at IS NOT NULL FROM ops.terminal_file_pull_jobs WHERE pull_id=$1`, job.PullID)
	})
}

func w1dPGOrphanRecovery(t *testing.T) {
	for _, scenario := range []string{"part", "published-before-finalize"} {
		t.Run("crash-orphan-"+scenario, func(t *testing.T) {
			f, flow := w1dLifecycleFixture(t)
			data := []byte("lost upload fixture")
			job, cmd := flow.prepareRaw(t, data)
			grant := cmd.GetTerminalFile().GetPull().GetUpload()
			claim, err := f.st.ClaimTerminalFileUpload(t.Context(), store.TerminalFileUploadRequest{
				PullID: job.PullID, DeviceID: flow.device, GrantDigest: sha256.Sum256([]byte(grant.Credential)),
				SHA256: sha256.Sum256(data), SizeBytes: int64(len(data)),
			})
			if err != nil {
				t.Fatal(err)
			}
			files, directory := w1dTemporaryStorage(t)
			part, err := files.createPart(claim.ObjectKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(data); err != nil {
				part.Close()
				t.Fatal(err)
			}
			if scenario != "part" {
				if _, err := files.publish(claim.ObjectKey, part, int64(len(data))); err != nil {
					part.Close()
					t.Fatal(err)
				}
			}
			part.Close()
			w1aPGExec(t, f.db, `UPDATE ops.terminal_file_pull_grants SET issued_at=clock_timestamp()-interval '61 seconds',
				expires_at=clock_timestamp()-interval '1 second' WHERE pull_id=$1`, job.PullID)
			peer := store.NewPGStore(pgtest.Peer(t, f.db))
			if err := terminalFileCleanupOnce(t.Context(), files, peer); err != nil {
				t.Fatal(err)
			}
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Fatalf("orphan %s survived cleanup: %v", scenario, err)
			}
			w1aPGAssert(t, f.db, "crash recovery never announced the object as ready", `SELECT
			  EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND stage='expired' AND expired_at IS NOT NULL AND ready_at IS NULL)
			  AND EXISTS(SELECT FROM ops.terminal_file_pull_grants WHERE pull_id=$1 AND state='expired')
			  AND (SELECT count(*)=1 FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='cleanup_complete')
			  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='ready')`, job.PullID)
		})
	}
}

func w1dPGExpiryReleasesQuota(t *testing.T) {
	t.Run("expired-job-frees-same-device-quota-across-actors", func(t *testing.T) {
		f, prior := w1dLifecycleFixture(t)
		payload := []byte("synthetic device quota fixture")
		files, directory := w1dTemporaryStorage(t)
		oldJob, key := w1dPGClaimPartForQuota(t, f.st, prior, files, payload)

		requester := prior
		requester.actor = "w1d-quota-other-operator"
		seedW1dOperator(t, f, requester.actor)
		next := w1dPGQuotaSelection(t, requester, payload)
		w1dPGAssertLiveQuota(t, f.st, next)
		w1aPGExec(t, f.db, `UPDATE ops.terminal_file_pull_jobs SET created_at=clock_timestamp()-interval '8 minutes',
			deadline_at=clock_timestamp()-interval '1 second' WHERE pull_id=$1`, oldJob.PullID)
		w1aPGAssert(t, f.db, "only the job deadline has elapsed", `SELECT
			j.deadline_at < clock_timestamp() AND g.expires_at > clock_timestamp() AND j.stage='uploading'
			FROM ops.terminal_file_pull_jobs j JOIN ops.terminal_file_pull_grants g USING (pull_id) WHERE j.pull_id=$1`, oldJob.PullID)
		w1dPGAssertReplacementAndCleanup(t, f, next, oldJob, files, directory, key)
	})

	t.Run("expired-grant-frees-same-account-quota-across-devices", func(t *testing.T) {
		f, prior := w1dLifecycleFixture(t)
		payload := []byte("synthetic account quota fixture")
		files, directory := w1dTemporaryStorage(t)
		oldJob, key := w1dPGClaimPartForQuota(t, f.st, prior, files, payload)

		live := prior
		live.device = "w1d-quota-device-two"
		requester := prior
		requester.device = "w1d-quota-device-three"
		w1dPGQuotaDevice(t, f, live.device, "131338")
		w1dPGQuotaDevice(t, f, requester.device, "131339")
		liveJob, _ := live.prepareRaw(t, payload)
		next := w1dPGQuotaSelection(t, requester, payload)
		w1dPGAssertLiveQuota(t, f.st, next)
		w1aPGExec(t, f.db, `UPDATE ops.terminal_file_pull_grants SET issued_at=clock_timestamp()-interval '61 seconds',
			expires_at=clock_timestamp()-interval '1 second' WHERE pull_id=$1`, oldJob.PullID)
		w1aPGAssert(t, f.db, "only the grant has elapsed", `SELECT
			j.deadline_at > clock_timestamp() AND g.expires_at < clock_timestamp() AND j.stage='uploading'
			FROM ops.terminal_file_pull_jobs j JOIN ops.terminal_file_pull_grants g USING (pull_id) WHERE j.pull_id=$1`, oldJob.PullID)
		w1dPGAssertReplacementAndCleanup(t, f, next, oldJob, files, directory, key)
		w1aPGAssert(t, f.db, "the other live job still consumes quota and was never expired", `SELECT
			( SELECT count(*)=2 FROM ops.terminal_file_pull_jobs WHERE actor_id=$1 AND deleted_at IS NULL AND stage IN ('sent','packing','uploading') )
			AND EXISTS (SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$2 AND stage='packing')
			AND NOT EXISTS (SELECT FROM ops.terminal_file_pull_audit WHERE pull_id=$2 AND action='expired')`, prior.actor, liveJob.PullID)
	})
}

func w1dPGQuotaSelection(t *testing.T, f w1dTestFlow, payload []byte) store.TerminalFilePullRequest {
	t.Helper()
	listing, err := f.store.CreateTerminalFileListing(t.Context(), store.TerminalFileListingRequest{
		ActorID: f.actor, DeviceID: f.device, PolicyID: f.policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	generation := uuid.NewString()
	command := f.reserve(t, generation)
	if command.GetTerminalFile().GetList().GetListingId() != listing.ListingID {
		t.Fatal("quota fixture dispatched the wrong listing")
	}
	entry := &v1.TerminalFileEntry{EntryId: uuid.NewString(), Name: "quota.log", SizeBytes: uint64(len(payload)),
		ModifiedAtUnixMs: time.Now().UnixMilli()}
	result := w1cFixtureListingReceipt(command)
	result.GetTerminalFile().GetListing().Entries = []*v1.TerminalFileEntry{entry}
	f.receipt(t, generation, result)
	return store.TerminalFilePullRequest{ActorID: f.actor, DeviceID: f.device, PolicyID: f.policy,
		ListingID: listing.ListingID, EntryIDs: []string{entry.EntryId}, Reason: "Synthetic replacement",
		IdempotencyKey: uuid.NewString()}
}

func w1dPGQuotaDevice(t *testing.T, f w1cFixture, id, shortCode string) {
	t.Helper()
	w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
		VALUES ($1,'Quota fixture','synthetic','','online',clock_timestamp(),'1.0.0','{}',clock_timestamp(),'{}','linux')`, id)
	w1aPGExec(t, f.db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token,platform)
		VALUES ($1,$2,'w1c-fixture-issuer','active',$3,$4,'linux')`, id, "synthetic-hardware-"+id,
		shortCode, "synthetic-token-"+id)
	if err := f.st.UpdateDeviceCapabilities(id, device.DeviceCapability{ProtoVersion: 1,
		SupportedFeatures: []string{"capability_manifest_v1", "terminal_file_pull"}}); err != nil {
		t.Fatal(err)
	}
}

func w1dPGClaimPartForQuota(t *testing.T, st *store.PGStore, flow w1dTestFlow, files *TerminalFilePullStorage, payload []byte) (store.TerminalFilePullJob, string) {
	t.Helper()
	job, command := flow.prepareRaw(t, payload)
	grant := command.GetTerminalFile().GetPull().GetUpload().GetCredential()
	claim, err := st.ClaimTerminalFileUpload(t.Context(), store.TerminalFileUploadRequest{
		PullID: job.PullID, DeviceID: flow.device, GrantDigest: sha256.Sum256([]byte(grant)),
		SHA256: sha256.Sum256(payload), SizeBytes: int64(len(payload)),
	})
	if err != nil {
		t.Fatal(err)
	}
	part, err := files.createPart(claim.ObjectKey)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := part.Write(payload)
	if err := errors.Join(writeErr, part.Close()); err != nil {
		t.Fatal(err)
	}
	return claim.Job, claim.ObjectKey
}

func w1dPGQuotaCreate(t *testing.T, st *store.PGStore, request store.TerminalFilePullRequest) (store.TerminalFilePullJob, *httptest.ResponseRecorder, error) {
	t.Helper()
	job, err := st.CreateTerminalFilePull(t.Context(), request)
	w := httptest.NewRecorder()
	writeTerminalFileResult(w, http.StatusAccepted, map[string]any{"pull_id": job.PullID,
		"stage": job.Stage, "stage_version": strconv.FormatInt(job.StageVersion, 10), "created_at": job.CreatedAt}, err)
	return job, w, err
}

func w1dPGAssertLiveQuota(t *testing.T, st *store.PGStore, request store.TerminalFilePullRequest) {
	t.Helper()
	_, w, err := w1dPGQuotaCreate(t, st, request)
	if !errors.Is(err, store.ErrTerminalFileQuotaExceeded) || w.Code != http.StatusTooManyRequests ||
		!bytes.Contains(w.Body.Bytes(), []byte(`"RATE_LIMITED"`)) {
		t.Fatalf("live work did not block the replacement with 429 RATE_LIMITED: HTTP %d, %v", w.Code, err)
	}
}

func w1dPGAssertReplacementAndCleanup(t *testing.T, f w1cFixture, next store.TerminalFilePullRequest, old store.TerminalFilePullJob,
	files *TerminalFilePullStorage, directory, key string) {
	t.Helper()
	fresh, w, err := w1dPGQuotaCreate(t, f.st, next)
	if err != nil || w.Code != http.StatusAccepted || fresh.PullID == "" || fresh.PullID == old.PullID ||
		fresh.Stage != "sent" || !bytes.Contains(w.Body.Bytes(), []byte(`"pull_id":"`+fresh.PullID+`"`)) {
		t.Fatalf("expired work did not release quota with 202 before the worker ran: HTTP %d, stage %q, %v", w.Code, fresh.Stage, err)
	}
	replayed, err := f.st.CreateTerminalFilePull(t.Context(), next)
	if err != nil || replayed.PullID != fresh.PullID {
		t.Fatalf("retry did not return the single replacement: %v", err)
	}
	w1aPGAssert(t, f.db, "request transaction expires old job and grant, and schedules GC before periodic worker", `SELECT
		EXISTS (SELECT FROM ops.terminal_file_pull_jobs WHERE pull_id=$1 AND stage='expired' AND stage_version=$5
			AND expired_at IS NOT NULL AND ready_at IS NULL)
		AND EXISTS (SELECT FROM ops.terminal_file_pull_grants WHERE pull_id=$1 AND state='expired' AND settled_at IS NOT NULL)
		AND EXISTS (SELECT FROM ops.terminal_file_pull_gc WHERE object_key=$2 AND pull_id=$1 AND state='queued' AND due_at<=clock_timestamp())
		AND (SELECT count(*)=1 FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='expired' AND stage_before='uploading' AND stage_after='expired')
		AND (SELECT count(*)=1 AND bool_and(pull_id=$4) FROM ops.terminal_file_pull_jobs
			WHERE device_id=$3 AND deleted_at IS NULL AND stage IN ('sent','packing','uploading'))`,
		old.PullID, key, next.DeviceID, fresh.PullID, old.StageVersion+1)
	part := filepath.Join(directory, key+".part")
	if _, err := os.Stat(part); err != nil {
		t.Fatalf("request path did not leave physical deletion to the worker: %v", err)
	}
	if err := terminalFileCleanupOnce(t.Context(), files, f.st); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worker did not remove the expired part: %v", err)
	}
	w1aPGAssert(t, f.db, "cleanup audit follows physical deletion", `SELECT
		EXISTS(SELECT FROM ops.terminal_file_pull_gc WHERE object_key=$2 AND state='complete')
		AND (SELECT count(*)=1 FROM ops.terminal_file_pull_audit WHERE pull_id=$1 AND action='cleanup_complete')`, old.PullID, key)
}
