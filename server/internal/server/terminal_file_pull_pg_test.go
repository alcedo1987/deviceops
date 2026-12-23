//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

func w1dTemporaryStorage(t *testing.T) (*TerminalFilePullStorage, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(base, "legacy")
	private := filepath.Join(base, "private")
	for _, dir := range []string{legacy, private} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	files, err := NewTerminalFilePullStorage(private, legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	return files, private
}

type w1dTestFlow struct {
	store                 store.TerminalFileStore
	actor, device, policy string
}

func (f w1dTestFlow) reserve(t *testing.T, generation string) *v1.Command {
	t.Helper()
	cmd, err := f.store.ReserveTerminalFileCommand(t.Context(), f.device, generation)
	if err != nil || cmd == nil {
		t.Fatalf("reserve typed frame: %v", err)
	}
	if err := ValidateTerminalFileCommand(cmd, f.device, time.Now()); err != nil {
		t.Fatalf("production queued an invalid typed frame: %v", err)
	}
	if err := f.store.FinishTerminalFileDelivery(t.Context(), f.device, generation, cmd.CommandId, "sent"); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func (f w1dTestFlow) receipt(t *testing.T, generation string, r *v1.CommandResult) {
	t.Helper()
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(r.GetTerminalFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordTerminalFileReceipt(t.Context(), f.device, generation, r, sha256.Sum256(wire), ValidateTerminalFileReceipt); err != nil {
		t.Fatalf("record seq %d: %v", r.GetTerminalFile().GetSeq(), err)
	}
}

func (f w1dTestFlow) prepareRaw(t *testing.T, body []byte) (store.TerminalFilePullJob, *v1.Command) {
	t.Helper()
	generation := uuid.NewString()
	listing, err := f.store.CreateTerminalFileListing(t.Context(), store.TerminalFileListingRequest{
		ActorID: f.actor, DeviceID: f.device, PolicyID: f.policy, IdempotencyKey: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := f.reserve(t, generation)
	if dir.GetTerminalFile().GetList().GetListingId() != listing.ListingID {
		t.Fatal("wrong listing dispatched")
	}
	entry := &v1.TerminalFileEntry{EntryId: uuid.NewString(), Name: "app.log", SizeBytes: uint64(len(body)), ModifiedAtUnixMs: time.Now().UnixMilli()}
	listResult := w1cFixtureListingReceipt(dir)
	listResult.GetTerminalFile().GetListing().Entries = []*v1.TerminalFileEntry{entry}
	f.receipt(t, generation, listResult)
	selection, err := f.store.GetTerminalFileListing(t.Context(), f.actor, f.device, listing.ListingID)
	if err != nil || selection.Status != "ready" || len(selection.Entries) != 1 {
		t.Fatalf("listing did not become ready: %v", err)
	}
	req := store.TerminalFilePullRequest{ActorID: f.actor, DeviceID: f.device, ListingID: listing.ListingID, PolicyID: f.policy, EntryIDs: []string{entry.EntryId}, Reason: "Offline fixture", IdempotencyKey: uuid.NewString()}
	job, err := f.store.CreateTerminalFilePull(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := f.store.CreateTerminalFilePull(t.Context(), req)
	if err != nil || replay.PullID != job.PullID {
		t.Fatalf("same-key replay: %v", err)
	}
	req.Reason = "Different reason"
	if _, err := f.store.CreateTerminalFilePull(t.Context(), req); !errors.Is(err, store.ErrTerminalFileIdempotencyConflict) {
		t.Fatalf("same key accepted different input: %v", err)
	}
	pull := f.reserve(t, generation)
	binding := pull.GetTerminalFile().GetPull()
	if binding.GetPullId() != job.PullID {
		t.Fatal("wrong pull dispatched")
	}
	stage := func(seq uint32, phase v1.TerminalFilePullPhase, prepared bool) {
		obs := &v1.TerminalFilePullReceipt{PullId: job.PullID, PolicyId: f.policy, PolicyRevision: binding.GetPolicy().GetPolicyRevision(), AttemptId: binding.GetUpload().GetAttemptId(), Phase: phase}
		if prepared {
			digest := sha256.Sum256(body)
			obs.Bytes, obs.Sha256, obs.Manifest = uint64(len(body)), digest[:], []*v1.TerminalFileEntry{entry}
		}
		f.receipt(t, generation, &v1.CommandResult{DeviceId: f.device, CommandId: pull.CommandId, ExecutedAt: time.Now().UnixMilli(),
			TerminalFile: &v1.TerminalFileReceipt{Version: 1, Seq: seq, Result: &v1.TerminalFileReceipt_Pull{Pull: obs}}})
	}
	stage(1, v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING, false)
	stage(2, v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED, true)
	return job, pull
}

func w1dUploadRequest(t *testing.T, cmd *v1.Command, body []byte, identity string) *http.Request {
	t.Helper()
	grant := cmd.GetTerminalFile().GetPull().GetUpload().GetCredential()
	requestPath, err := TerminalFileUploadPath(cmd.GetTerminalFile().GetPull().GetPullId())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "https://"+w1cFixtureName+requestPath, bytes.NewReader(body))
	root, key := w1cFixtureCA(t, 911)
	cert := w1cFixtureLeaf(t, root, key, 912, identity)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	req.TLS = &tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{leaf, root}}}
	req.Header.Set("Authorization", "Bearer "+grant)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	digest := sha256.Sum256(body)
	req.Header.Set(TerminalFileUploadSHA256Header, hex.EncodeToString(digest[:]))
	return req
}

func w1dSetSequenceOrigin(r *http.Request) {
	r.Header.Set("Origin", "http://"+r.Host)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
}

func w1dCookie(t *testing.T, st store.Store, actor string) *http.Cookie {
	t.Helper()
	raw := strings.ReplaceAll(uuid.NewString(), "-", "") + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: actor, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
}

func w1dManagementRequest(method, path string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(cookie)
	if method != http.MethodGet {
		w1dSetSequenceOrigin(r)
	}
	return r
}

type w1dBlockedWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (b *w1dBlockedWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.resume
	return b.ResponseRecorder.Write(p)
}

func TestTerminalFilePullPG(t *testing.T) {
	t.Run("oversized-declared-body-consumes-bound-grant", func(t *testing.T) {
		f, flow := w1dLifecycleFixture(t)
		body := []byte("synthetic upload")
		job, cmd := flow.prepareRaw(t, body)
		files, private := w1dTemporaryStorage(t)
		handler := NewTerminalFileUploadHandler(files, f.st)
		request := w1dUploadRequest(t, cmd, body, job.DeviceID)
		request.ContentLength = terminalFileMaxBytes + 1
		request.Header.Set("Content-Length", strconv.FormatInt(request.ContentLength, 10))
		if rejected := w1aPGServe(handler, request); rejected.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized claim %d", rejected.Code)
		}
		if offeredAgain := w1aPGServe(handler, w1dUploadRequest(t, cmd, body, job.DeviceID)); offeredAgain.Code != http.StatusUnauthorized {
			t.Fatalf("oversized grant can be reused: %d", offeredAgain.Code)
		}
		w1aPGAssert(t, f.db, "oversized grant permanently revoked and job failed", `SELECT EXISTS(
			SELECT FROM ops.terminal_file_pull_jobs j JOIN ops.terminal_file_pull_grants g USING(pull_id)
			WHERE j.pull_id=$1 AND j.stage='failed' AND j.error_code='SIZE_LIMIT_EXCEEDED' AND g.state='revoked')`, job.PullID)
		if entries, err := os.ReadDir(private); err != nil || len(entries) != 0 {
			t.Fatal("oversized upload reached staging")
		}
	})
	t.Run("typed-pull-claim-race-and-audit", func(t *testing.T) {
		f := newW1cFixture(t)
		f.capability(t, true)
		flow := w1dTestFlow{store: f.st, actor: c5PGAdmin, device: w1cFixtureDevice, policy: f.policy.ID}
		body := []byte("synthetic content")
		job, cmd := flow.prepareRaw(t, body)
		pull := cmd.GetTerminalFile().GetPull()
		request := store.TerminalFileUploadRequest{PullID: job.PullID, DeviceID: job.DeviceID,
			GrantDigest: sha256.Sum256([]byte(pull.Upload.Credential)), SHA256: sha256.Sum256(body), SizeBytes: int64(len(body))}
		peer := store.NewPGStore(pgtest.Peer(t, f.db))
		results := make(chan error, 2)
		for _, st := range []*store.PGStore{f.st, peer} {
			go func() { _, err := st.ClaimTerminalFileUpload(t.Context(), request); results <- err }()
		}
		success, used := 0, 0
		for i := 0; i < 2; i++ {
			switch err := <-results; {
			case err == nil:
				success++
			case errors.Is(err, store.ErrUploadGrantUsed):
				used++
			default:
				t.Fatalf("unexpected claim result: %v", err)
			}
		}
		if success != 1 || used != 1 {
			t.Fatalf("claim results %d/%d", success, used)
		}
		w1aPGAssert(t, f.db, "exactly one in-use grant and no ready job", `SELECT
		  (SELECT count(*)=1 FROM ops.terminal_file_pull_grants WHERE state='in_use')
		  AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE stage='ready')`)
		for _, sql := range []string{"UPDATE ops.terminal_file_pull_audit SET action=action", "DELETE FROM ops.terminal_file_pull_audit", "TRUNCATE ops.terminal_file_pull_audit"} {
			if _, err := f.db.ExecContext(t.Context(), sql); err == nil {
				t.Fatalf("audit allowed mutation: %s", sql)
			}
		}
	})
	t.Run("upload-preview-legacy-isolation-slow-download-and-revoke", func(t *testing.T) {
		f := newW1cFixture(t)
		seedW1dOperator(t, f, w1dPGOperator)
		f.capability(t, true)
		flow := w1dTestFlow{store: f.st, actor: w1dPGOperator, device: w1cFixtureDevice, policy: f.policy.ID}
		body := bytes.Repeat([]byte("synthetic data\n"), 4000)
		job, cmd := flow.prepareRaw(t, body)
		files, _ := w1dTemporaryStorage(t)
		upload := NewTerminalFileUploadHandler(files, f.st)
		if wrong := w1aPGServe(upload, w1dUploadRequest(t, cmd, body, "wrong-device")); wrong.Code != http.StatusUnauthorized {
			t.Fatalf("wrong target %d", wrong.Code)
		}
		received := w1aPGServe(upload, w1dUploadRequest(t, cmd, body, job.DeviceID))
		if received.Code != http.StatusCreated {
			t.Fatalf("upload %d: %s", received.Code, received.Body.String())
		}
		if replay := w1aPGServe(upload, w1dUploadRequest(t, cmd, body, job.DeviceID)); replay.Code != http.StatusConflict {
			t.Fatalf("replay %d: %s", replay.Code, replay.Body.String())
		}
		srv := NewServer(f.st, NewConnectionManager(), "")
		srv.EnableUnifiedDashboard()
		if _, err := srv.EnableTerminalFilePull(files); err != nil {
			t.Fatal(err)
		}
		handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
		cookie := w1dCookie(t, f.st, w1dPGOperator)
		path := terminalFilePullManagementPath + "/" + job.PullID
		preview := w1aPGServe(handler, w1dManagementRequest(http.MethodGet, path+"/preview", cookie))
		if preview.Code != http.StatusOK || preview.Header().Get("Content-Type") != "application/json; charset=utf-8" ||
			preview.Header().Get("X-Content-Type-Options") != "nosniff" || preview.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(preview.Body.String(), `"truncated":true`) {
			t.Fatalf("preview %d %s", preview.Code, preview.Body.String())
		}
		read, err := f.st.GetTerminalFilePull(t.Context(), w1dPGOperator, job.PullID)
		if err != nil || read.ObjectKey == "" {
			t.Fatalf("published job unavailable: %v", err)
		}
		oldURL := "/api/v1/files/" + read.ObjectKey + "/download"
		old := w1dManagementRequest(http.MethodGet, oldURL, cookie)
		user, err := f.st.GetUserByUsername("admin")
		if err != nil {
			t.Fatal(err)
		}
		if legacy := w1aPGServe(SetupRouter(srv), old.WithContext(withUser(old.Context(), user))); legacy.Code != http.StatusNotFound {
			t.Fatalf("old release object route %d", legacy.Code)
		}
		b := &w1dBlockedWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), resume: make(chan struct{})}
		var once sync.Once
		unblock := func() { once.Do(func() { close(b.resume) }) }
		defer unblock()
		finished := make(chan struct{})
		go func() {
			handler.ServeHTTP(b, w1dManagementRequest(http.MethodGet, path+"/download", cookie))
			close(finished)
		}()
		select {
		case <-b.entered:
		case <-time.After(6 * time.Second):
			t.Fatal("download failed to enter stream")
		}
		peer := store.NewPGStore(pgtest.Peer(t, f.db))
		revokeCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		var revokeErr error
		if err := peer.WithScopeAuthorityContext(revokeCtx, true, func(held context.Context) {
			revokeErr = revokeW1dOperator(held, f.db, w1dPGOperator)
		}); err != nil || revokeErr != nil {
			t.Fatalf("blocked stream prevented revocation: %v / %v", err, revokeErr)
		}
		if denied := w1aPGServe(handler, w1dManagementRequest(http.MethodGet, path+"/download", cookie)); denied.Code != http.StatusForbidden {
			t.Fatalf("new download after revocation got %d", denied.Code)
		}
		unblock()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatal("authorized short download did not finish")
		}
		if b.Code != http.StatusOK || !bytes.Equal(b.Body.Bytes(), body) || b.Header().Get("Content-Disposition") == "" {
			t.Fatal("authorized short download changed")
		}
	})
	w1dLifecyclePG(t)
}

func TestTerminalFilePullLegacyMigrationPG(t *testing.T) {
	root, dsn := w1aPGFixture(t)
	w1dVerifyMigration(t, root, dsn)
}

func w1dVerifyMigration(t *testing.T, root *sql.DB, dsn string) {
	t.Helper()
	for i, name := range []string{"empty", "a257fe44", "8b65e3e7", "3ce1824d"} {
		t.Run("migration-"+name+"-twice", func(t *testing.T) {
			schema := fmt.Sprintf("w1d_migration_%d", i)
			db := w1aPGNamespace(t, root, dsn, schema)
			var baseline string
			switch name {
			case "a257fe44":
				baseline = w1aPGBaselineSQL(t)
			case "8b65e3e7", "3ce1824d":
				baseline = c5PGWave1aBaseline(t)
			}
			if name == "3ce1824d" {
				baseline += "\n" + string(policyFixture.mustRead(t))
			}
			if baseline != "" {
				w1aPGExec(t, db, baseline)
			}
			w1aPGLegacyInit(t, db)
			fingerprint := w1aPGFingerprintIn(t, db, schema)
			w1aPGLegacyInit(t, db)
			if fingerprint != w1aPGFingerprintIn(t, db, schema) {
				t.Fatal("second historical schema replay changed the catalog")
			}
			w1aPGAssert(t, db, "all 11 C-4 relations installed and empty", `SELECT
			  (SELECT count(*)=11 FROM pg_tables WHERE schemaname=current_schema() AND tablename IN
			  ('terminal_file_listings','terminal_file_listing_entries','terminal_file_pull_jobs','terminal_file_pull_grants',
			   'terminal_file_pull_job_entries','terminal_file_pull_idempotency','terminal_file_pull_dispatch',
			   'terminal_file_pull_receipts','terminal_file_pull_audit','terminal_file_pull_gc','terminal_file_pull_read_leases'))
			  AND NOT EXISTS(SELECT FROM terminal_file_pull_jobs)
			  AND NOT EXISTS(SELECT FROM terminal_file_pull_audit)`)
		})
	}
}
