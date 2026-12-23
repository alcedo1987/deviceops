//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

type fileACLBlockingStore struct {
	*store.PGStore
	beforeFile    func()
	beforeRelease func()
	beforeRevoke  func()
}

func (s *fileACLBlockingStore) CreateFile(f *store.File) error {
	if s.beforeFile != nil {
		s.beforeFile()
	}
	return s.PGStore.CreateFile(f)
}
func (s *fileACLBlockingStore) CreateReleaseDraft(ctx context.Context, r *store.ReleaseTask, batches []*store.ReleaseBatch, members map[string][]string) error {
	if s.beforeRelease != nil {
		s.beforeRelease()
	}
	return s.PGStore.CreateReleaseDraft(ctx, r, batches, members)
}
func (s *fileACLBlockingStore) ChangePrincipalAccessContext(ctx context.Context, id string, change store.PrincipalAccessChange) (*store.User, error) {
	if s.beforeRevoke == nil {
		return s.PGStore.ChangePrincipalAccessContext(ctx, id, change)
	}
	var user *store.User
	var mutationErr error
	err := s.PGStore.WithScopeAuthorityContext(ctx, true, func(held context.Context) {
		s.beforeRevoke()
		user, mutationErr = s.PGStore.ChangePrincipalAccessContext(held, id, change)
	})
	if err != nil {
		return nil, err
	}
	return user, mutationErr
}

var fileACLPGSocket = regexp.MustCompile(`^/private/tmp/deviceops-file-acl\.[A-Za-z0-9]+/socket$`)

func openFileACLFixture(t *testing.T, app string) *sql.DB {
	t.Helper()
	socket := os.Getenv("DEVICEOPS_FILE_ACL_TEST_SOCKET")
	if socket == "" {
		t.Skip("private Unix-only PostgreSQL fixture required")
	}
	if !fileACLPGSocket.MatchString(socket) {
		t.Fatal("invalid file ACL fixture socket")
	}
	for _, path := range []string{socket, filepath.Dir(socket)} {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			t.Fatal("file ACL fixture directory must be private")
		}
	}
	db, err := sql.Open("postgres", "host="+socket+" port=15432 dbname=deviceops_file_acl"+
		" user=deviceops_file_acl_app sslmode=disable connect_timeout=3 application_name="+app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var safe bool
	err = db.QueryRowContext(t.Context(), `SELECT current_database()='deviceops_file_acl'
	    AND current_user='deviceops_file_acl_app' AND inet_server_addr() IS NULL
	    AND current_setting('listen_addresses')='' AND NOT (rolsuper OR rolcreatedb OR rolcreaterole)
	    FROM pg_roles WHERE rolname = current_user`).Scan(&safe)
	if err != nil || !safe {
		t.Fatalf("unsafe PostgreSQL fixture: %v", err)
	}
	return db
}

func TestFileACLPG(t *testing.T) {
	db, peer := openFileACLFixture(t, "file_acl_gateway_a"), openFileACLFixture(t, "file_acl_gateway_b")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", dir)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var empty bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&empty); err != nil || !empty {
		t.Fatalf("expected empty private DB: %v", err)
	}
	if err := store.InitSchema(db); err != nil {
		t.Fatal(err)
	}

	// An artifact and draft without optional ACL/upgrade metadata must remain legible in the new schema.
	legacy := uuid.NewString()
	exec(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path)
		VALUES($1,'legacy-global.apk',11,'apk','synthetic','/fixture/historical/artifact')`, legacy)
	legacyTask := uuid.NewString()
	exec(`INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,created_by) VALUES($1,'legacy draft',$2,'apk','fixture')`, legacyTask, legacy)
	st := store.NewPGStore(db)
	task, err := st.GetReleaseTask(legacyTask)
	if err != nil || task.UpgradeKind != "" {
		t.Fatalf("legacy-format task has an unexpected upgrade kind: %v %v", task, err)
	}
	f, err := st.GetFileByID(legacy)
	if err != nil || f.ScopeMode != store.FileLegacyGlobal || f.OwnerUserID != "" ||
		f.Purpose != "" || f.Platform != "" || f.TargetModels != nil || f.ArtifactVersion != "" {
		t.Fatalf("legacy-format file has unexpected ACL or metadata: %v %v", f, err)
	}
	a, b := "file-acl-device-a", "file-acl-device-b"
	for _, id := range []string{a, b} {
		exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		  VALUES($1,'synthetic','lab','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, id)
	}
	tokens := fileACLSetup(t, st, a, b)
	router := func(s store.Store) http.Handler {
		srv := NewServer(s, nil, "http://dashboard.test")
		srv.EnableUnifiedDashboard()
		return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), s))
	}
	h := router(st)
	cookies := map[string]*http.Cookie{}
	for _, role := range []string{"opA", "multi", "global"} {
		cookies[role] = fileACLBrowserCookie(t, st, role)
	}
	upload := func(role, mode, key, value string) string {
		t.Helper()
		w := fileACLSend(h, fileACLUpload(t, "synthetic.apk", "apk", mode, key, value, tokens[role]))
		p001Status(t, w, 201)
		return fileACLResponseID(t, w, "file_id")
	}
	privateA := upload("opA", store.FileRestricted, fileACLKey, "A")
	upload("opB", store.FileRestricted, fileACLKey, "B")
	shared := upload("global", store.FileGlobalShared, "", "")
	for page, id := range []string{shared, privateA, ""} {
		path := fmt.Sprintf("/api/v1/files?file_type=apk&page_size=1&page=%d", page+1)
		w := p001Request(h, "GET", path, tokens["opA"], "", nil)
		p001Status(t, w, 200)
		var body struct {
			Total int
			Files []struct {
				ID string `json:"file_id"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Total != 2 {
			t.Fatalf("PG total must use the ACL filter: %s", w.Body)
		}
		if id == "" && len(body.Files) != 0 || id != "" && (len(body.Files) != 1 || body.Files[0].ID != id) {
			t.Fatalf("wrong PG page: %s", w.Body)
		}
	}
	p001Status(t, p001Request(h, "GET", "/api/v1/files/"+legacy, tokens["global"], "", nil), 200)
	p001Status(t, p001Request(h, "GET", "/api/v1/files/"+legacy, tokens["viewerA"], "", nil), 404)
	p001Status(t, fileACLDashboardDraft(h, cookies["opA"], fileACLReleaseBody(legacy, "ids", a)), 404)
	p001Status(t, fileACLDashboardDraft(h, cookies["global"], fileACLReleaseBody(legacy, "ids", a+","+b)), 201)
	p001Status(t, fileACLDashboardDraft(h, cookies["multi"], fileACLReleaseBody(privateA, "ids", a+","+b)), 403)
	t.Log("legacy migration idempotent, scoped total=2, stable pages=3, legacy global reuse verified")

	snapshot := func() [5]int {
		t.Helper()
		var counts [5]int
		err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM delivery.files),
			(SELECT count(*) FROM delivery.release_tasks), (SELECT count(*) FROM delivery.release_batches),
			(SELECT count(*) FROM delivery.release_batch_devices)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3])
		if err != nil {
			t.Fatal(err)
		}
		paths, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		counts[4] = len(paths)
		return counts
	}
	before := snapshot()
	if err := st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: b, Key: store.SuperSeedRoleKey, Value: store.SuperSeedRoleValue}); err != nil {
		t.Fatal(err)
	}
	p001Status(t, fileACLDashboardDraft(h, cookies["multi"], fileACLReleaseBody(privateA, "ids", a)), 403)
	if snapshot() != before {
		t.Fatal("out-of-partition seed left durable facts")
	}
	if err := st.DeleteDeviceLabel(ctx, b, store.SuperSeedRoleKey); err != nil {
		t.Fatal(err)
	}

	t.Run("draft-rollback", func(t *testing.T) {
		before := snapshot()
		exec(`ALTER TABLE delivery.release_batch_devices ADD CONSTRAINT fixture_reject_member
			CHECK (device_id <> 'file-acl-device-a') NOT VALID`)
		p001Status(t, fileACLDashboardDraft(h, cookies["opA"], fileACLReleaseBody(privateA, "ids", a)), 500)
		exec(`ALTER TABLE delivery.release_batch_devices DROP CONSTRAINT fixture_reject_member`)
		if snapshot() != before {
			t.Fatal("failed draft membership insert left a task or batch")
		}
	})

	waitBlocked := func(app string) {
		t.Helper()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			var waiting bool
			err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_locks l
				JOIN pg_stat_activity a USING(pid) WHERE l.locktype='advisory' AND NOT l.granted
				AND a.datname=current_database() AND a.application_name=$1)`, app).Scan(&waiting)
			if err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("expected a blocked second gateway", ctx.Err())
			case <-ticker.C:
			}
		}
	}
	for _, kind := range []string{"upload", "release"} {
		for _, revokeFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/revoke-first=%t", kind, revokeFirst), func(t *testing.T) {
				if err := st.UpsertUserLabelGrant(store.UserLabelGrant{UserID: "acl-opA", Key: fileACLKey, Value: "A"}); err != nil {
					t.Fatal(err)
				}
				old := snapshot()
				writeStore := &fileACLBlockingStore{PGStore: st}
				adminStore := &fileACLBlockingStore{PGStore: store.NewPGStore(peer)}
				entered, proceed := make(chan struct{}), make(chan struct{})
				var once sync.Once
				release := func() { once.Do(func() { close(proceed) }) }
				defer release()
				block := func() {
					close(entered)
					select {
					case <-proceed:
					case <-ctx.Done():
					}
				}
				if revokeFirst {
					adminStore.beforeRevoke = block
				} else if kind == "upload" {
					writeStore.beforeFile = block
				} else {
					writeStore.beforeRelease = block
				}
				writeHTTP, adminHTTP := router(writeStore), router(adminStore)
				writeDone, revokeDone := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
				var uploadRequest *http.Request
				if kind == "upload" {
					uploadRequest = fileACLUpload(t, "candidate.apk", "apk", store.FileRestricted, fileACLKey, "A", tokens["opA"])
				}
				writeRequest := func() {
					if kind == "upload" {
						writeDone <- fileACLSend(writeHTTP, uploadRequest)
					} else {
						writeDone <- fileACLDashboardDraft(writeHTTP, cookies["opA"], fileACLReleaseBody(privateA, "ids", a))
					}
				}
				revokeRequest := func() {
					revokeDone <- p001Request(adminHTTP, "POST", "/api/v1/ops/auth/revoke", tokens["global"],
						`{"user":"acl-opA","key":"file-acl-partition","value":"A"}`, nil)
				}
				if revokeFirst {
					go revokeRequest()
				} else {
					go writeRequest()
				}
				select {
				case <-entered:
				case resp := <-writeDone:
					t.Fatalf("write returned before lock gate: %d %s", resp.Code, resp.Body)
				case resp := <-revokeDone:
					t.Fatalf("revoke returned before lock gate: %d %s", resp.Code, resp.Body)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if revokeFirst {
					go writeRequest()
					waitBlocked("file_acl_gateway_a")
				} else {
					go revokeRequest()
					waitBlocked("file_acl_gateway_b")
				}
				release()
				p001Status(t, <-revokeDone, 200)
				wantCode, want := 403, old
				if !revokeFirst {
					wantCode = 201
					if kind == "upload" {
						want[0]++
						want[4]++
					} else {
						want[1]++
						want[2]++
						want[3]++
					}
				}
				p001Status(t, <-writeDone, wantCode)
				if got := snapshot(); got != want {
					t.Fatalf("denied or approved write changed unexpected facts: got=%v want=%v", got, want)
				}
				post := p001Request(h, "GET", "/api/v1/files", tokens["opA"], "", nil)
				p001Status(t, post, 403)
				if strings.Contains(post.Body.String(), privateA) {
					t.Fatal("revoked caller can still see scoped file")
				}
				t.Logf("independent gateway waited on authority lock, write=%d, revoke=200, persisted=%v", wantCode, !revokeFirst)
			})
		}
	}
	t.Run("phase1-metadata", func(t *testing.T) {
		cookies := dashboardReleaseTestSessions(t, st)
		management := phase1FileFixture(t, st)
		uploadArtifact := func(name, purpose, version string, extra map[string]string) string {
			t.Helper()
			fields := map[string]string{
				"scope_mode": store.FileRestricted, "scope_key": fileACLKey, "scope_value": "A",
				"purpose": purpose, "artifact_version": version,
			}
			for k, v := range extra {
				fields[k] = v
			}
			w := fileACLSend(management, phase1ArtifactUpload(t, cookies["operator"], name, fields))
			p001Status(t, w, 201)
			return fileACLResponseID(t, w, "file_id")
		}
		p001Status(t, fileACLSend(management, phase1ArtifactPatch(cookies["operator"], uuid.NewString(), `{"artifact_version":"1"}`)), 404)
		app := uploadArtifact("pg-phase1-app.apk", "business_app", " 7.12 ", nil)
		p001Status(t, fileACLSend(management, phase1ArtifactUpload(t, cookies["operator"], "pg-phase1-ota.bin", map[string]string{
			"scope_mode": store.FileRestricted, "scope_key": fileACLKey, "scope_value": "A",
			"purpose": "ota_firmware", "platform": "linux", "target_models": `["BOARD-PG"]`, "artifact_version": "3",
		})), 403)
		ota := uuid.NewString()
		w1aPGExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_type,file_size,sha256,storage_path,
			scope_mode,scope_key,scope_value,owner_user_id,purpose,platform,target_models,artifact_version)
			SELECT $1,'pg-phase1-ota.bin','system',file_size,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id,
				'ota_firmware','linux',ARRAY['BOARD-PG'],'3' FROM delivery.files WHERE file_id=$2`, ota, app)
		for _, mutation := range []string{`{"purpose":"installer_bundle","target_models":[]}`, `{"artifact_version":"4"}`, `{"platform":"windows"}`} {
			p001Status(t, fileACLSend(management, phase1ArtifactPatch(cookies["operator"], ota, mutation)), 403)
		}
		p001Status(t, fileACLSend(management, dashboardReleaseRequest("GET", consoleCatalogPrefix+"file-download?file_id="+ota, "", cookies["viewer"])), 404)
		p001Status(t, fileACLSend(management, dashboardReleaseRequest("GET", "/api/v1/files/"+ota+"/download", "", cookies["viewer"])), 404)
		p001Status(t, fileACLSend(management, dashboardReleaseRequest("GET", "/api/v1/files/"+ota+"/torrent", "", cookies["viewer"])), 404)
		p001Status(t, fileACLSend(management, dashboardReleaseRequest("POST", dashboardReleaseCreatePath,
			dashboardReleaseBody(ota, "system", "ids", a), cookies["operator"])), 400)
		for _, tc := range []struct {
			query string
			total float64
			file  string
		}{
			{"?purpose=business_app&platform=android&q=pg-phase1-app", 1, app},
			{"?purpose=ota_firmware&platform=linux&target_model=BOARD-PG", 1, ota},
			{"?purpose=ota_firmware&scope_mode=restricted&scope_key=" + fileACLKey + "&scope_value=B", 0, ""},
			{"?purpose=ota_firmware&target_model=board-pg", 0, ""},
		} {
			page := phase1DecodeResponse(t, fileACLSend(management, dashboardReleaseRequest("GET", phase1CatalogFiles+tc.query, "", cookies["viewer"])), 200)
			files := page["files"].([]any)
			if page["total"] != tc.total || len(files) != int(tc.total) ||
				tc.file != "" && files[0].(map[string]any)["file_id"] != tc.file {
				t.Fatalf("PG scope-filtered metadata page: %v", page)
			}
			if tc.file == ota && files[0].(map[string]any)["ota_trust_state"] != "legacy_unverified" {
				t.Fatal("legacy OTA row did not preserve its unverified classification")
			}
		}
		legacyPage := phase1DecodeResponse(t, fileACLSend(management, dashboardReleaseRequest("GET",
			phase1CatalogFiles+"?q="+legacy+"&purpose=business_app&platform=android", "", cookies["admin"])), 200)
		old := legacyPage["files"].([]any)
		if len(old) != 1 || old[0].(map[string]any)["purpose_source"] != "legacy_fallback" ||
			old[0].(map[string]any)["artifact_version"] != nil {
			t.Fatalf("PG migration fallback: %v", legacyPage)
		}
		for _, query := range []string{
			`UPDATE delivery.files SET platform=NULL,target_models=NULL WHERE file_id=$1`,
			`UPDATE delivery.files SET artifact_version=repeat('东',43) WHERE file_id=$1`,
		} {
			if _, err := db.ExecContext(ctx, query, ota); err == nil {
				t.Fatal("file metadata constraint accepted an invalid record")
			}
		}
		if _, err := db.ExecContext(ctx, `UPDATE delivery.release_tasks SET upgrade_kind='bogus' WHERE task_id=$1`, legacyTask); err == nil {
			t.Fatal("upgrade_kind constraint accepted an invalid kind")
		}
		request := dashboardReleaseBody(app, "apk", "ids", a)
		request = strings.TrimSuffix(request, "}") + `,"upgrade_kind":"business_app"}`
		draft := phase1DecodeResponse(t, fileACLSend(management, dashboardReleaseRequest("POST", dashboardReleaseCreatePath, request, cookies["operator"])), 201)
		id := draft["task_id"].(string)
		project := func(w *httptest.ResponseRecorder, nested string) map[string]any {
			body := phase1DecodeResponse(t, w, 200)
			return body[nested].(map[string]any)
		}
		beforePatch := project(fileACLSend(management, dashboardReleaseRequest("GET", dashboardReleaseCreatePath+"/"+id, "", cookies["viewer"])), "task")
		if beforePatch["upgrade_kind"] != "business_app" || beforePatch["artifact_version"] != "7.12" || beforePatch["file_name"] != "pg-phase1-app.apk" {
			t.Fatalf("PG did not persist or project the release binding: %v", beforePatch)
		}
		p001Status(t, fileACLSend(management, phase1ArtifactPatch(cookies["operator"], app, `{"purpose":"device_agent"}`)), 409)
		p001Status(t, fileACLSend(management, phase1ArtifactPatch(cookies["operator"], app, `{"artifact_version":"7.13"}`)), 200)

		// Verify the reference is rechecked after acquiring the file row lock.
		fileID := uploadArtifact("pg-phase1-lock.bin", "business_app", "", nil)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var locked string
		if err := tx.QueryRowContext(ctx, `SELECT file_id FROM delivery.files WHERE file_id=$1 FOR UPDATE`, fileID).Scan(&locked); err != nil {
			t.Fatal(err)
		}
		purpose := "device_agent"
		result := make(chan error, 1)
		go func() {
			_, err := store.NewPGStore(peer).UpdateFileMetadata(ctx, store.FileCatalogScope{Global: true}, fileID, store.FileMetadataPatch{
				Purpose: &purpose,
			})
			result <- err
		}()
		waitFileMetadataRowLock(t, ctx, db, result)
		if _, err := tx.ExecContext(ctx, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,upgrade_kind)
			VALUES($1,'locked fixture draft',$2,'system','business_app')`, uuid.NewString(), fileID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, store.ErrFileMetadataInUse) {
			t.Fatalf("metadata edit did not recheck the committed binding: %v", err)
		}
		after, err := st.GetFileByID(fileID)
		if err != nil || after.Purpose != "business_app" {
			t.Fatalf("conflicting metadata edit changed the file: %v %v", after, err)
		}

		// The converse race must also use the post-lock file metadata.
		fileID = uploadArtifact("pg-phase1-draft-lock.bin", "business_app", "", nil)
		edit, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer edit.Rollback()
		if _, err := edit.ExecContext(ctx, `UPDATE delivery.files
			SET purpose='ota_firmware',platform='linux',target_models=ARRAY['BOARD-PG'] WHERE file_id=$1`, fileID); err != nil {
			t.Fatal(err)
		}
		waitingDraft := &store.ReleaseTask{
			TaskID: uuid.NewString(), Name: "waiting fixture draft", FileID: fileID, FileType: "system",
			UpgradeKind: "business_app", Status: "draft", Strategy: "manual", BatchSize: 1, TotalBatches: 1,
		}
		go func() {
			result <- store.NewPGStore(peer).CreateReleaseDraft(ctx, waitingDraft, nil, nil)
		}()
		waitFileMetadataRowLock(t, ctx, db, result)
		if err := edit.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, store.ErrInvalidReleaseFileBinding) {
			t.Fatalf("draft did not validate the committed file metadata: %v", err)
		}
		if _, err := st.GetReleaseTask(waitingDraft.TaskID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("conflicting draft was persisted: %v", err)
		}
	})

}

func waitFileMetadataRowLock(t *testing.T, ctx context.Context, db *sql.DB, result <-chan error) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE
			datname=current_database() AND application_name='file_acl_gateway_b' AND wait_event_type='Lock')`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case err := <-result:
			t.Fatalf("worker returned before the file row lock: %v", err)
		case <-ctx.Done():
			t.Fatal("worker did not reach the file row lock", ctx.Err())
		case <-ticker.C:
		}
	}
}
