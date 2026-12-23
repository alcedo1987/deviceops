//go:build integration

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestWave3EOTAHTTPPartitionBoundariesPG(t *testing.T) {
	db := pgtest.Open(t)
	ctx := t.Context()
	pg := store.NewPGStore(db)
	const admin = "wave3e-ota-admin"
	const scopeA = "wave3e-ota-operator-a"
	const scopeB = "wave3e-ota-operator-b"
	const part = "wave3e-ota-region"
	const password = "synthetic-only-unused-password-hash"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-fixture-administrator")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	cookies := map[string]*http.Cookie{}
	for _, id := range []string{admin, scopeA, scopeB} {
		role, scope := "operator", store.ScopeRestricted
		if id == admin {
			role, scope = "admin", store.ScopeGlobal
		}
		if err := pg.CreateUser(store.User{ID: id, Username: id, Role: role, ScopeMode: scope, PasswordHash: password}); err != nil {
			t.Fatal(err)
		}
		key := sha256.Sum256([]byte(id))
		value := hex.EncodeToString(key[:])
		if err := pg.CreateHumanLoginToken(ctx, store.AuthToken{TokenHash: hashDashboardAuthToken(value), UserID: id,
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, password); err != nil {
			t.Fatal(err)
		}
		cookies[id] = &http.Cookie{Name: dashboardAuthCookieName, Value: value}
	}
	w1aPGExec(t, db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES($1,'dimension',true)`, part)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES($1,'A'),($1,'B')`, part)
	const project = "wave3e-ota-regions"
	nodeA := store.OrganizationNodeID(project, []store.LabelValue{{Key: part, Value: "A"}})
	nodeB := store.OrganizationNodeID(project, []store.LabelValue{{Key: part, Value: "B"}})
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'OTA controlled partitions',ARRAY[$2]::text[])`, project, part)
	for _, node := range [][2]string{{nodeA, "A"}, {nodeB, "B"}} {
		path, err := json.Marshal([]store.LabelValue{{Key: part, Value: node[1]}})
		if err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path) VALUES($1,$2,$3::jsonb)`,
			project, node[0], string(path))
	}
	operatorRole, adminRole := uuid.NewString(), uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'wave3e OTA operations'),($2,'wave3e OTA administration')`, operatorRole, adminRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) SELECT $1,action FROM iam.rbac_actions
		WHERE action IN ('device.read','ota.read','ota.job.preview','ota.job.create','ota.stop')`, operatorRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) SELECT $1,action FROM iam.rbac_actions
		WHERE action IN ('ota.read','ota.artifact.publish','ota.artifact.revoke')`, adminRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,'device_node',$6,$7),($3,$2,'device_node',$6,$8),($4,$5,'global','','')`,
		scopeA, operatorRole, scopeB, admin, adminRole, project, nodeA, nodeB)

	now := time.Now().UTC().Truncate(time.Second)
	blob := []byte(otaFixtureHeader + "wave3e synthetic partition payload")
	m, trust, _, _ := otaArtifactFixture(t, blob)
	m.ValidFromMS, m.ValidUntilMS = now.Add(-time.Minute).UnixMilli(), now.Add(5*time.Minute).UnixMilli()
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_signers(environment,key_id,public_key,valid_from,valid_until)
		VALUES('fixture',$1,$2,$3,$4)`, trust.KeyID, trust.PublicKey, now.Add(-time.Hour), now.Add(time.Hour))
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_profiles(profile_id,revision,platform,arch,model_code,hw_revision,adapter_code,
		native_recovery,required_free_bytes,requires_external_power,min_release_seq,policy_digest)
		VALUES($1,1,$2,$3,$4,$5,'fixture_v1','NONE',1024,false,9,decode(repeat('aa',32),'hex'))`,
		m.ProfileID, m.Platform, m.Arch, m.Model, m.HardwareRevision)
	srv := NewServer(pg, nil, w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	cleanup, err := srv.EnableFixtureOTA(t.TempDir()+"/objects", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	send := func(method, path, actor, ct, body string, mutate bool, want int) []byte {
		t.Helper()
		r := w1aPGRequest(method, path, body, cookies[actor])
		if method == http.MethodPost {
			r.Header.Set("Origin", w1aPGOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", ct)
		}
		if mutate {
			r.Header.Set("Idempotency-Key", uuid.NewString())
		}
		w := w1aPGServe(handler, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s HTTP %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w.Body.Bytes()
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	upload := func(partition string) string {
		t.Helper()
		manifest := m
		manifest.ArtifactID, manifest.ScopeMode, manifest.ScopeKey, manifest.ScopeValue = uuid.NewString(), store.FileRestricted, part, partition
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(key, append([]byte(otaManifestDomain), raw...))
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		for _, field := range []struct {
			name string
			raw  []byte
		}{{"manifest", raw}, {"signature", signature}, {"blob", blob}} {
			out, err := writer.CreateFormFile(field.name, field.name+".fixture")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = out.Write(field.raw); err != nil {
				t.Fatal(err)
			}
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		send(http.MethodPost, otaManagementPath+"/artifacts", admin, writer.FormDataContentType(), body.String(), true, http.StatusCreated)
		return manifest.ArtifactID
	}
	fileA, fileB := upload("A"), upload("B")
	ordinary := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_type,file_size,sha256,storage_path,
			scope_mode,owner_user_id,purpose,platform)
		VALUES($1,'wave3e-ordinary.bin','system',1,repeat('a',64),'fixture-only','global_shared',$2,'installer_bundle','linux')`, ordinary, admin)
	for _, patch := range []struct{ file, body string }{
		{fileA, `{"artifact_version":"3.0"}`},
		{fileA, `{"purpose":"installer_bundle","target_models":[]}`},
		{ordinary, `{"purpose":"ota_firmware","platform":"linux","target_models":["fixture-board"]}`},
	} {
		r := w1aPGRequest(http.MethodPatch, phase1CatalogFiles+"?file_id="+patch.file, patch.body, cookies[admin])
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		p001Status(t, w1aPGServe(handler, r), http.StatusForbidden)
	}
	for _, action := range []string{"download", "torrent"} {
		p001Status(t, w1aPGServe(handler, w1aPGRequest(http.MethodGet, "/api/v1/files/"+fileA+"/"+action, "", cookies[admin])), http.StatusNotFound)
	}
	w1aPGAssert(t, db, "generic metadata paths preserved signed purpose and ordinary purpose",
		`SELECT EXISTS(SELECT FROM delivery.files WHERE file_id=$1 AND purpose='ota_firmware' AND artifact_version='2.0')
		AND EXISTS(SELECT FROM delivery.files WHERE file_id=$2 AND purpose='installer_bundle')`, fileA, ordinary)
	const deviceA = "wave3e-ota-fixture-a"
	const deviceB = "wave3e-ota-fixture-b"
	const issuer = "wave3e-ota-synthetic-issuer"
	token := strings.Repeat("a", 64)
	identity := sha256.Sum256([]byte(token))
	if err = pg.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{ID: issuer,
		SecretHash: store.HashInstallerKey("wave3e synthetic"), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct{ id, region string }{{deviceA, "A"}, {deviceB, "B"}} {
		w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,
			platform,os_arch,capabilities,capabilities_received_at,token)
			VALUES($1,'Synthetic','','','online',now(),'1.0','{}',now(),'{}',$2,$3,
				'{"protoVersion":1,"supportedFeatures":["ota_v1"]}',now(),$4)`, entry.id, m.Platform, m.Arch, token)
		w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,
			device_token,platform,approved_at) VALUES($1,'wave3e-hardware',$2,'active','913417',$3,$4,now())`,
			entry.id, issuer, token, m.Platform)
		w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source) VALUES($1,$2,$3,'manual')`, entry.id, part, entry.region)
		w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_fixture_devices(device_id,profile_id,profile_revision,enrollment_id,enrollment_approved_at,
			enrollment_token_sha256,installed_version,boot_ref,observed_at,free_bytes,externally_powered,is_idle,certificate_sha256)
			SELECT device_id,$2,1,id,approved_at,$3,'1.0',decode(repeat('aa',32),'hex'),now(),4096,true,true,decode(repeat('bb',32),'hex')
			FROM fleet.device_enrollments WHERE device_id=$1`, entry.id, m.ProfileID, identity[:])
	}
	mustJSON := func(raw []byte) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	artifacts := otaManagementPath + "/artifacts"
	jobs := otaManagementPath + "/jobs"
	for _, c := range []struct{ actor, own, hidden string }{{scopeA, fileA, fileB}, {scopeB, fileB, fileA}} {
		out := mustJSON(send(http.MethodGet, artifacts+"?limit=1", c.actor, "", "", false, http.StatusOK))
		list := out["items"].([]any)
		if len(list) != 1 || list[0].(map[string]any)["file_id"] != c.own || out["next_after"] != nil {
			t.Fatalf("restricted artifact list disclosed other partition or count: %v", out)
		}
		send(http.MethodGet, artifacts+"/"+c.hidden, c.actor, "", "", false, http.StatusNotFound)
		send(http.MethodGet, artifacts+"?after="+c.hidden, c.actor, "", "", false, http.StatusNotFound)
	}
	jobInput := func(file string, ids ...string) map[string]any {
		return map[string]any{"file_id": file, "device_ids": ids, "window_start": now.Add(-10 * time.Second).Format("2006-01-02T15:04:05-07:00"),
			"window_end": now.Add(time.Minute).Format("2006-01-02T15:04:05-07:00"), "iana_zone": "UTC", "batch_size": 1}
	}
	postJob := func(path, actor string, input map[string]any, mutate bool, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return send(http.MethodPost, path, actor, "application/json", string(raw), mutate, want)
	}
	aPreview := mustJSON(postJob(jobs+"/preview", scopeA, jobInput(fileA, deviceA), false, http.StatusOK))
	targets, ok := aPreview["targets"].([]any)
	if !ok || len(targets) != 1 || targets[0].(map[string]any)["device_id"] != deviceA {
		t.Fatalf("expected the authorized target only: %v", aPreview)
	}
	postJob(jobs+"/preview", scopeA, jobInput(fileB, deviceA), false, http.StatusNotFound)
	postJob(jobs+"/preview", scopeA, jobInput(fileA, deviceA, deviceB), false, http.StatusNotFound)
	postJob(jobs+"/preview", scopeA, jobInput(fileA, deviceB), false, http.StatusNotFound)

	bDraft := jobInput(fileB, deviceB)
	bDraft["preview_digest"] = mustJSON(postJob(jobs+"/preview", scopeB, bDraft, false, http.StatusOK))["preview_digest"]
	bJob := mustJSON(postJob(jobs, scopeB, bDraft, true, http.StatusCreated))["job_id"].(string)
	list := mustJSON(send(http.MethodGet, jobs, scopeA, "", "", false, http.StatusOK))
	if len(list["items"].([]any)) != 0 || list["next_after"] != nil {
		t.Fatalf("out-of-scope job appeared in collection: %v", list)
	}
	send(http.MethodGet, jobs+"/"+bJob, scopeA, "", "", false, http.StatusNotFound)
	send(http.MethodGet, jobs+"/"+bJob+"/targets/"+deviceB, scopeA, "", "", false, http.StatusNotFound)
	send(http.MethodGet, jobs+"?after="+bJob, scopeA, "", "", false, http.StatusNotFound)
	postJob(jobs+"/"+bJob+"/stop", scopeA, map[string]any{"expected_job_version": "1", "reason_code": "OPERATOR_STOP"}, true, http.StatusNotFound)
	w1aPGAssert(t, db, "scope denials did not create inventory, audit, or dispatch",
		`SELECT (SELECT count(*) FROM delivery.terminal_ota_artifacts)=2
		  AND (SELECT count(*) FROM delivery.terminal_ota_jobs)=1
		  AND (SELECT count(*) FROM delivery.terminal_ota_audit)=3
		  AND (SELECT count(*) FROM delivery.terminal_ota_idempotency)=3
		  AND NOT EXISTS (SELECT FROM delivery.terminal_ota_outbox)`)
}
