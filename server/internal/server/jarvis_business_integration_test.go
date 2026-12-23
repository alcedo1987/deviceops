//go:build integration

package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestBusinessJarvisPostgres(t *testing.T) {
	db := pgtest.OpenUnmigrated(t)
	for range 2 {
		if err := store.InitSchema(db); err != nil {
			t.Fatal(err)
		}
	}
	st := store.NewPGStore(db)
	const deviceA, deviceB = "jarvis-fixture-a", "jarvis-fixture-b"
	const newFile, oldFile = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const taskID, batchID = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	const label = "jarvis-fixture-site"
	digestA, digestB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,'fixture','test','','error',NOW(),'','{}',NOW(),'{}'),
		      ($2,'fixture','test','','online',NOW(),'','{}',NOW(),'{}')`, deviceA, deviceB)
	exec(`INSERT INTO fleet.label_keys(key,kind,controlled) VALUES($1,'dimension',true)`, label)
	exec(`INSERT INTO fleet.label_values(key,value) VALUES($1,'A'),($1,'B')`, label)
	exec(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,$3,'A'),($2,$3,'B')`, deviceA, deviceB, label)
	exec(`INSERT INTO fleet.projects(id,display_name,dimensions) VALUES('jarvis-fixture','Fixture',ARRAY[$1]::text[])`, label)
	exec(`INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
		VALUES('fixture-a',$1,NOW(),'software','medium','fixture A log',false),
		      ('fixture-b',$2,NOW(),'software','high','fixture B log',false)`, deviceA, deviceB)
	exec(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,owner_user_id)
		VALUES($1,'next.zip',1,'windows_app',$3,'fixture','global_shared','jarvis-admin'),
		      ($2,'prior.zip',1,'windows_app',$4,'fixture','global_shared','jarvis-admin')`, newFile, oldFile, digestA, digestB)
	exec(`INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,created_by) VALUES($1,'fixture',$2,'windows_app','jarvis-admin')`, taskID, newFile)
	exec(`INSERT INTO delivery.release_batches(task_id,batch_id,batch_number) VALUES($1,$2,1)`, taskID, batchID)
	exec(`INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id) VALUES($1,$2,$3)`, batchID, deviceA, newFile)

	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-business-recovery-fixture")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"A", "B"} {
		parts := []store.LabelValue{{Key: label, Value: value}}
		exec(`INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
			VALUES('jarvis-fixture',$1,$2)`, store.OrganizationNodeID("jarvis-fixture", parts), string(jarvisTestJSON(t, parts)))
	}
	cookies := make(map[string]*http.Cookie)
	for _, a := range []struct{ name, role, grant string }{
		{"admin", "admin", ""}, {"viewer", "viewer", "A"}, {"operator", "operator", "A"}, {"other", "operator", "B"},
	} {
		id := store.RBACProtectedUserID
		if a.grant != "" {
			id = "jarvis-" + a.name
			if err := st.CreateUser(store.User{ID: id, Username: id, Role: a.role,
				ScopeMode: store.ScopeRestricted, PasswordHash: "test-only"}); err != nil {
				t.Fatal(err)
			}
			parts := []store.LabelValue{{Key: label, Value: a.grant}}
			actions := []string{"device.read"}
			if a.name != "viewer" {
				actions = append(actions, "governance.read", "device.monitor.read", "release.read", "file.read")
			}
			grantJarvisFixtureRole(t, db, id, "jarvis-fixture", store.OrganizationNodeID("jarvis-fixture", parts), actions...)
		}
		session := sha256.Sum256([]byte("synthetic-jarvis-cookie-" + a.name))
		raw := hex.EncodeToString(session[:])
		exec(`INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
			VALUES($1,$2,clock_timestamp()+interval '1 hour',1,gen_random_uuid(),'browser')`, hashDashboardAuthToken(raw), id)
		cookies[a.name] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}

	srv := NewServer(st, nil, "https://dashboard.test")
	srv.EnableUnifiedDashboard()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	request := func(role, method, endpoint string, payload any, expected int) *httptest.ResponseRecorder {
		t.Helper()
		var raw string
		if payload != nil {
			raw = string(jarvisTestJSON(t, payload))
		}
		r := dashboardReleaseRequest(method, jarvisBusinessRoot+endpoint, raw, cookies[role])
		if method == "PUT" {
			r.Header.Set("Origin", "http://dashboard.test")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		w := fileACLSend(h, r)
		if w.Code != expected || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s as %s: status=%d response=%s", method, endpoint, role, w.Code, w.Body.String())
		}
		return w
	}
	cap := request("admin", "GET", "/capabilities", nil, 200)
	if !strings.Contains(cap.Body.String(), `"recovery_dispatch":false`) {
		t.Fatal("dispatch capability is inconsistent with the backend")
	}
	request("", "GET", "/capabilities", nil, 401)
	request("viewer", "GET", "/catalog", nil, 403)
	page := func(handler http.Handler, role, endpoint string, code int) *httptest.ResponseRecorder {
		t.Helper()
		w := fileACLSend(handler, dashboardReleaseRequest("GET", endpoint, "", cookies[role]))
		p001Status(t, w, code)
		return w
	}
	for _, endpoint := range []string{
		recoveryPreviewPath + "?view=recovery", recoveryPreviewPath + "?view=shadow",
		recoveryPreviewPath + "?view=canary", recoveryPreviewPath + "?view=catalog", multiEntryPage,
	} {
		w := page(h, "admin", endpoint, 200)
		if !strings.Contains(w.Body.String(), `name="deviceops-jarvis-business" content="1"`) {
			t.Fatalf("formal authorization marker missing on %s", endpoint)
		}
	}
	if w := page(h, "admin", recoveryPreviewPath, 200); !strings.Contains(w.Body.String(), `name="deviceops-unified"`) ||
		strings.Contains(w.Body.String(), `name="deviceops-recovery-standalone"`) {
		t.Fatal("formal Jarvis did not render the default shell")
	}
	page(h, "admin", multiEntryPage+"?id="+taskID+"&q=fixture&offset=100", 200)
	page(h, "admin", multiEntryPage+"?id=malformed", 404)
	page(h, "viewer", recoveryPreviewPath+"?view=catalog", 403)
	page(h, "", multiEntryPage, 401)
	for _, endpoint := range []string{multiEntryAPI, multiEntryTS, multiEntryShare, multiEntryPage + "/", multiEntryPage + "/missing"} {
		page(h, "admin", endpoint, 404)
	}
	request("viewer", "GET", "/catalog/tracks", nil, 403)
	request("viewer", "GET", "/catalog/signers", nil, 403)
	request("other", "GET", "/shadow/device-rules?device_id="+deviceA, nil, 404)
	request("viewer", "GET", "/shadow/device-rules?device_id="+deviceA, nil, 403)

	r := dashboardReleaseRequest("POST", jarvisBusinessRoot+"/recovery", "{}", cookies["admin"])
	r.Header.Set("Origin", "https://other.test")
	p001Status(t, fileACLSend(h, r), 403)
	tlsProxy := DashboardTLSProxyHandler("dashboard.test", h)
	r = dashboardReleaseRequest("POST", jarvisBusinessRoot+"/recovery", "{}", cookies["admin"])
	r.Header.Set("Origin", "https://dashboard.test")
	// The request passes authentication and the proxy origin check, reaching
	// the handler's request validation.
	p001Status(t, fileACLSend(tlsProxy, r), 400)
	bearer := "synthetic-jarvis-admin-bearer"
	exec(`INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '1 hour',1,gen_random_uuid(),'cli')`,
		hashBearerToken(bearer), store.RBACProtectedUserID)
	r = dashboardReleaseRequest("GET", jarvisBusinessRoot+"/capabilities", "", nil)
	r.Header.Set("Authorization", "Bearer "+bearer)
	p001Status(t, fileACLSend(h, r), 200)

	var job store.JarvisRecovery
	propose := map[string]any{"device_id": deviceA, "action": "reboot", "reason": "fixture proposal", "ttl_seconds": 900}
	request("viewer", "POST", "/recovery", propose, 403)
	jarvisTestRead(t, request("admin", "POST", "/recovery", propose, 201), &job)
	request("other", "GET", "/recovery/"+job.ID, nil, 404)
	request("viewer", "GET", "/recovery/"+job.ID+"/proposal", nil, 403)
	proposal := request("operator", "GET", "/recovery/"+job.ID+"/proposal", nil, 200).Body.Bytes()
	sha := sha256.Sum256(proposal)
	if hex.EncodeToString(sha[:]) != job.SHA256 {
		t.Fatal("proposal digest differs from the bytes returned")
	}
	approve := "/recovery/" + job.ID + "/approve"
	request("admin", "POST", approve, map[string]string{"proposal_sha256": digestB}, 409)
	jarvisTestRead(t, request("admin", "POST", approve, map[string]string{"proposal_sha256": job.SHA256}, 200), &job)
	if job.State != "APPROVED" || job.ApprovedBy != store.RBACProtectedUserID {
		t.Fatal("approval did not bind to the authenticated reviewer")
	}
	request("admin", "POST", approve, map[string]string{"proposal_sha256": job.SHA256}, 409)

	now := time.Now()
	signers := make(map[string]ed25519.PrivateKey)
	for _, purpose := range []string{"publisher", "observer"} {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		signers[purpose] = key
		request("admin", "POST", "/catalog/signers", store.JarvisSigner{Track: "fixture", KeyID: purpose, Purpose: purpose,
			PublicKey: pub, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(2 * time.Hour)}, 201)
	}
	signed := func(keyID, domain string, obj any) jarvisSigningBody {
		raw := jarvisTestJSON(t, obj)
		return jarvisSigningBody{Original: raw, Signature: ed25519.Sign(signers[keyID], append([]byte(domain), raw...))}
	}
	var prior, version store.JarvisCatalogEntry
	m := store.JarvisManifest{Track: "fixture", Sequence: 7, KeyID: "publisher", FileID: oldFile, Artifact: digestB, ExpiresAt: now.Add(time.Hour).Unix()}
	first := signed("publisher", store.JarvisManifestDomain, m)
	bad := first
	bad.Signature = make([]byte, ed25519.SignatureSize)
	request("admin", "POST", "/catalog", bad, 409)
	jarvisTestRead(t, request("admin", "POST", "/catalog", first, 201), &prior)
	m.Sequence, m.FileID, m.Artifact = 8, newFile, digestA
	latest := signed("publisher", store.JarvisManifestDomain, m)
	jarvisTestRead(t, request("admin", "POST", "/catalog", latest, 201), &version)
	request("admin", "POST", "/catalog", first, 409)
	request("admin", "GET", "/catalog/fixture/8/original", nil, 200)

	var plan store.JarvisCanary
	const canaryTitle = "终端灰度评审"
	spec := store.JarvisCanarySpec{TaskID: taskID, BatchID: batchID, Track: "fixture", Sequence: 8, RollbackSequence: 7,
		ManifestSHA: version.ManifestSHA, RollbackSHA: prior.ManifestSHA, MinSuccessPercent: 100, ObservationSecs: 60}
	request("operator", "POST", "/canary", spec, 403)
	if legacy := request("admin", "POST", "/canary", spec, 201); strings.Contains(legacy.Body.String(), `"title":`) {
		t.Fatal("canary without a title must omit the optional field")
	}
	for _, invalidTitle := range []string{strings.Repeat("验", 86), "灰度\x00评审"} {
		spec.Title = invalidTitle
		request("admin", "POST", "/canary", spec, 400)
	}
	spec.Title = "  " + canaryTitle + "  "
	jarvisTestRead(t, request("admin", "POST", "/canary", spec, 201), &plan)
	if plan.Title != canaryTitle {
		t.Fatalf("create title = %q, want %q", plan.Title, canaryTitle)
	}
	request("other", "GET", "/canary/"+plan.ID, nil, 404)
	var persisted store.JarvisCanary
	jarvisTestRead(t, request("operator", "GET", "/canary/"+plan.ID, nil, 200), &persisted)
	if persisted.Title != canaryTitle {
		t.Fatalf("persisted title = %q, want %q", persisted.Title, canaryTitle)
	}
	endpoint := "/canary/" + plan.ID + "/advance"
	jarvisTestRead(t, request("admin", "POST", endpoint, map[string]any{"state": "OBSERVING", "revision": 1}, 200), &plan)
	request("admin", "POST", endpoint, map[string]any{"state": "PASSED", "revision": plan.Revision}, 409)

	var rule store.JarvisShadowRule
	config := store.JarvisShadowRuleConfig{ProjectID: "jarvis-fixture", LabelKey: label, LabelValue: "A", Name: "device error",
		Predicate: "DEVICE_ERROR", WindowSecs: 120, Enabled: true}
	jarvisTestRead(t, request("admin", "POST", "/shadow/rules", config, 201), &rule)
	request("other", "POST", "/shadow/evaluate", map[string]string{"rule_id": rule.ID, "device_id": deviceB}, 403)
	var evaluation struct{ Event store.JarvisShadowEvent }
	jarvisTestRead(t, request("admin", "POST", "/shadow/evaluate", map[string]string{"rule_id": rule.ID, "device_id": deviceA}, 200), &evaluation)
	if evaluation.Event.State != "ACTIONABLE" {
		t.Fatal("device error did not create actionable observation")
	}
	request("other", "GET", "/shadow/events/"+evaluation.Event.ID, nil, 404)
	request("admin", "POST", "/shadow/events/"+evaluation.Event.ID+"/recovery", map[string]any{
		"action": "reboot", "reason": "review observation", "ttl_seconds": 120}, 201)
	request("admin", "POST", "/shadow/events/"+evaluation.Event.ID+"/state", map[string]any{"state": "RESOLVED", "revision": 1}, 409)
	request("admin", "POST", "/shadow/events/"+evaluation.Event.ID+"/state", map[string]any{"state": "RESOLVED", "revision": 2}, 200)
	request("admin", "PUT", "/shadow/rules/"+rule.ID, map[string]bool{"enabled": false}, 200)
	testBusinessJarvisShadowProjectRoot(t, request, exec, deviceA, deviceB, label, rule)

	exec(`UPDATE jarvis.canary_plans SET observing_at=NOW()-interval '2 minutes' WHERE id=$1`, plan.ID)
	exec(`UPDATE fleet.devices SET status='online' WHERE id=$1`, deviceA)
	exec(`UPDATE delivery.release_batch_devices SET status='installed',installed_at=NOW()-interval '80 seconds' WHERE batch_id=$1`, batchID)
	exec(`INSERT INTO telemetry.device_telemetry_samples(device_id,received_at,source) VALUES($1,NOW()-interval '10 seconds','agent_report')`, deviceA)
	health := store.JarvisCanaryHealth{PlanID: plan.ID, Revision: plan.Revision, ManifestSHA: version.ManifestSHA,
		RollbackSHA: prior.ManifestSHA, KeyID: "observer", ObservedAt: time.Now().Add(-5 * time.Second).Unix(), Healthy: []string{deviceA}}
	proof := signed("observer", store.JarvisCanaryHealthDomain, health)
	jarvisTestRead(t, request("admin", "POST", endpoint, map[string]any{"state": "PASSED", "revision": plan.Revision,
		"original": proof.Original, "signature": proof.Signature}, 200), &plan)
	if plan.Evidence == nil || plan.Evidence.Healthy != 1 {
		t.Fatal("canary did not retain signed observation")
	}
	request("admin", "GET", "/canary/"+plan.ID+"/evidence", nil, 200)

	var incident store.JarvisIncident
	jarvisTestRead(t, request("admin", "POST", "/incidents", map[string]string{"device_id": deviceA, "title": "fixture check"}, 201), &incident)
	request("admin", "PUT", "/incidents/"+incident.ID+"/links", map[string]any{"revision": 1,
		"recovery_id": job.ID, "canary_id": plan.ID, "shadow_id": evaluation.Event.ID}, 200)
	detail := request("operator", "GET", "/incidents/"+incident.ID, nil, 200).Body.String()
	for _, want := range []string{`"canary"`, `"recovery"`, `"shadow_oncall"`, "fixture A log"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("missing incident evidence: %s", want)
		}
	}
	if strings.Contains(detail, "fixture B log") {
		t.Fatal("incident included logs from a different device")
	}
	request("other", "GET", "/incidents/"+incident.ID, nil, 404)
	request("operator", "GET", "/incidents?q=fixture", nil, 200)
	request("other", "GET", "/incidents", nil, 200)

	withdrawal := signed("publisher", store.JarvisWithdrawalDomain,
		store.JarvisWithdrawal{Track: "fixture", Sequence: 8, ManifestSHA: version.ManifestSHA, Reason: "fixture retirement"})
	request("admin", "POST", "/catalog/fixture/8/withdraw", withdrawal, 200)
	request("admin", "POST", "/catalog", latest, 409)
	request("admin", "POST", "/canary", spec, 409)

	lab := NewServer(st, nil, "https://dashboard.test")
	lab.EnableUnifiedDashboard()
	lab.EnableLabRecoveryDashboard(labrecovery.NewJobs(nil))
	lab.EnableLabRecoveryPreview()
	closed := lab.WithRecoveryNavigation(AuthMiddleware(SetupRouter(lab), st))
	req := dashboardReleaseRequest("GET", jarvisBusinessRoot+"/capabilities", "", cookies["admin"])
	p001Status(t, fileACLSend(closed, req), 404)
	const formalMarker = `name="deviceops-jarvis-business" content="1"`
	fallback := page(closed, "admin", recoveryPreviewPath+"?view=recovery", 200)
	if !strings.Contains(fallback.Body.String(), `name="deviceops-unified" content="1"`) ||
		strings.Contains(fallback.Body.String(), formalMarker) {
		t.Fatal("legacy recovery landing must use the non-business shell")
	}
	standalone := page(closed, "admin", recoveryPreviewPath+"?view=recovery&event_id=fixture", 200)
	if !strings.Contains(standalone.Body.String(), `name="deviceops-recovery-standalone" content="1"`) ||
		strings.Contains(standalone.Body.String(), formalMarker) {
		t.Fatal("legacy recovery deep link must keep its isolated mode")
	}
	page(closed, "admin", multiEntryPage, 404)
	exerciseJarvisRebootTLS(t, db, st, cookies, job, deviceB)
	t.Run("Browser", func(t *testing.T) {
		testBusinessJarvisBrowser(t, db, st, deviceA, batchID)
	})
	t.Run("PartialTelemetryPersistence", func(t *testing.T) {
		ctx := t.Context()
		const id = "jarvis-fixture-partial-telemetry"
		if _, err := db.ExecContext(ctx, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES($1,'fixture','test','','online',NOW(),'','{}',NOW(),'{}')`, id); err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateDeviceCapabilities(id, device.DeviceCapability{SupportedFeatures: []string{"heartbeat_metrics"}}); err != nil {
			t.Fatal(err)
		}
		grpc := NewDeviceGRPCServer(st, nil)
		for _, cpuPresent := range []bool{false, true} {
			resp, err := grpc.ReportStatus(ctx, &v1.StatusReport{DeviceId: id, Metrics: &v1.DeviceMetrics{
				MemoryPercent: 31.5, DiskPercent: 22, NetworkTxBytes: 960,
				TelemetryPresence: &v1.DeviceMetricsPresence{
					CpuPercent: cpuPresent, MemoryPercent: true, DiskPercent: true,
					NetworkRxBytes: true, NetworkTxBytes: true, UptimeSeconds: true,
				},
			}})
			if err != nil || !resp.GetAccepted() {
				t.Fatalf("ReportStatus = %v, %v", resp, err)
			}
		}
		rows, err := st.ListDeviceTelemetrySince(ctx, id, time.Now().Add(-time.Minute))
		if err != nil || len(rows) != 2 {
			t.Fatalf("telemetry rows = %d, %v", len(rows), err)
		}
		if rows[0].CPUPercent != nil || rows[1].CPUPercent == nil || *rows[1].CPUPercent != 0 {
			t.Fatalf("missing CPU and measured zero must be distinct: first=%+v second=%+v", rows[0], rows[1])
		}
		for _, got := range rows {
			if got.MemoryPercent == nil || *got.MemoryPercent != 31.5 || got.DiskPercent == nil || *got.DiskPercent != 22 ||
				got.NetworkRxBytes == nil || *got.NetworkRxBytes != 0 || got.NetworkTxBytes == nil || *got.NetworkTxBytes != 960 ||
				got.UptimeSeconds == nil || *got.UptimeSeconds != 0 {
				t.Fatalf("incomplete telemetry row: %+v", got)
			}
		}
	})
}

func testBusinessJarvisShadowProjectRoot(
	t *testing.T,
	request func(string, string, string, any, int) *httptest.ResponseRecorder,
	exec func(string, ...any),
	deviceA, deviceB, firstDimension string,
	leaf store.JarvisShadowRule,
) {
	t.Helper()
	const (
		secondDimension = "jarvis-fixture-building"
		unusedDimension = "jarvis-fixture-unused"
		freeLabel       = "jarvis-fixture-free"
		deviceC         = "jarvis-fixture-c"
		tagOnly         = "jarvis-fixture-tags-only"
		freeLabelOnly   = "jarvis-fixture-free-only"
	)
	exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,'fixture','test','','error',NOW(),'','{}',NOW(),'{}'),
		      ($2,'fixture','test','','error',NOW(),'','{}',NOW(),'{}'),
		      ($3,'fixture','test','','error',NOW(),'','{}',NOW(),'{}')`, deviceC, tagOnly, freeLabelOnly)
	exec(`INSERT INTO fleet.label_keys(key,kind,controlled) VALUES($1,'dimension',true),($2,'dimension',false),($3,'free',false)`,
		secondDimension, unusedDimension, freeLabel)
	exec(`INSERT INTO fleet.label_values(key,value) VALUES($1,'east')`, secondDimension)
	exec(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,$4,'east'),($2,$4,'east'),($3,$5,'east')`,
		deviceB, deviceC, freeLabelOnly, secondDimension, freeLabel)
	exec(`INSERT INTO fleet.device_tags(device_id,tag) VALUES($1,$2)`, tagOnly, firstDimension)
	exec(`UPDATE fleet.projects SET dimensions=ARRAY[$1,$2,$3]::text[] WHERE id=$4`, firstDimension, secondDimension, freeLabel, leaf.ProjectID)
	exec(`INSERT INTO fleet.projects(id,display_name,dimensions) VALUES
		('fixture-no-devices','Empty',ARRAY[$1]::text[]),('fixture-no-dimensions','Zero dimensions',ARRAY[]::text[])`, unusedDimension)

	create := func(project, key, value, name string, enabled bool) store.JarvisShadowRule {
		t.Helper()
		var rule store.JarvisShadowRule
		config := store.JarvisShadowRuleConfig{ProjectID: project, LabelKey: key, LabelValue: value, Name: name,
			Predicate: "DEVICE_ERROR", WindowSecs: 60, Enabled: enabled}
		jarvisTestRead(t, request("admin", "POST", "/shadow/rules", config, 201), &rule)
		if rule.ProjectID != project || rule.LabelKey != key || rule.LabelValue != value {
			t.Fatalf("incorrect rule scope projection: %+v", rule)
		}
		return rule
	}
	global := create("", "", "", "fixture global", true)
	var root store.JarvisShadowRule
	jarvisTestRead(t, request("admin", "POST", "/shadow/rules", map[string]any{
		"project_id": leaf.ProjectID, "name": "fixture root", "predicate": "DEVICE_ERROR", "window_seconds": 60, "enabled": true,
	}, 201), &root)
	if root.ProjectID != leaf.ProjectID || root.LabelKey != "" || root.LabelValue != "" {
		t.Fatalf("project root response lost its scope: %+v", root)
	}
	empty := create("fixture-no-devices", "", "", "fixture empty root", true)
	zero := create("fixture-no-dimensions", "", "", "fixture zero-dimension root", true)
	disabled := create(leaf.ProjectID, "", "", "fixture disabled root", false)
	controlledLeaf := create(leaf.ProjectID, secondDimension, "east", "controlled concrete rule", true)

	badScopes := [][3]string{
		{"missing-project", "", ""}, {"", firstDimension, "A"}, {"", firstDimension, ""}, {"", "", "A"},
		{leaf.ProjectID, firstDimension, ""}, {leaf.ProjectID, "", "A"}, {" ", "", ""},
		{leaf.ProjectID + " ", "", ""}, {leaf.ProjectID, "\t", "\n"}, {leaf.ProjectID, " " + firstDimension, "A"},
		{leaf.ProjectID, firstDimension, "A\u00a0"}, {leaf.ProjectID, secondDimension, "unregistered"},
		{leaf.ProjectID, unusedDimension, "A"}, {leaf.ProjectID, freeLabel, "east"},
	}
	for _, scope := range badScopes {
		w := request("admin", "POST", "/shadow/rules", store.JarvisShadowRuleConfig{
			ProjectID: scope[0], LabelKey: scope[1], LabelValue: scope[2], Name: "invalid scope",
			Predicate: "DEVICE_ERROR", WindowSecs: 60,
		}, 400)
		if !strings.Contains(w.Body.String(), `"error":"BAD_REQUEST"`) {
			t.Fatalf("invalid scope %q did not return BAD_REQUEST: %s", scope, w.Body.String())
		}
	}

	rules := func(role, id string, want ...store.JarvisShadowRule) {
		t.Helper()
		var result struct{ Rules []store.JarvisDeviceRule }
		w := request(role, "GET", "/shadow/device-rules?device_id="+id, nil, 200)
		jarvisTestRead(t, w, &result)
		if len(result.Rules) != len(want) || strings.Contains(w.Body.String(), `"project_id"`) {
			t.Fatalf("wrong device rule projection for %s: %s", id, w.Body.String())
		}
		for _, expected := range want {
			var found bool
			for _, actual := range result.Rules {
				found = found || (expected.ID == actual.ID && expected.Name == actual.Name)
			}
			if !found {
				t.Fatalf("rule %q missing from device %s", expected.Name, id)
			}
		}
	}
	evaluate := func(role string, rule store.JarvisShadowRule, id string, status int, wantMatch bool) string {
		t.Helper()
		w := request(role, "POST", "/shadow/evaluate", map[string]string{"rule_id": rule.ID, "device_id": id}, status)
		if status == 200 {
			var result struct {
				Matched bool
				Event   *store.JarvisShadowEvent
			}
			jarvisTestRead(t, w, &result)
			if result.Matched != wantMatch || (result.Event != nil) != wantMatch ||
				(result.Event != nil && (result.Event.DeviceID != id || result.Event.RuleID != rule.ID)) {
				t.Fatalf("unexpected evaluation for %s: %s", id, w.Body.String())
			}
		}
		return w.Body.String()
	}
	rules("operator", deviceA, global, root)              // First dimension only.
	rules("admin", deviceB, global, root, controlledLeaf) // Matches both dimensions, once.
	rules("admin", deviceC, global, root, controlledLeaf) // Second dimension only.
	rules("admin", tagOnly, global)
	rules("admin", freeLabelOnly, global)
	evaluate("admin", root, deviceA, 200, true)
	evaluate("admin", root, deviceB, 200, false) // Applicable rule, unmet predicate.
	evaluate("admin", root, deviceC, 200, true)
	evaluate("admin", global, tagOnly, 200, true)
	evaluate("admin", root, tagOnly, 404, false)
	evaluate("admin", root, freeLabelOnly, 404, false)
	for _, unavailable := range []store.JarvisShadowRule{empty, zero, disabled} {
		evaluate("admin", unavailable, deviceA, 404, false)
	}
	request("viewer", "GET", "/shadow/device-rules?device_id="+deviceA, nil, 403)
	evaluate("viewer", root, deviceA, 403, false)
	request("operator", "GET", "/shadow/rules", nil, 403)
	request("operator", "PUT", "/shadow/rules/"+root.ID, map[string]bool{"enabled": false}, 403)
	missing := request("operator", "GET", "/shadow/device-rules?device_id=missing-device", nil, 404).Body.String()
	if outside := request("operator", "GET", "/shadow/device-rules?device_id="+deviceB, nil, 404).Body.String(); outside != missing {
		t.Fatal("cross-scope picker disclosed device existence")
	}
	if outside := evaluate("operator", root, deviceB, 403, false); outside != evaluate("operator", root, "missing-device", 403, false) {
		t.Fatal("cross-scope evaluation disclosed device existence")
	}
	exec(`DELETE FROM fleet.device_labels WHERE device_id=$1 AND key=$2`, deviceC, secondDimension)
	rules("admin", deviceC, global)
	evaluate("admin", root, deviceC, 404, false)

	// A historical concrete rule still matches its exact device label after the
	// dictionary kind changes. Only the new project-root branch rechecks kind.
	exec(`UPDATE fleet.label_keys SET kind='free' WHERE key=$1`, firstDimension)
	request("admin", "PUT", "/shadow/rules/"+leaf.ID, map[string]bool{"enabled": true}, 200)
	rules("admin", deviceA, global, leaf)
	evaluate("admin", root, deviceA, 404, false)
	evaluate("admin", leaf, deviceA, 200, true)
	request("admin", "PUT", "/shadow/rules/"+leaf.ID, map[string]bool{"enabled": false}, 200)
	exec(`UPDATE fleet.label_keys SET kind='dimension' WHERE key=$1`, firstDimension)
}

func jarvisTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func jarvisTestRead(t *testing.T, w *httptest.ResponseRecorder, dest any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), dest); err != nil {
		t.Fatal(err)
	}
}
