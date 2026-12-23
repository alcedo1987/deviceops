//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const (
	wave3eMoleDevice      = "wave3e-mole-target"
	wave3eMoleHidden      = "wave3e-mole-hidden"
	wave3eMoleAdmin       = "wave3e-mole-admin"
	wave3eMoleOwner       = "wave3e-mole-operator"
	wave3eMoleAlias       = "MoleFixturePrivateProcessAlias"
	wave3eMoleProject     = "wave3e-mole-project"
	wave3eMoleEastBinding = "7c2cf055-f6a7-4229-94cc-cad031af15fc"
)

func wave3eMoleFixture(t *testing.T) (*store.PGStore, *sql.DB, *http.Cookie) {
	t.Helper()
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-fixture-administrator")
	must(store.SeedData(db))
	token, err := store.GenerateDeviceToken()
	must(err)
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,token)
		VALUES ($1,$1,'synthetic','','online',now(),'fixture','{}',now(),'{}',$3),
		       ($2,$2,'synthetic','','online',now(),'fixture','{}',now(),'{}','')`, wave3eMoleDevice, wave3eMoleHidden, token)
	w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region','east'),($2,'region','west')`,
		wave3eMoleDevice, wave3eMoleHidden)
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES ('wave3e-mole-installer',repeat('0',64))`)
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
		VALUES ($1,'fixture','wave3e-mole-installer','active','wave3e-mole',now(),$2)`, wave3eMoleDevice, token)
	const hash = "isolated-wave3e-password-fixture"
	must(pg.CreateUser(store.User{ID: wave3eMoleAdmin, Username: wave3eMoleAdmin, Role: "admin", ScopeMode: store.ScopeGlobal, PasswordHash: hash}))
	must(pg.CreateUser(store.User{ID: wave3eMoleOwner, Username: wave3eMoleOwner, Role: "operator", ScopeMode: store.ScopeRestricted,
		PasswordHash: hash}))
	const project = wave3eMoleProject
	east := store.OrganizationNodeID(project, []store.LabelValue{{Key: "region", Value: "east"}})
	other := store.OrganizationNodeID(project, []store.LabelValue{{Key: "region", Value: "other"}})
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Synthetic worker nodes',ARRAY['region'])`, project)
	w1aPGExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES ('region','east'),('region','other') ON CONFLICT DO NOTHING`)
	w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"east"}]'),($1,$3,'[{"key":"region","value":"other"}]')`, project, east, other)
	operatorRole, adminRole := uuid.NewString(), uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles (id,name) VALUES($1,'Wave3e operator'),($2,'Wave3e process administrator')`, operatorRole, adminRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions (role_id,action)
		VALUES($1,'device.read'),($1,'device.monitor.read'),($1,'mole.read'),($1,'agent.thread.read'),($1,'agent.thread.write'),($1,'agent.tool.read'),
		      ($2,'device.read'),($2,'mole.read'),($2,'mole.process.read'),($2,'mole.process.manage')`, operatorRole, adminRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(id,user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,$3,'device_node',$4,$5), (gen_random_uuid(),$2,$3,'device_node',$4,$6),
		(gen_random_uuid(),$7,$8,'global','','')`, wave3eMoleEastBinding, wave3eMoleOwner, operatorRole, project, east, other, wave3eMoleAdmin, adminRole)
	digest := wave3eMoleAdminSession()
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '20 minutes',1,gen_random_uuid(),'browser')`, hex.EncodeToString(digest[:]), store.RBACProtectedUserID)
	raw, err := store.GenerateDeviceToken()
	must(err)
	must(pg.CreateHumanLoginToken(ctx, store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: wave3eMoleOwner,
		ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, hash))
	policy := store.MolePolicy{ProcessEnabled: true, AliasCatalog: map[uint16]string{1: wave3eMoleAlias}}
	profile, err := pg.UpdateMoleProcessProfile(ctx, wave3eMoleAdmin, wave3eMoleDevice,
		store.MoleProcessProfileUpdate{Mode: store.MoleProcessAliases, AliasIDs: []uint16{1}}, policy)
	must(err)
	cpu, memory, disk, count := uint16(7000), uint16(8500), uint16(9500), uint16(1)
	lock, assist, battery := uint8(1), uint8(1), uint8(2)
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err = pg.IngestMoleTelemetry(ctx, wave3eMoleDevice, sha256.Sum256([]byte(token)), store.MoleTelemetryInput{
		SchemaVersion: 1,
		Resources:     &store.MoleResources{SampledAt: now, Availability: store.MoleAvailable, CPUBP: &cpu, MemoryBP: &memory, DiskBP: &disk},
		PowerPeripherals: &store.MolePowerPeripherals{SampledAt: now, PowerAvailability: store.MoleAvailable, BatteryBucket: &battery,
			PeripheralAvailability: store.MoleUnsupported},
		Desktop: &store.MoleDesktop{SampledAt: now, Availability: store.MoleAvailable, LockState: &lock, AssistState: &assist},
		Processes: &store.MoleProcesses{SampledAt: now, Availability: store.MoleAvailable, ProfileRevision: profile.Revision,
			ManagedCount: &count, Rows: []store.MoleProcessRow{{AppAliasID: 1, State: 1}}},
	}, policy)
	must(err)
	w1aPGAssert(t, db, "private extra telemetry exists only in its scoped source", `SELECT count(*)=4 FROM telemetry.mole_latest WHERE device_id=$1`, wave3eMoleDevice)
	return pg, db, &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
}

func wave3eMoleAdminSession() [32]byte {
	return sha256.Sum256([]byte("synthetic protected wave3e session"))
}

func revokeWave3eMoleScope(ctx context.Context, pg *store.PGStore) error {
	version, err := pg.RBACAuthorityVersion(ctx)
	if err != nil {
		return err
	}
	_, err = pg.DeleteRBACBinding(ctx, store.RBACMutationRequest{
		ActorUserID: store.RBACProtectedUserID, SessionDigest: wave3eMoleAdminSession(),
		RequestID: uuid.NewString(), ExpectedAuthzVersion: version,
	}, wave3eMoleOwner, wave3eMoleEastBinding)
	return err
}

type wave3eWorkerReply struct {
	status int
	raw    []byte
	err    error
}

func TestWave3eMoleWorkerScopeRevocationPG(t *testing.T) {
	pg, db, cookie := wave3eMoleFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	actor := store.JarvisAgentActor{UserID: wave3eMoleOwner, SessionSHA: hashDashboardAuthToken(cookie.Value)}
	serverCert, roots, _ := jarvisFixtureTLS(t)
	oldCert, _, _ := jarvisFixtureClient(t, serverCert, "w3e-worker-old")
	newCert, _, _ := jarvisFixtureClient(t, serverCert, "w3e-worker-new")
	grant := func(cert tls.Certificate, worker string, enabled bool) (string, JarvisAgentWorkerGrant) {
		hash := sha256.Sum256(cert.Certificate[0])
		return hex.EncodeToString(hash[:]), JarvisAgentWorkerGrant{Worker: worker, Tenants: []string{JarvisAgentWorkerQueue}, MoleSummaryV1: enabled}
	}
	oldRef, oldGrant := grant(oldCert, "w3e-worker-old", false)
	newRef, newGrant := grant(newCert, "w3e-worker-new", true)
	api := NewJarvisAgentWorkerHandler(pg, map[string]JarvisAgentWorkerGrant{oldRef: oldGrant, newRef: newGrant},
		JarvisAgentWorkerOptions{MoleSummaryV1: true})
	renewParked := make(chan struct{})
	resumeRenew := make(chan struct{})
	var holdRenew atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == jarvisAgentWorkerRoot+"renew" && holdRenew.CompareAndSwap(true, false) {
			close(renewParked)
			select {
			case <-resumeRenew:
			case <-r.Context().Done():
				return
			}
		}
		api.ServeHTTP(w, r)
	})
	workerServer := httptest.NewUnstartedServer(handler)
	workerServer.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: roots,
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert}
	workerServer.StartTLS()
	defer workerServer.Close()
	workerClient := func(certificate tls.Certificate) *http.Client {
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{certificate}, RootCAs: roots, MinVersion: tls.VersionTLS13,
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport}
	}
	oldClient, newClient := workerClient(oldCert), workerClient(newCert)
	post := func(client *http.Client, action string, body []byte) wave3eWorkerReply {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, workerServer.URL+jarvisAgentWorkerRoot+action, bytes.NewReader(body))
		if err != nil {
			return wave3eWorkerReply{err: err}
		}
		r.Header.Set("Content-Type", "application/json")
		response, err := client.Do(r)
		if err != nil {
			return wave3eWorkerReply{err: err}
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 16_384))
		return wave3eWorkerReply{status: response.StatusCode, raw: raw, err: err}
	}
	expect := func(reply wave3eWorkerReply, code int) []byte {
		t.Helper()
		if reply.err != nil || reply.status != code {
			t.Fatalf("Worker HTTP got %d, want %d: %v (%s)", reply.status, code, reply.err, reply.raw)
		}
		return reply.raw
	}
	run := func(client *http.Client) store.JarvisAgentLease {
		t.Helper()
		thread, err := pg.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "Wave 3e isolated worker authority")
		if err != nil {
			t.Fatal(err)
		}
		run, err := pg.CreateJarvisAgentTurn(ctx, actor, thread.ID, store.JarvisAgentTurnInput{
			RequestID: uuid.NewString(), ExpectedRevision: thread.Revision, Text: "Read the synthetic device status.",
			DeviceID: wave3eMoleDevice, Intent: "read_only",
		})
		if err != nil {
			t.Fatal(err)
		}
		var items []store.JarvisAgentWorkerItem
		if err := json.Unmarshal(expect(post(client, "pull", []byte(`{"limit":1}`)), 200), &items); err != nil ||
			len(items) != 1 || items[0].Lease.Operation != run.ID {
			t.Fatalf("Worker did not claim the expected run: %v %d", err, len(items))
		}
		return items[0].Lease
	}
	oldLease, newLease := run(oldClient), run(newClient)
	statusQuery := func(lease store.JarvisAgentLease, tool, id string) []byte {
		t.Helper()
		return jarvisTestJSON(t, map[string]any{"lease": lease, "tool": tool, "args": map[string]string{"device_id": id}})
	}
	oldQuery := statusQuery(oldLease, "device_status", wave3eMoleDevice)
	newQuery := statusQuery(newLease, "device_status", wave3eMoleDevice)
	var oldResult, newResult map[string]json.RawMessage
	if err := json.Unmarshal(expect(post(oldClient, "tool-read", oldQuery), 200), &oldResult); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(expect(post(newClient, "tool-read", newQuery), 200), &newResult); err != nil {
		t.Fatal(err)
	}
	if len(oldResult) != 5 || !exactJarvisAgentJSON(newResult["mole_summary"], "health_grade", "freshness", "reason_codes") {
		t.Fatalf("Worker compatibility fields: old=%v new=%v", oldResult, newResult)
	}
	var summary store.MoleSummary
	if err := json.Unmarshal(newResult["mole_summary"], &summary); err != nil ||
		!reflect.DeepEqual(summary, store.MoleSummary{HealthGrade: "watch", Freshness: "fresh", ReasonCodes: []string{"memory_pressure", "disk_pressure"}}) {
		t.Fatalf("Worker score projection: %+v %v", summary, err)
	}
	delete(newResult, "mole_summary")
	if !reflect.DeepEqual(oldResult, newResult) {
		t.Fatal("new Worker changed the five legacy fields")
	}
	alerts := expect(post(newClient, "tool-read", statusQuery(newLease, "device_alerts", wave3eMoleDevice)), 200)
	if !exactJarvisAgentJSON(alerts, "tool", "device_id", "summary", "facts", "evidence_refs") {
		t.Fatal("non-status projection contains unauthorized fields")
	}
	expect(post(newClient, "tool-read", statusQuery(newLease, "device_status", wave3eMoleHidden)), 403)
	expect(post(oldClient, "tool-read", newQuery), 409)
	w1aPGAssert(t, db, "Worker never stores the three keys, private fields or a governance side effect", `SELECT
		(SELECT count(*) FROM jarvis.stream_events WHERE event_type='step')=3
		AND NOT EXISTS (SELECT 1 FROM jarvis.stream_events
			WHERE payload::text ~ 'mole_summary|health_grade|memory_pressure|disk_pressure|observed_at|process' OR strpos(payload::text,$1)>0)
		AND NOT EXISTS (SELECT 1 FROM jarvis.checkpoints)
		AND NOT EXISTS (SELECT 1 FROM jarvis.governance_links)
		AND NOT EXISTS (SELECT 1 FROM ops.commands)`, wave3eMoleAlias)

	holdRenew.Store(true)
	renew := jarvisTestJSON(t, map[string]any{"lease": newLease})
	pending := make(chan wave3eWorkerReply, 1)
	go func() { pending <- post(newClient, "renew", renew) }()
	select {
	case <-renewParked:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	err := revokeWave3eMoleScope(ctx, pg)
	close(resumeRenew)
	if err != nil {
		t.Fatal(err)
	}
	fenced := func(reply wave3eWorkerReply) {
		t.Helper()
		raw := expect(reply, 409)
		parsed := struct {
			Error string `json:"error"`
		}{}
		if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Error != "FENCED" ||
			strings.Contains(string(raw), "mole_summary") || strings.Contains(string(raw), wave3eMoleAlias) {
			t.Fatalf("Worker lease was not cleanly fenced: %s", raw)
		}
	}
	select {
	case reply := <-pending:
		fenced(reply)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	fenced(post(oldClient, "tool-read", oldQuery))
	fenced(post(newClient, "tool-read", newQuery))
	w1aPGAssert(t, db, "revocation left exactly three prior tool steps and zero commands", `SELECT
		(SELECT count(*) FROM jarvis.stream_events WHERE event_type='step')=3
		AND NOT EXISTS (SELECT 1 FROM ops.commands)
		AND NOT EXISTS (SELECT 1 FROM jarvis.governance_links)`)
	t.Log("WAVE3E_MOLE_WORKER_SCOPE_REVOCATION_PASS old_fields=5 new_fields=6 summary_keys=3 denied_tool_steps=0 commands=0")
}
