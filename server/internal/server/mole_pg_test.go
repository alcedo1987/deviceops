//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestMoleTransportAndManagementPG(t *testing.T) {
	const deviceID, otherID = "fixture-mole:east", "fixture-mole:west"
	const adminID, viewerID = "fixture-mole-admin", "fixture-mole-viewer"
	db := pgtest.Open(t, "timezone=Asia/Shanghai")
	w1aPGAssert(t, db, "every fixture connection starts in the non-UTC timezone", `SELECT current_setting('TimeZone')='Asia/Shanghai'`)
	pg := store.NewPGStore(db)
	token, err := store.GenerateDeviceToken()
	if err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,token)
		VALUES ($1,$1,'synthetic','','online',now(),'fixture','{}',now(),'{}',$3),
		       ($2,$2,'synthetic','','online',now(),'fixture','{}',now(),'{}',$3)`, deviceID, otherID, token)
	w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region','east'),($2,'region','west')`, deviceID, otherID)
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES ('fixture-mole-enroll',repeat('0',64))`)
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
		VALUES ($1,'fixture','fixture-mole-enroll','active','fixture-mole',now(),$2)`, deviceID, token)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-fixture-administrator")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	cookies := map[string]*http.Cookie{}
	for i, actor := range []store.User{
		{ID: adminID, Username: adminID, Role: "admin", ScopeMode: store.ScopeGlobal, PasswordHash: "isolated-fixture"},
		{ID: viewerID, Username: viewerID, Role: "viewer", ScopeMode: store.ScopeRestricted, PasswordHash: "isolated-fixture"},
	} {
		if err := pg.CreateUser(actor); err != nil {
			t.Fatal(err)
		}
		raw := strings.Repeat(string("ab"[i]), 64)
		if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: actor.ID,
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, actor.PasswordHash); err != nil {
			t.Fatal(err)
		}
		cookies[actor.ID] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	const project = "mole-http-fixture"
	eastNode := store.OrganizationNodeID(project, []store.LabelValue{{Key: "region", Value: "east"}})
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Mole synthetic regions',ARRAY['region'])`, project)
	w1aPGExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES ('region','east') ON CONFLICT DO NOTHING`)
	w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"east"}]')`, project, eastNode)
	adminRole, viewerRole := uuid.NewString(), uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Mole process operator'),($2,'Mole east viewer')`, adminRole, viewerRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES($1,'device.read'),($1,'mole.read'),($1,'mole.process.read'),($1,'mole.process.manage'),
		      ($2,'device.read'),($2,'mole.read')`, adminRole, viewerRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings (user_id,role_id,selector,project_id,node_id)
		VALUES ($1,$2,'global','',''), ($3,$4,'device_node',$5,$6)`, adminID, adminRole, viewerID, viewerRole, project, eastNode)
	policy := store.MolePolicy{ProcessEnabled: true, AliasCatalog: map[uint16]string{1: "Device Agent"}}

	// Use the actual gRPC middleware and verify a loopback TLS handshake. A
	// second gRPC server with valid TLS but without the trusted factory mark
	// must still reject the exact same synthetic report.
	cert, pool, _ := jarvisFixtureTLS(t)
	clientTLS := credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	open := func(useTLS, trusted, enabled bool) v1.DeviceServiceClient {
		t.Helper()
		options := SetupGRPCOptions(pg, nil, trusted)
		clientCreds := insecure.NewCredentials()
		if useTLS {
			options = append(options, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})))
			clientCreds = clientTLS
		}
		server := grpc.NewServer(options...)
		RegisterTrustedDeviceServices(server, pg, NewConnectionManager(), enabled, policy)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = server.Serve(l) }()
		t.Cleanup(server.Stop)
		conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(clientCreds))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return v1.NewDeviceServiceClient(conn)
	}
	trusted, untrusted, plain, off := open(true, true, true), open(true, false, true), open(false, true, true), open(true, true, false)
	req := moleProtoFixture(deviceID)
	send := func(client v1.DeviceServiceClient, m *v1.MoleTelemetryReport, md map[string][]string, code codes.Code) *v1.MoleTelemetryReceipt {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		reply, err := client.ReportMoleTelemetry(metadata.NewOutgoingContext(ctx, metadata.MD(md)), m)
		if status.Code(err) != code {
			t.Fatalf("RPC got %s, want %s", status.Code(err), code)
		}
		return reply
	}
	auth := map[string][]string{deviceIDMetadataKey: {deviceID}, deviceTokenMetadataKey: {token}}
	t.Run("TLS and credential rejection has no effects", func(t *testing.T) {
		send(plain, req, map[string][]string{deviceIDMetadataKey: {deviceID}, deviceTokenMetadataKey: {token}, "x-forwarded-proto": {"https"}}, codes.Unauthenticated)
		send(untrusted, req, auth, codes.Unauthenticated)
		send(off, req, auth, codes.Unimplemented)
		send(trusted, req, nil, codes.Unauthenticated)
		send(trusted, req, map[string][]string{deviceIDMetadataKey: {otherID}, deviceTokenMetadataKey: {token}}, codes.Unauthenticated)
		send(trusted, req, map[string][]string{deviceIDMetadataKey: {deviceID, deviceID}, deviceTokenMetadataKey: {token}}, codes.Unauthenticated)
		send(trusted, req, map[string][]string{deviceIDMetadataKey: {deviceID}, deviceTokenMetadataKey: {token, token}}, codes.Unauthenticated)
		legacy := moleProtoFixture(otherID)
		send(trusted, legacy, map[string][]string{deviceIDMetadataKey: {otherID}, deviceTokenMetadataKey: {token}}, codes.Unauthenticated)
		oversized := proto.Clone(req).(*v1.MoleTelemetryReport)
		oversized.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 7, protowire.BytesType), make([]byte, 4096)))
		send(trusted, oversized, auth, codes.ResourceExhausted)
		w1aPGAssert(t, db, "rejected ingress writes zero rows", `SELECT NOT EXISTS (SELECT 1 FROM telemetry.mole_latest)`)
	})

	t.Run("apply replay and frequency lead to one snapshot", func(t *testing.T) {
		first := send(trusted, req, auth, codes.OK)
		if first.Result != v1.MoleIngestResult_MOLE_INGEST_RESULT_APPLIED || first.SchemaVersion != 1 ||
			first.ProcessProfile.Mode != v1.MoleProcessProfileMode_MOLE_PROCESS_PROFILE_MODE_OFF || first.ProcessProfile.ValidForSeconds != 0 {
			t.Fatal("unexpected first telemetry receipt")
		}
		var received time.Time
		if err := db.QueryRow(`SELECT received_at FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=1`, deviceID).Scan(&received); err != nil {
			t.Fatal(err)
		}
		if _, offset := received.Zone(); offset != 8*60*60 {
			t.Fatalf("PG timestamp fixture did not preserve its +08:00 offset: %v", received)
		}
		second := send(trusted, req, auth, codes.OK)
		if second.Result != v1.MoleIngestResult_MOLE_INGEST_RESULT_DUPLICATE {
			t.Fatal("equal report did not replay idempotently")
		}
		changed := proto.Clone(req).(*v1.MoleTelemetryReport)
		changed.Resources.CpuBp = proto.Uint32(120)
		send(trusted, changed, auth, codes.FailedPrecondition)
		changed.Resources.SampledUnixMs++
		send(trusted, changed, auth, codes.ResourceExhausted)
		w1aPGAssert(t, db, "replay and rejected report did not change snapshot", `SELECT count(*)=1 AND bool_and(received_at=$1)
			FROM telemetry.mole_latest WHERE device_id=$2`, received, deviceID)
	})

	base := "/api/v1/ops/devices/fixture-mole%3Aeast/mole"
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.EnableMoleManagement(policy)
	httpServer := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)))
	t.Cleanup(httpServer.Close)
	client := httpServer.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, actor, body string, want int, alter func(*http.Request)) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, httpServer.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if cookie := cookies[actor]; cookie != nil {
			r.AddCookie(cookie)
		}
		if method == http.MethodPut {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", httpServer.URL)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if alter != nil {
			alter(r)
		}
		reply, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		result, err := io.ReadAll(io.LimitReader(reply.Body, 16_384))
		if err != nil || reply.StatusCode != want || reply.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: got %d, cache %q, want %d: %s", method, path, reply.StatusCode,
				reply.Header.Get("Cache-Control"), want, result)
		}
		return result
	}
	t.Run("HTTP closed scopes profile and revocation", func(t *testing.T) {
		sampled := time.Now().UnixMilli()
		send(trusted, &v1.MoleTelemetryReport{DeviceId: deviceID, SchemaVersion: 1,
			PowerPeripherals: &v1.MolePowerPeripherals{
				SampledUnixMs:          sampled,
				PowerAvailability:      v1.MoleAvailability_MOLE_AVAILABILITY_AVAILABLE,
				PowerSource:            v1.MolePowerSource_MOLE_POWER_SOURCE_EXTERNAL.Enum(),
				PeripheralAvailability: v1.MoleAvailability_MOLE_AVAILABILITY_UNSUPPORTED,
			},
			Desktop: &v1.MoleDesktop{
				SampledUnixMs: sampled,
				Availability:  v1.MoleAvailability_MOLE_AVAILABILITY_AVAILABLE,
				LockState:     v1.MoleLockState_MOLE_LOCK_STATE_UNLOCKED.Enum(),
			},
		}, auth, codes.OK)
		var snapshot store.MoleSnapshot
		telemetryJSON := request(http.MethodGet, base, viewerID, "", 200, nil)
		if json.Unmarshal(telemetryJSON, &snapshot) != nil || snapshot.Health.Score == nil || *snapshot.Health.Score != 100 ||
			snapshot.Health.HealthGrade != "healthy" || snapshot.Resources.Values.CPUBP == nil || *snapshot.Resources.Values.CPUBP != 0 {
			t.Fatalf("unexpected Mole projection: %s", telemetryJSON)
		}
		request(http.MethodGet, "/api/v1/ops/devices/fixture-mole:west/mole", viewerID, "", 404, nil)
		request(http.MethodGet, base+"/processes", viewerID, "", 403, nil)
		request(http.MethodGet, base+"?export=1", adminID, "", 400, nil)
		request(http.MethodGet, strings.Replace(base, "/mole", "/%6Dole", 1), adminID, "", 404, nil)
		request(http.MethodGet, base, "", "", 401, nil)
		request(http.MethodGet, base, adminID, "", 401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") })
		const enable = `{"expected_revision":0,"mode":"aliases","alias_ids":[1]}`
		request(http.MethodPut, base+"/process-profile", viewerID, enable, 403, nil)
		request(http.MethodPut, base+"/process-profile", adminID, enable, 403, func(r *http.Request) { r.Header.Set("Origin", "https://cross-origin.invalid") })
		request(http.MethodPut, base+"/process-profile", adminID, `{"expected_revision":0,"mode":"off","mode":"aliases","alias_ids":[1]}`, 400, nil)
		w1aPGAssert(t, db, "denied requests create no profile audit or commands", `SELECT NOT EXISTS (SELECT 1 FROM telemetry.mole_profile_audit)
			AND NOT EXISTS (SELECT 1 FROM telemetry.mole_device_profiles) AND NOT EXISTS (SELECT 1 FROM ops.commands)`)
		request(http.MethodPut, base+"/process-profile", adminID, enable, 200, nil)
		request(http.MethodPut, base+"/process-profile", adminID, enable, 409, nil)
		lease := send(trusted, req, auth, codes.OK).GetProcessProfile()
		if lease.Revision != 1 || lease.ValidForSeconds != 90 || len(lease.AppAliasIds) != 1 || lease.AppAliasIds[0] != 1 {
			t.Fatal("approved profile not delivered in authenticated receipt")
		}
		process := &v1.MoleTelemetryReport{DeviceId: deviceID, SchemaVersion: 1,
			Processes: &v1.MoleProcesses{SampledUnixMs: time.Now().UnixMilli(), ProfileRevision: 1, ManagedCount: proto.Uint32(1),
				Availability: v1.MoleAvailability_MOLE_AVAILABILITY_AVAILABLE,
				Rows:         []*v1.MoleProcessRow{{AppAliasId: 1, State: v1.MoleProcessState_MOLE_PROCESS_STATE_RUNNING}}}}
		send(trusted, process, auth, codes.OK)
		processJSON := request(http.MethodGet, base+"/processes", adminID, "", 200, nil)
		if !strings.Contains(string(processJSON), "Device Agent") {
			t.Fatalf("approved projection omits allowed alias: %s", processJSON)
		}
		t.Run("Asia/Shanghai HTTP JSON passes the strict browser codec", func(t *testing.T) {
			assertMoleBrowserUTC(t, deviceID, telemetryJSON, processJSON)
		})
		request(http.MethodPut, base+"/process-profile", adminID, `{"expected_revision":1,"mode":"off","alias_ids":[]}`, 200, nil)
		send(trusted, process, auth, codes.FailedPrecondition)
		if data := request(http.MethodGet, base+"/processes", adminID, "", 200, nil); strings.Contains(string(data), "Device Agent") {
			t.Fatalf("revoked alias is observable: %s", data)
		}
		w1aPGAssert(t, db, "revoked process snapshot was physically deleted, exactly two audit records", `SELECT
			NOT EXISTS (SELECT 1 FROM telemetry.mole_latest WHERE group_kind=4)
			AND NOT EXISTS (SELECT 1 FROM telemetry.mole_latest_processes)
			AND (SELECT count(*) FROM telemetry.mole_profile_audit)=2 AND NOT EXISTS (SELECT 1 FROM ops.commands)`)
	})
	w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET status='revoked' WHERE device_id=$1`, deviceID)
	send(trusted, req, auth, codes.Unauthenticated)
	w1aPGAssert(t, db, "revoked installation has no live snapshots", `SELECT NOT EXISTS (SELECT 1 FROM telemetry.mole_latest)`)
}

func assertMoleBrowserUTC(t *testing.T, deviceID string, telemetryJSON, processJSON []byte) {
	t.Helper()
	wire, err := json.Marshal([2]json.RawMessage{telemetryJSON, processJSON})
	if err != nil {
		t.Fatal(err)
	}
	const check = `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { readMoleTelemetry, readMoleProcesses } from "../../../web/pages/devices/mole-client.mjs";
const [telemetry, processes] = JSON.parse(readFileSync(0, "utf8"));
const response = async value => new Response(JSON.stringify(value), {headers: {"Cache-Control": "no-store"}});
const id = process.argv[1];
const view = await readMoleTelemetry(id, undefined, () => response(telemetry));
const processView = await readMoleProcesses(id, undefined, () => response(processes));
assert.match(view.health.observed_at, /Z$/);
for (const group of [view.resources, view.power_peripherals.power, view.power_peripherals.peripherals, view.desktop, processView]) {
  assert.match(group.sampled_at, /Z$/);
  assert.match(group.received_at, /Z$/);
}
assert.equal(processView.managed_count, 1);
console.log("MOLE_UTC_WIRE_BROWSER_CODEC_PASS");
`
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-e", check, deviceID)
	cmd.Stdin = bytes.NewReader(wire)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Mole browser codec rejected Asia/Shanghai HTTP projection: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}
