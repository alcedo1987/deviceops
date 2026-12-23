//go:build integration

package store

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func TestJarvisAgentPGMigration(t *testing.T) {
	for _, test := range []struct{ name, baseline string }{
		{"fresh_twice", ""}, {"wave1_exact_twice", "W2D_WAVE1_INIT_BIN"}, {"w2c_exact_twice", "W2D_W2C_INIT_BIN"},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, dsn, schema := configFixtureDB(t, "W2D_AGENT_TEST_DSN")
			if test.baseline != "" {
				bin := os.Getenv(test.baseline)
				if bin == "" {
					t.Fatal(test.baseline + " required")
				}
				cmd := exec.CommandContext(t.Context(), bin, configSchemaDSN(dsn, schema))
				if result, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("baseline initialization: %v %s", err, result)
				}
				migrationAssert(t, db, "prior baseline lacks Agent DDL", `SELECT to_regclass('jarvis_agent_threads') IS NULL`)
				seedConfigDevice(t, db, "legacy-device")
				migrationExec(t, db, `INSERT INTO jarvis_incidents(id,device_id,title,summary,created_by,updated_by)
      VALUES($1,'legacy-device','prior-fixture','permitted synthetic finding','fixture','fixture')`, uuid.NewString())
			}
			role := os.Getenv("W2D_RUNTIME_ROLE")
			if role == "" {
				t.Fatal("W2D_RUNTIME_ROLE required")
			}
			for i := 0; i < 2; i++ {
				if err := initPreBatch0Schema(db); err != nil {
					t.Fatalf("init %d: %v", i+1, err)
				}
				migrationAssert(t, db, "exact nine persistent Agent tables", `SELECT count(*)=9 FROM pg_class
     WHERE relnamespace=current_schema()::regnamespace AND relkind='r' AND relname LIKE 'jarvis_agent_%'`)
				migrationAssert(t, db, "health outbox only references the dispatch ledger", `SELECT count(*)=1 AND bool_and(
     confrelid='jarvis_recovery_dispatches'::regclass AND confdeltype='r') FROM pg_constraint
     WHERE contype='f' AND conrelid='jarvis_agent_resume_outbox'::regclass`)
				migrationAssert(t, db, "no user Agent triggers or cascade relations", `SELECT NOT EXISTS(
       SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
       WHERE c.relnamespace=current_schema()::regnamespace AND c.relname LIKE 'jarvis_agent_%' AND NOT t.tgisinternal)
       AND NOT EXISTS(SELECT 1 FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid
       WHERE r.relnamespace=current_schema()::regnamespace AND r.relname LIKE 'jarvis_agent_%'
        AND c.contype='f' AND c.confdeltype<>'r')`)
				migrationAssert(t, db, "runtime role unprivileged and default-denied", `SELECT NOT
     (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
     AND NOT has_table_privilege(rolname::text,'jarvis_agent_threads','DELETE')
     AND NOT has_table_privilege(rolname::text,'jarvis_agent_resume_outbox','INSERT') FROM pg_roles WHERE rolname=$1`, role)
				if test.baseline != "" {
					migrationAssert(t, db, "existing authoritative incident and device survived", `SELECT EXISTS(
      SELECT 1 FROM jarvis_incidents j JOIN devices d ON j.device_id=d.id
      WHERE d.id='legacy-device' AND j.title='prior-fixture')`)
				}
			}
		})
	}
}

func TestJarvisAgentPGRejectsCatalogDrift(t *testing.T) {
	for _, test := range []struct{ name, modify string }{
		{"column", `ALTER TABLE jarvis_agent_checkpoints ADD COLUMN unexpected text`},
		{"default", `ALTER TABLE jarvis_agent_runs ALTER COLUMN revision SET DEFAULT 2`},
		{"constraint", `ALTER TABLE jarvis_agent_runs DROP CONSTRAINT jarvis_agent_runs_stage_check;
      ALTER TABLE jarvis_agent_runs ADD CONSTRAINT jarvis_agent_runs_stage_check CHECK(stage BETWEEN 0 AND 5)`},
		{"index", `DROP INDEX jarvis_agent_ready_work;
      CREATE INDEX jarvis_agent_ready_work ON jarvis_agent_work(available_at,run_id,generation) WHERE completed_at IS NOT NULL`},
		{"trigger", `CREATE FUNCTION invalid_agent_trigger() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
      CREATE TRIGGER invalid_agent_trigger BEFORE UPDATE ON jarvis_agent_threads
      FOR EACH ROW EXECUTE FUNCTION invalid_agent_trigger()`},
		{"incoming_foreign_key", `CREATE TABLE neighboring_unexpected_ledger(
      origin uuid REFERENCES jarvis_agent_threads(id) ON DELETE CASCADE)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, _, _ := configFixtureDB(t, "W2D_AGENT_TEST_DSN")
			if err := initPreBatch0Schema(db); err != nil {
				t.Fatal(err)
			}
			migrationExec(t, db, "DROP INDEX jarvis_agent_thread_bucket")
			migrationExec(t, db, test.modify)
			err := initPreBatch0Schema(db)
			var pqErr *pq.Error
			if !errors.As(err, &pqErr) || pqErr.Code != "42P16" {
				t.Fatalf("expected incompatibility, got %v", err)
			}
			migrationAssert(t, db, "earlier DDL rolled back", `SELECT to_regclass('jarvis_agent_thread_bucket') IS NULL`)
		})
	}
}

func jarvisAgentPGActor(t *testing.T, db *sql.DB, id, role, mode string) JarvisAgentActor {
	actor := seedConfigActor(t, db, id, role, mode)
	actions := []string{"agent.thread.read"}
	if role != "viewer" {
		actions = append(actions, "agent.thread.write", "agent.run.cancel")
	}
	if mode == ScopeGlobal {
		actions = append(actions, jarvisPGDeviceActions...)
	}
	grantJarvisPGRole(t, db, id, "", "", false, actions...)
	return JarvisAgentActor{UserID: actor.UserID, SessionSHA: hex.EncodeToString(actor.SessionDigest)}
}

var jarvisPGDeviceActions = []string{"device.read", "device.monitor.read", "device.organization.read",
	"release.read", "agent.tool.read", "remote_desktop.session.manage", "governance.read"}

func grantJarvisPGRole(t *testing.T, db *sql.DB, user, project, node string, descendants bool, actions ...string) string {
	t.Helper()
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, role)
	for _, action := range actions {
		migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	bindJarvisPGRole(t, db, user, role, project, node, descendants)
	return role
}

func bindJarvisPGRole(t *testing.T, db *sql.DB, user, role, project, node string, descendants bool) {
	t.Helper()
	selector := "global"
	if project != "" {
		selector = "device_node"
	}
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
		VALUES($1,$2,$3,$4,$5,$6)`, user, role, selector, project, node, descendants)
}

func seedJarvisPGNode(t *testing.T, db *sql.DB, project, value string) string {
	t.Helper()
	st := NewPGStore(db)
	if err := st.UpsertLabelKey(t.Context(), LabelKey{Key: "region", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProject(t.Context(), Project{ID: project, DisplayName: project, Dimensions: []string{"region"}}); err != nil {
		t.Fatal(err)
	}
	path := []LabelValue{{Key: "region", Value: value}}
	node, _, err := st.RegisterOrganizationPathWithLeafValue(t.Context(), project, path)
	if err != nil {
		t.Fatal(err)
	}
	return node.ID
}

func TestJarvisAgentPGStoreFencesAndProjection(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	st := NewPGStore(db)
	operator := jarvisAgentPGActor(t, db, "fixture-operator", "operator", "restricted")
	admin := jarvisAgentPGActor(t, db, "fixture-admin", "admin", "global")
	viewer := jarvisAgentPGActor(t, db, "fixture-viewer", "viewer", "global")
	seedConfigDevice(t, db, "fixture-A")
	seedConfigDevice(t, db, "fixture-B")
	const project = "agent-fixture-project"
	nodeA := seedJarvisPGNode(t, db, project, "a")
	nodeB := seedJarvisPGNode(t, db, project, "b")
	role := grantJarvisPGRole(t, db, operator.UserID, project, nodeA, false, jarvisPGDeviceActions...)
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
   VALUES('fixture-A','region','a','manual'),('fixture-B','region','b','manual')`)
	if resolved, err := st.ResolveJarvisAgentActor(ctx, operator.SessionSHA); err != nil || resolved != operator {
		t.Fatalf("exact SSE actor: %+v %v", resolved, err)
	}
	if _, err := st.ResolveJarvisAgentActor(ctx, hex.EncodeToString(make([]byte, 32))); !errors.Is(err, ErrAuthTokenNotFound) {
		t.Fatalf("unknown SSE actor: %v", err)
	}
	if _, err := st.CreateJarvisAgentThread(ctx, viewer, uuid.NewString(), "viewer"); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("viewer write: %v", err)
	}
	requestID := uuid.NewString()
	thread, err := st.CreateJarvisAgentThread(ctx, operator, requestID, "Synthetic thread")
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := st.CreateJarvisAgentThread(ctx, operator, requestID, "Synthetic thread")
	if err != nil || repeat.ID != thread.ID {
		t.Fatalf("idempotent thread: %v", err)
	}
	if _, err := st.CreateJarvisAgentThread(ctx, operator, requestID, "other body"); !errors.Is(err, ErrJarvisAgentConflict) {
		t.Fatalf("thread conflict: %v", err)
	}
	if _, err := st.GetJarvisAgentThread(ctx, admin, thread.ID, JarvisAgentMessageQuery{}); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("foreign admin read: %v", err)
	}
	in := JarvisAgentTurnInput{RequestID: uuid.NewString(), ExpectedRevision: 1, DeviceID: "fixture-B", Text: "Synthetic text retained only in history"}
	if _, err := st.CreateJarvisAgentTurn(ctx, operator, thread.ID, in); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("foreign target: %v", err)
	}
	in.DeviceID = "fixture-A"
	var results [2]JarvisAgentRun
	var errs [2]error
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = st.CreateJarvisAgentTurn(ctx, operator, thread.ID, in)
		}(i)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || results[0].ID != results[1].ID {
		t.Fatalf("turn replay errors: %v", errs)
	}
	run := results[0]
	if _, err := st.SetJarvisAgentThreadState(ctx, operator, thread.ID, "archive", 2); !errors.Is(err, ErrJarvisAgentConflict) {
		t.Fatalf("active archival: %v", err)
	}
	var assignment []JarvisAgentWorkerItem
	assignment, err = st.PullJarvisAgentWork(ctx, "worker-A", 1, 15*time.Second)
	if len(assignment) != 1 || err != nil {
		t.Fatalf("pull: %d %v", len(assignment), err)
	}
	old := assignment[0].Lease
	if old.Generation != 1 || old.Fence != 1 || old.Parent != thread.ID || old.Operation != run.ID {
		t.Fatal("initial lease identity")
	}
	if _, err := st.ReadJarvisAgentTool(ctx, "worker-A", old, "device_status", json.RawMessage(`{"device_id":"fixture-B"}`)); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("tool target fence: %v", err)
	}
	if _, err := st.ReadJarvisAgentTool(ctx, "worker-A", old, "device_status", json.RawMessage(`{"device_id":"fixture-A","device_id":"fixture-A"}`)); !errors.Is(err, ErrJarvisAgentInvalid) {
		t.Fatalf("ambiguous tool args: %v", err)
	}
	if result, err := st.ReadJarvisAgentTool(ctx, "worker-A", old, "device_status", json.RawMessage(`{"device_id":"fixture-A"}`)); err != nil || result.Summary != "DEVICE_ONLINE" || len(result.EvidenceRefs) != 1 {
		t.Fatalf("scoped status tool: %+v %v", result, err)
	}
	migrationExec(t, db, `UPDATE jarvis.work SET lease_until=clock_timestamp()-interval '1 second',
  available_at=clock_timestamp()-interval '1 second' WHERE run_id=$1`, run.ID)
	assignment, err = st.PullJarvisAgentWork(ctx, "worker-B", 1, 15*time.Second)
	if len(assignment) != 1 || err != nil {
		t.Fatalf("reacquire: %d %v", len(assignment), err)
	}
	active := assignment[0].Lease
	if active.Fence != old.Fence+1 || active.Generation != old.Generation || active.EventSHA != old.EventSHA || active.Epoch == old.Epoch {
		t.Fatal("reacquire replaced a logical generation")
	}
	migrationAssert(t, db, "exact one logical generation", `SELECT count(*)=1 FROM jarvis.work WHERE run_id=$1`, run.ID)
	if _, err := st.RenewJarvisAgentWork(ctx, "worker-A", old, 15*time.Second); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("old renew: %v", err)
	}
	if _, err := st.ReadbackJarvisAgentWork(ctx, "worker-A", old); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("old readback: %v", err)
	}
	state := json.RawMessage(`{"version":1,"node":"investigating"}`)
	cp := JarvisAgentCheckpointInput{Lease: old, ExpectedRevision: 1, Kind: "checkpoint", NodeState: state}
	if _, err := st.CheckpointJarvisAgentWork(ctx, "worker-A", cp, nil); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("old checkpoint: %v", err)
	}
	cp.Lease = active
	cp.NodeState = json.RawMessage(`{"version":1,"node":"investigating","raw":"sentinel-provider-byte"}`)
	if _, err := st.CheckpointJarvisAgentWork(ctx, "worker-B", cp, nil); !errors.Is(err, ErrJarvisAgentInvalid) {
		t.Fatalf("raw state retention: %v", err)
	}
	cp.NodeState = state
	first, err := st.CheckpointJarvisAgentWork(ctx, "worker-B", cp, nil)
	if err != nil || first.Revision != 2 || first.State != "INVESTIGATING" {
		t.Fatalf("checkpoint: %+v %v", first, err)
	}
	replay, err := st.CheckpointJarvisAgentWork(ctx, "worker-B", cp, nil)
	if err != nil || replay.Revision != first.Revision {
		t.Fatalf("checkpoint replay: %v", err)
	}
	cp.ExpectedRevision, cp.Kind, cp.NodeState = 2, "complete", json.RawMessage(`{"version":1,"node":"completed","summary_code":"NO_RECOMMENDATION"}`)
	complete, err := st.CheckpointJarvisAgentWork(ctx, "worker-B", cp, nil)
	if err != nil || complete.State != "COMPLETED" || complete.Revision != 3 {
		t.Fatalf("complete: %+v %v", complete, err)
	}
	confirmed, err := st.ReadbackJarvisAgentWork(ctx, "worker-B", active)
	if err != nil || confirmed.State != "COMPLETED" || confirmed.Revision != 3 {
		t.Fatalf("completed same-fence readback: %+v %v", confirmed, err)
	}
	if _, err := st.RenewJarvisAgentWork(ctx, "worker-B", active, 15*time.Second); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("completed lease renewed: %v", err)
	}
	stream, err := st.ReadJarvisAgentStream(ctx, operator, thread.ID, run.ID, 1, 100)
	if err != nil || len(stream.Events) != 5 || stream.Events[0].Seq != 2 || stream.Events[0].Type != "step" || stream.Events[4].Type != "terminal" {
		t.Fatalf("stream replay: %+v %v", stream, err)
	}
	if _, err := st.ReadJarvisAgentStream(ctx, operator, thread.ID, run.ID, 50, 20); !errors.Is(err, ErrJarvisAgentCursor) {
		t.Fatalf("future cursor: %v", err)
	}
	for _, event := range stream.Events {
		if bytesContain := bytes.Contains(event.Payload, []byte(in.Text)); bytesContain {
			t.Fatal("human input leaked in stream")
		}
	}
	migrationExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, operator.UserID, role)
	if _, err := st.GetJarvisAgentThread(ctx, operator, thread.ID, JarvisAgentMessageQuery{}); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("revoked record: %v", err)
	}
	bindJarvisPGRole(t, db, operator.UserID, role, project, nodeB, false)
	page, err := st.ListJarvisAgentThreads(ctx, operator, JarvisAgentListQuery{})
	if err != nil || page.Counts.Active != 0 || len(page.Items) != 0 {
		t.Fatalf("lost historical target hidden before count: %+v %v", page, err)
	}
	migrationExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, operator.UserID, role)
	bindJarvisPGRole(t, db, operator.UserID, role, project, nodeA, false)
	info, err := st.GetJarvisAgentThread(ctx, operator, thread.ID, JarvisAgentMessageQuery{})
	if err != nil || len(info.Messages) != 2 || info.Messages[0].Body != in.Text || !info.Manageable {
		t.Fatalf("history readback: %+v %v", info, err)
	}
	archived, err := st.SetJarvisAgentThreadState(ctx, operator, thread.ID, "archive", info.Revision)
	if err != nil || !archived.Archived || !archived.UpdatedAt.Equal(info.UpdatedAt) {
		t.Fatalf("archive: %+v %v", archived, err)
	}
	if _, err := st.SetJarvisAgentThreadState(ctx, operator, thread.ID, "delete", archived.Revision); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "soft deletion kept rows and checkpoints", `SELECT (SELECT count(*)=2 FROM jarvis.messages WHERE thread_id=$1)
   AND (SELECT count(*)=2 FROM jarvis.checkpoints WHERE run_id=$2)`, thread.ID, run.ID)
}

func TestJarvisAgentPGCancelAndCursor(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	st := NewPGStore(db)
	actor := jarvisAgentPGActor(t, db, "fixture-cancel", "operator", "global")
	var thread JarvisAgentThread
	for i := range 12 {
		var err error
		thread, err = st.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), fmt.Sprintf("synthetic-%02d", i))
		if err != nil {
			t.Fatal(err)
		}
	}
	first, err := st.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Limit: 10})
	if err != nil || len(first.Items) != 10 || first.Counts.Active != 12 || first.NextCursor == "" {
		t.Fatalf("initial page %d %v", len(first.Items), err)
	}
	next, err := st.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Limit: 10, Cursor: first.NextCursor})
	if err != nil || len(next.Items) != 2 || next.NextCursor != "" {
		t.Fatalf("page 2 %d %v", len(next.Items), err)
	}
	if _, err := st.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Bucket: "archived", Limit: 10, Cursor: first.NextCursor}); !errors.Is(err, ErrJarvisAgentCursor) {
		t.Fatalf("reuse cursor across query: %v", err)
	}
	run, err := st.CreateJarvisAgentTurn(ctx, actor, thread.ID, JarvisAgentTurnInput{RequestID: uuid.NewString(), ExpectedRevision: 1, Text: "Cancel me before pickup"})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := st.CancelJarvisAgentRun(ctx, actor, thread.ID, run.ID, run.Revision)
	if err != nil || cancelled.State != "CANCELLED" {
		t.Fatalf("cancel: %+v %v", cancelled, err)
	}
	migrationAssert(t, db, "unclaimed cancellation increments generation fence", `SELECT fence=1 AND completed_at IS NOT NULL AND worker_id IS NULL
  FROM jarvis.work WHERE run_id=$1 AND generation=1`, run.ID)
	if assignments, err := st.PullJarvisAgentWork(ctx, "worker-A", 1, 15*time.Second); err != nil || len(assignments) != 0 {
		t.Fatalf("cancelled work visible: %v", err)
	}
	expiring, err := st.CreateJarvisAgentTurn(ctx, actor, thread.ID, JarvisAgentTurnInput{RequestID: uuid.NewString(),
		ExpectedRevision: 2, Text: "Deadline fixture"})
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, db, `UPDATE jarvis.runs SET deadline=clock_timestamp()-interval '1 second' WHERE id=$1`, expiring.ID)
	if err := st.ExpireJarvisAgentRuns(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if assignments, err := st.PullJarvisAgentWork(ctx, "worker-A", 1, 15*time.Second); err != nil || len(assignments) != 0 {
		t.Fatalf("expired run was assigned: %v", err)
	}
	if observed, err := st.GetJarvisAgentRun(ctx, actor, thread.ID, expiring.ID); err != nil || observed.State != "TIMED_OUT" {
		t.Fatalf("timeout readback: %+v %v", observed, err)
	}
	migrationExec(t, db, `UPDATE iam.users SET created_at=created_at+interval '1 second' WHERE id=$1`, actor.UserID)
	if _, err := st.GetJarvisAgentThread(ctx, actor, thread.ID, JarvisAgentMessageQuery{}); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("recreated owner inherited rows: %v", err)
	}
}

func TestJarvisAgentPGArchivalPreservesGovernanceLedgers(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	ctx := t.Context()
	st := NewPGStore(db)
	thread, run, reboot := seedAgentInterruptedDispatch(t, db)
	var digest string
	if err := db.QueryRowContext(ctx, `SELECT encode(initiating_session_sha,'hex')
		FROM jarvis.runs WHERE id=$1`, run).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	actor, err := st.ResolveJarvisAgentActor(ctx, digest)
	if err != nil {
		t.Fatal(err)
	}

	file, task, batch := uuid.NewString(), uuid.NewString(), uuid.NewString()
	canary, shadowRule, shadow, incident := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	migrationExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path)
		VALUES($1,'archive-fixture.apk',32,'apk',repeat('a',64),'synthetic/archive.apk')`, file)
	migrationExec(t, db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,status)
		VALUES($1,'archive fixture',$2,'apk','running')`, task, file)
	migrationExec(t, db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,status,total_devices)
		VALUES($1,$2,1,'pushing',1)`, task, batch)
	migrationExec(t, db, `INSERT INTO jarvis.catalog_tracks(track) VALUES('archive-fixture')`)
	migrationExec(t, db, `INSERT INTO jarvis.catalog_signers(track,key_id,public_key,purpose,valid_from,valid_until,created_by)
		VALUES('archive-fixture','fixture-key',decode(repeat('1a',32),'hex'),'publisher',
			now()-interval '1 hour',now()+interval '1 hour',$1)`, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.catalog_entries
		(track,sequence,key_id,file_id,artifact_sha,manifest,manifest_sha,signature,valid_until,registered_by)
		SELECT 'archive-fixture',n,'fixture-key',$1,repeat('a',64),convert_to('synthetic manifest '||n,'UTF8'),
			encode(sha256(convert_to('synthetic manifest '||n,'UTF8')),'hex'),
			decode(repeat('2b',64),'hex'),now()+interval '1 hour',$2 FROM generate_series(1,2) AS n`, file, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.canary_plans
		(id,task_id,batch_id,track,sequence,rollback_sequence,manifest_sha,rollback_manifest_sha,target_ids,
		    min_success_percent,observation_seconds,state,created_by,reviewed_by,reviewed_at)
		SELECT $1,$2,$3,'archive-fixture',2,1,a.manifest_sha,b.manifest_sha,ARRAY[$4::text],
			100,60,'REJECTED',$5,$5,now()
		FROM jarvis.catalog_entries a,jarvis.catalog_entries b
		WHERE a.track='archive-fixture' AND b.track=a.track AND a.sequence=2 AND b.sequence=1`,
		canary, task, batch, reboot.DeviceID, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.shadow_rules(id,name,predicate,window_seconds,created_by)
		VALUES($1,'archive fixture','DEVICE_ERROR',60,$2)`, shadowRule, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.shadow_events(id,rule_id,device_id,state,evidence,updated_by)
		VALUES($1,$2,$3,'RESOLVED','{"source":"synthetic"}',$4)`, shadow, shadowRule, reboot.DeviceID, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.incidents(id,device_id,title,summary,recovery_id,canary_id,shadow_id,created_by,updated_by)
		VALUES($1,$2,'archive fixture','synthetic incident',$3,$4,$5,$6,$6)`, incident, reboot.DeviceID,
		reboot.JobID, canary, shadow, actor.UserID)
	migrationExec(t, db, `UPDATE jarvis.governance_links SET incident_id=$2,canary_id=$3,shadow_id=$4 WHERE run_id=$1`,
		run, incident, canary, shadow)

	migrationAssert(t, db, "four ledgers are linked and recovery retains approved original bytes", `SELECT
		g.incident_id=$2 AND g.recovery_id=$3 AND g.canary_id=$4 AND g.shadow_id=$5
		AND j.approved_at IS NOT NULL AND j.proposal_sha=encode(sha256(j.proposal),'hex')
		FROM jarvis.governance_links g JOIN jarvis.recovery_jobs j ON j.id=g.recovery_id WHERE g.run_id=$1`,
		run, incident, reboot.JobID, canary, shadow)

	// Isolate the governance gate from the active-Run gate. The synthetic
	// dispatch states below exercise storage and involve no device traffic.
	migrationExec(t, db, `UPDATE jarvis.runs SET state='COMPLETED',stage=5 WHERE id=$1`, run)
	setDispatch := func(t *testing.T, state string, expired bool) {
		t.Helper()
		migrationExec(t, db, `UPDATE jarvis.recovery_dispatches SET state=$2,
			expires_at=clock_timestamp()+CASE WHEN $3 THEN -interval '1 hour' ELSE interval '1 hour' END,
			reserved_at=CASE WHEN $2='QUEUED' THEN NULL ELSE $4::timestamptz END,
			receipt_at=CASE WHEN $2 IN ('SCHEDULED','UNHEALTHY') THEN $5::timestamptz END,
			receipt_status=CASE WHEN $2 IN ('SCHEDULED','UNHEALTHY') THEN $6::text END
			WHERE job_id=$1`, reboot.JobID, state, expired, reboot.ReservedAt, reboot.ReceiptAt, reboot.ReceiptStatus)
	}
	checkManageable := func(t *testing.T, bucket string, want bool) {
		t.Helper()
		detail, err := st.GetJarvisAgentThread(ctx, actor, thread, JarvisAgentMessageQuery{})
		if err != nil || detail.Manageable != want {
			t.Fatalf("detail manageable=%v, want %v: %v", detail.Manageable, want, err)
		}
		page, err := st.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Bucket: bucket})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != thread || page.Items[0].Manageable != want {
			t.Fatalf("%s list manageable=%v, want %v: %v", bucket, page.Items, want, err)
		}
	}
	assertBlockedDispatches := func(action, bucket string, revision uint64) {
		for _, state := range []string{"QUEUED", "EFFECT_UNKNOWN", "SCHEDULED", "UNHEALTHY"} {
			t.Run(action+"_"+state, func(t *testing.T) {
				setDispatch(t, state, state != "QUEUED")
				checkManageable(t, bucket, false)
				if _, err := st.SetJarvisAgentThreadState(ctx, actor, thread, action, revision); !errors.Is(err, ErrJarvisAgentConflict) {
					t.Fatalf("%s permitted during %s: %v", action, state, err)
				}
			})
		}
	}
	assertBlockedDispatches("archive", "active", 1)
	setDispatch(t, "QUEUED", true)

	// Let the real reconciliation path settle the waiting run from the queued
	// dispatch's expiry before testing the management projection.
	migrationExec(t, db, `UPDATE jarvis.runs SET state='WAITING_GO',stage=3 WHERE id=$1`, run)
	if err := st.ProjectJarvisAgentGovernance(ctx, 1); err != nil {
		t.Fatal(err)
	}
	observed, err := st.GetJarvisAgentRun(ctx, actor, thread, run)
	if err != nil || observed.State != "TIMED_OUT" {
		t.Fatalf("expired queued dispatch reflected as %+v: %v", observed, err)
	}
	checkManageable(t, "active", true)

	readHashes := func() [4]string {
		t.Helper()
		var values [4]string
		err := db.QueryRowContext(ctx, `SELECT
			(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.incidents x),
			(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.recovery_jobs x),
			(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.canary_plans x),
			(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.shadow_events x)`).
			Scan(&values[0], &values[1], &values[2], &values[3])
		if err != nil {
			t.Fatal(err)
		}
		return values
	}
	initial := readHashes()
	runMutations := func(revision uint64, actions [2]string) [2]error {
		var errs [2]error
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, action := range actions {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[i] = st.SetJarvisAgentThreadState(ctx, actor, thread, action, revision)
			}()
		}
		close(start)
		wg.Wait()
		return errs
	}

	if errs := runMutations(1, [2]string{"archive", "delete"}); errs[0] != nil || !errors.Is(errs[1], ErrJarvisAgentConflict) {
		t.Fatalf("concurrent archive and early delete: %v", errs)
	}
	if current := readHashes(); current != initial {
		t.Fatal("archival changed a governance ledger")
	}
	assertBlockedDispatches("delete", "archived", 2)
	setDispatch(t, "QUEUED", true)
	checkManageable(t, "archived", true)
	errs := runMutations(2, [2]string{"delete", "delete"})
	var success int
	for _, err := range errs {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrJarvisAgentNotFound), errors.Is(err, ErrJarvisAgentConflict):
		default:
			t.Fatalf("unexpected concurrent soft delete result: %v", err)
		}
	}
	if success != 1 {
		t.Fatalf("expected exactly one soft delete, got %d", success)
	}
	if current := readHashes(); current != initial {
		t.Fatal("soft deletion changed a governance ledger")
	}
	migrationAssert(t, db, "expired dispatch remains queued and unclaimed in the ledger", `SELECT state='QUEUED'
		AND expires_at<=clock_timestamp() AND reserved_at IS NULL AND receipt_at IS NULL
		FROM jarvis.recovery_dispatches WHERE job_id=$1`, reboot.JobID)
	migrationAssert(t, db, "thread tombstone and every link remain", `SELECT
		t.archived_at IS NOT NULL AND t.deleted_at>=t.archived_at AND t.revision=3
		AND g.incident_id=$2 AND g.recovery_id=$3 AND g.canary_id=$4 AND g.shadow_id=$5
		FROM jarvis.threads t JOIN jarvis.runs r ON r.thread_id=t.id
		JOIN jarvis.governance_links g ON g.run_id=r.id WHERE t.id=$1`,
		thread, incident, reboot.JobID, canary, shadow)
	if _, err := st.JarvisAgentThreadSource(ctx, actor, "incident", incident); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("soft-deleted thread still linked from governance UI: %v", err)
	}
}

func TestJarvisAgentPGConstraintSQLStates(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	_, run, _ := seedAgentInterruptedDispatch(t, db)
	t.Run("delete_restrict_23001", func(t *testing.T) {
		assertMigrationPQError(t, db, "23001", "governance_links_run_id_interrupt_revision_fkey",
			`DELETE FROM jarvis.checkpoints WHERE run_id=$1 AND revision=1`, run)
	})
	t.Run("unknown_interrupt_checkpoint_23503", func(t *testing.T) {
		assertMigrationPQError(t, db, "23503", "governance_links_run_id_interrupt_revision_fkey",
			`UPDATE jarvis.governance_links SET interrupt_revision=2 WHERE run_id=$1`, run)
	})
	t.Run("one_live_run_23505", func(t *testing.T) {
		assertMigrationPQError(t, db, "23505", "jarvis_agent_one_live_run",
			`INSERT INTO jarvis.runs(id,thread_id,request_id,request_sha,intent,target_device_id,
				initiating_session_sha,initiating_session_expires_at,state,deadline)
			SELECT $2,thread_id,$3,request_sha,intent,target_device_id,initiating_session_sha,
				initiating_session_expires_at,'QUEUED',deadline FROM jarvis.runs WHERE id=$1`,
			run, uuid.NewString(), uuid.NewString())
	})
	t.Run("event_allowlist_23514", func(t *testing.T) {
		assertMigrationPQError(t, db, "23514", "stream_events_event_type_check",
			`INSERT INTO jarvis.stream_events(run_id,seq,event_type,payload) VALUES($1,1,'unknown','{}'::jsonb)`, run)
	})
}
