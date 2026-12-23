//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/google/uuid"
)

type step5cReleaseCase struct {
	Task    string   `json:"task"`
	Name    string   `json:"name"`
	Batches []string `json:"batches"`
	Thread  string   `json:"thread,omitempty"`
}

func seedStep5CRelease(t *testing.T, f operationHTMLFixture, label, fileID string, groups [][]string, seed string) step5cReleaseCase {
	t.Helper()
	r := step5cReleaseCase{Task: uuid.NewString(), Name: "Synthetic Release " + label}
	n := 0
	for _, group := range groups {
		n += len(group)
	}
	w1aPGExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,total_batches,total_devices,created_by)
		VALUES($1,$2,$3,'windows_app',$4,$5,'5b-maker')`, r.Task, r.Name, fileID, len(groups), n)
	if seed != "" {
		w1aPGExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'role','super_seed') ON CONFLICT DO NOTHING`, seed)
		id := uuid.NewString()
		w1aPGExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,is_seed_batch,total_devices)
			VALUES($1,$2,0,true,1)`, r.Task, id)
		w1aPGExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id) VALUES($1,$2,$3)`, id, seed, fileID)
	}
	for i, devices := range groups {
		id := uuid.NewString()
		r.Batches = append(r.Batches, id)
		w1aPGExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,total_devices)
			VALUES($1,$2,$3,$4)`, r.Task, id, i+1, len(devices))
		for _, device := range devices {
			w1aPGExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id) VALUES($1,$2,$3)`, id, device, fileID)
		}
	}
	return r
}

func TestOperationReviewStep5CReleaseChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to the isolated Release browser workflow")
	}
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	f := newOperationHTMLFixture(t)
	grantJarvisFixtureRole(t, f.db, "5b-maker", "", "", "release.read", "release.lifecycle", "file.read", "operation.software_release.draft.create", "agent.thread.read", "agent.thread.write",
		"agent.action_draft.read", "agent.action_draft.create", "agent.action_draft.confirm")
	grantJarvisFixtureRole(t, f.db, "5b-checker", "", "", "release.read", "release.lifecycle", "file.read", "operation.software_release.review.decide", "agent.action_draft.approve")
	_, _ = step5cPolicyFixture(t, f)
	const seed = "5c-release-seed"
	const attend = "5c-release-attend"
	for _, id := range []string{seed, attend} {
		w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats,capabilities,capabilities_received_at)
			SELECT $1,$1,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats,capabilities,clock_timestamp() FROM fleet.devices WHERE id=$2`, id, f.device)
		w1aPGExec(t, f.db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
			VALUES($1,$1,'5b-browser-key','active','rel5c',clock_timestamp(),$2)`, id, uuid.NewString())
	}
	fileID := uuid.NewString()
	w1aPGExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,http_url)
		VALUES($1,'synthetic.exe',64,'windows_app',repeat('a',64),'/synthetic','http://127.0.0.1:18777/synthetic/download')`, fileID)
	direct := seedStep5CRelease(t, f, "direct", fileID, [][]string{{f.device}}, "")
	self := seedStep5CRelease(t, f, "self", fileID, [][]string{{step5cOtherDevice}}, "")
	plan := seedStep5CRelease(t, f, "whole plan", fileID, [][]string{{f.device}, {step5cOtherDevice}}, seed)
	attendance := seedStep5CRelease(t, f, "attended", fileID, [][]string{{attend}}, "")
	w1aPGExec(t, f.db, `UPDATE delivery.release_tasks SET install_args='/quiet',status='running' WHERE task_id=$1`, attendance.Task)
	w1aPGExec(t, f.db, `UPDATE delivery.release_batches SET status='pushing' WHERE batch_id=$1`, attendance.Batches[0])
	w1aPGExec(t, f.db, `UPDATE delivery.release_batch_devices SET status='needs_attended' WHERE batch_id=$1`, attendance.Batches[0])
	w1aPGAssert(t, f.db, "draft work has no speculative effects", `SELECT NOT EXISTS(SELECT FROM ops.operation_requests)
		AND NOT EXISTS(SELECT FROM ops.operation_permits) AND NOT EXISTS(SELECT FROM ops.commands)`)
	agent := make(map[string]step5cReleaseCase)
	for _, mode := range []string{"direct", "self_confirm", "dual_review"} {
		c := seedStep5CRelease(t, f, "agent "+mode, fileID, [][]string{{f.device}}, "")
		c.Thread = uuid.NewString()
		candidate, err := json.Marshal(map[string]any{"operation_candidate": map[string]any{
			"verb": "release.start", "object_id": c.Task, "device_ids": []string{f.device},
			"input": map[string]any{},
		}})
		if err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, f.db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
			SELECT $1,id,created_at,gen_random_uuid(),sha256('fixture'::bytea),2 FROM iam.users WHERE id='5b-maker'`, c.Thread)
		w1aPGExec(t, f.db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,status,result_payload,actor_authz_version,completed_at)
			VALUES(gen_random_uuid(),$1,1,gen_random_uuid(),sha256('fixture'::bytea),'ops_run','completed',$2::jsonb,1,clock_timestamp())`, c.Thread, string(candidate))
		agent[mode] = c
	}
	start := func() *httptest.Server {
		s := NewServer(f.pg, NewConnectionManager(), w1aPGOrigin)
		s.EnableUnifiedDashboard()
		s.EnableJarvisAgentChat()
		s.StartRBACAuthorityEvents(t.Context())
		origin := httptest.NewServer(s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), f.pg)))
		t.Cleanup(origin.Close)
		return origin
	}
	a, b := start(), start()
	// Fail with the exact denying projection (not a generic browser timeout).
	maker := w1aPGLogin(t, f.handlers[0], "5b-maker", f.password)
	var identity struct {
		Actions []string `json:"actions"`
	}
	jarvisTestRead(t, step5cJSONRequest(t, f.handlers[0], maker, http.MethodGet, "/api/v1/ops/auth/whoami", nil, 200), &identity)
	for _, action := range []string{"release.read", "release.lifecycle", "operation.software_release.draft.create"} {
		if !slices.Contains(identity.Actions, action) {
			t.Fatalf("maker is missing fixture action %s", action)
		}
	}
	var release struct {
		Allowed []string `json:"allowed_actions"`
		Task    struct {
			Status string `json:"status"`
		} `json:"task"`
	}
	result := step5cJSONRequest(t, f.handlers[0], maker, http.MethodGet, "/api/v1/ops/releases/"+direct.Task, nil, 200)
	jarvisTestRead(t, result, &release)
	if result.Header().Get(managementWriteHeader) != "1" || release.Task.Status != "draft" || !slices.Contains(release.Allowed, "review_plan") {
		t.Fatalf("missing authorize release projection: status=%s allowed=%v writable=%q", release.Task.Status, release.Allowed, result.Header().Get(managementWriteHeader))
	}
	manifest, err := json.Marshal(map[string]any{"maker": a.URL, "reviewer": b.URL, "direct": direct, "self": self, "plan": plan, "attendance": attendance, "agent": agent})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/operation-review-step5c-release.spec.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(name); ok {
			command.Env = append(command.Env, name+"="+v)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_STEP5C_RELEASE_FIXTURE="+string(manifest), "DEVICEOPS_STEP5C_RELEASE_PASSWORD="+f.password)
	out, err := command.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(out, []byte(f.password), []byte("[redacted]")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "OPERATION_REVIEW_STEP5C_RELEASE_CHROME_PASS") {
		t.Fatal("missing Release Chrome marker")
	}
	w1aPGAssert(t, f.db, "three mutually exclusive planned effects and a new resume generation", `SELECT
		(SELECT count(*) FROM ops.operation_requests WHERE verb='release.start' AND source='native')=3
		AND (SELECT count(*) FROM ops.operation_requests WHERE verb='release.start' AND source='agent_draft')=3
		AND (SELECT count(*) FROM ops.operation_requests WHERE verb='release.resume')=1
		AND (SELECT count(*) FROM ops.operation_decisions d JOIN ops.operation_requests r ON d.request_id=r.id
			WHERE r.verb IN ('release.start','release.resume') AND d.effective_mode='dual_review' AND d.decider_user_id='5b-checker')=3
		AND (SELECT count(*) FROM ops.operation_decisions d JOIN ops.operation_requests r ON d.request_id=r.id
			WHERE r.verb='release.start' AND d.effective_mode='self_confirm' AND d.decider_user_id='5b-maker')=2
		AND EXISTS(SELECT FROM delivery.release_tasks WHERE task_id=$1 AND status='running' AND dispatch_generation=1)
		AND (SELECT count(*) FROM ops.operation_permits p JOIN ops.operation_requests r ON r.id=p.request_id
			JOIN ops.operation_domain_bindings b ON b.request_id=r.id
			WHERE b.release_task_id=$1 AND r.verb='release.start' AND r.state='invalidated'
			  AND r.effective_mode='dual_review' AND p.state='cancelled')=3
		AND (SELECT count(*) FROM ops.commands WHERE payload_json::jsonb->>'batch_id'=$2::text AND status='rejected')=1
		AND (SELECT count(*) FROM delivery.release_attended_attempts
			WHERE batch_id=$3 AND state='dispatching' AND actor_id='5b-maker')=1
		AND (SELECT count(*) FROM ops.operation_permits
			WHERE verb='release.attend_install' AND state='queued' AND device_id=$4)=1
		AND NOT EXISTS(SELECT FROM ops.commands WHERE device_id=$4)`, plan.Task, plan.Batches[0], attendance.Batches[0], attend)
	t.Log("OPERATION_REVIEW_STEP5C_RELEASE_PG_PASS native_start=3 jarvis_start=3 whole_plan_approvals=2 cancelled_old_permits=3 old_batch_commands_rejected=1 stream_only_permit=1 attendance_http_commands=0")
}
