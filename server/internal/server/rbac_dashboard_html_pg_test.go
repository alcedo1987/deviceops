//go:build integration

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestRBACStep4DashboardHTMLCapabilitiesPG(t *testing.T) {
	db, _, sessions := step4HTTPFixture(t)
	pg := store.NewPGStore(db)
	node := store.OrganizationNodeID("step4b-test-project", []store.LabelValue{{Key: "test_site", Value: "east"}})
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(name) VALUES ('dashboard-html-read'), ('dashboard-html-write');
		INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT id, unnest(ARRAY['device.read','release.read','governance.read'])
		FROM iam.rbac_roles WHERE name='dashboard-html-read';
		INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT id, unnest(ARRAY['release.create','release.lifecycle','remote_desktop.session.manage','enrollment.approve'])
		FROM iam.rbac_roles WHERE name='dashboard-html-write';
		INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
		SELECT unnest(ARRAY['step4b-actor-east','step4b-actor-west','step4b-actor-global']),id,'global'
		FROM iam.rbac_roles WHERE name='dashboard-html-read';
		INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
		SELECT 'step4b-actor-global',id,'global' FROM iam.rbac_roles WHERE name='dashboard-html-write';`)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		SELECT 'step4b-actor-east',id,'device_node','step4b-test-project',$1
		FROM iam.rbac_roles WHERE name='dashboard-html-write'`, node)

	const (
		eastBatch  = "de000000-0000-4000-8000-000000000101"
		mixedBatch = "de000000-0000-4000-8000-000000000102"
	)
	w1aPGExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,owner_user_id)
		VALUES ('de000000-0000-4000-8000-000000000001','dashboard-fixture.exe',1,'windows_app',repeat('f',64),'/offline-fixture','global_shared','user-admin');
		INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,total_devices,created_by)
		VALUES ('de000000-0000-4000-8000-000000000011','East release','de000000-0000-4000-8000-000000000001','windows_app',1,'user-admin'),
		       ('de000000-0000-4000-8000-000000000012','Mixed release','de000000-0000-4000-8000-000000000001','windows_app',2,'user-admin');
		INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,total_devices,is_seed_batch)
		VALUES ('de000000-0000-4000-8000-000000000011','de000000-0000-4000-8000-000000000101',1,1,false),
		       ('de000000-0000-4000-8000-000000000012','de000000-0000-4000-8000-000000000102',1,1,false),
		       ('de000000-0000-4000-8000-000000000012','de000000-0000-4000-8000-000000000103',2,1,true);
		INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status)
		VALUES ('de000000-0000-4000-8000-000000000101','step4b-east','de000000-0000-4000-8000-000000000001','needs_attended'),
		       ('de000000-0000-4000-8000-000000000102','step4b-east','de000000-0000-4000-8000-000000000001','needs_attended'),
		       ('de000000-0000-4000-8000-000000000103','step4b-west','de000000-0000-4000-8000-000000000001','pending');`)

	admin, err := pg.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	adminToken := strings.Repeat("f", 64)
	if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{TokenHash: hashDashboardAuthToken(adminToken), UserID: admin.ID,
		ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, admin.PasswordHash); err != nil {
		t.Fatal(err)
	}
	sessions["admin"] = &http.Cookie{Name: dashboardAuthCookieName, Value: adminToken}

	proposalBytes := []byte(`{"schema":"deviceops.lab.proposal-receipt.v1","eventId":"dashboard-event","status":"PASS","proposal":{"diagnosis":"fixture","rationale":"fixture","evidenceRefs":["fixture-health"],"recommendedAction":"restart_demo_after_approval","state":"PROPOSAL_ONLY","requiresHumanApproval":true}}`)
	proposalHash := sha256.Sum256(proposalBytes)
	digest := hex.EncodeToString(proposalHash[:])
	proposal, err := labrecovery.ReadProposal(proposalBytes, "dashboard-event", labrecovery.Restart, digest)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.recovery = &recoveryTestJobs{job: labrecovery.Job{
		ID: "dashboard-event", Target: "step4b-east", State: "PROPOSED", Recommendation: labrecovery.Restart,
		ProposalSHA256: digest, Proposal: proposal, OriginalProposal: proposalBytes, ProposalExpires: time.Now().Add(time.Hour),
	}}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))

	const (
		create     = `<form id="release-create-form"`
		attend     = `>接管安装</button>`
		remote     = `>远程桌面</button>`
		enroll     = `aria-label="全选"`
		keyCreate  = `>创建 key</button>`
		recoverJob = `>查看提案原字节</a>`
	)
	assertHTML := func(actor, path, marker string, want bool) {
		t.Helper()
		body := step4HTTP(t, h, http.MethodGet, path, sessions[actor], http.StatusOK)
		if strings.Contains(body, marker) != want {
			t.Errorf("%s %s marker %q: want visible=%t", actor, path, marker, want)
		}
	}
	for _, tc := range []struct {
		actor string
		path  string
		mark  string
		want  bool
	}{
		{"west", "/dashboard/", create, false},
		{"east", "/dashboard/", create, true},
		{"global", "/dashboard/", create, true},
		{"west", "/dashboard/devices/step4b-east", remote, false},
		{"east", "/dashboard/devices/step4b-east", remote, true},
		{"east", "/dashboard/devices/step4b-west", remote, false},
		{"global", "/dashboard/devices/step4b-west", remote, true},
		{"west", "/dashboard/batches/" + eastBatch, attend, false},
		{"east", "/dashboard/batches/" + eastBatch, attend, true},
		{"east", "/dashboard/batches/" + mixedBatch, attend, false},
		{"global", "/dashboard/batches/" + mixedBatch, attend, true},
		{"admin", "/dashboard/enrollments", enroll, true},
		{"admin", "/dashboard/enrollment-keys", keyCreate, true},
		{"east", "/dashboard/recovery", recoverJob, false},
		{"global", "/dashboard/recovery", recoverJob, false},
		{"admin", "/dashboard/recovery", recoverJob, true},
	} {
		assertHTML(tc.actor, tc.path, tc.mark, tc.want)
	}
	step4HTTP(t, h, http.MethodGet, "/dashboard/enrollments", sessions["east"], http.StatusForbidden)
	step4HTTP(t, h, http.MethodGet, "/dashboard/enrollment-keys", sessions["global"], http.StatusForbidden)
	original := "/api/v1/ops/recovery/dashboard-event/proposal?version=" + digest
	step4HTTP(t, h, http.MethodGet, original, sessions["global"], http.StatusForbidden)
	if raw := step4HTTP(t, h, http.MethodGet, original, sessions["admin"], http.StatusOK); raw != string(proposalBytes) {
		t.Fatal("recovery proposal bytes differ from displayed evidence")
	}

	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET emergency_read_only=true WHERE id=1`)
	assertHTML("global", "/dashboard/", create, false)
	assertHTML("global", "/dashboard/devices/step4b-west", remote, false)
	assertHTML("global", "/dashboard/batches/"+mixedBatch, attend, false)
	assertHTML("admin", "/dashboard/enrollments", enroll, false)
	assertHTML("admin", "/dashboard/enrollment-keys", keyCreate, false)
	assertHTML("admin", "/dashboard/recovery", recoverJob, false)
	step4HTTP(t, h, http.MethodGet, original, sessions["admin"], http.StatusForbidden)
}
