//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJarvisAgentRBACAuthorityPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	admin := jarvisAgentPGActor(t, db, "agent-rbac-admin", "admin", "global")
	actor := jarvisAgentPGActor(t, db, "agent-rbac-operator", "operator", "restricted")
	const deviceID = "agent-rbac-device"
	seedConfigDevice(t, db, deviceID)
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
	   VALUES ($1,'region','west','manual');`, deviceID)
	const project = "agent-rbac-fixture-project"
	nodeWest := seedJarvisPGNode(t, db, project, "west")
	nodeOther := seedJarvisPGNode(t, db, project, "other")
	// Node-bound thread capabilities admit safe resolution even for an
	// untargeted thread. Exact device authorization still follows lookup.
	migrationExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, actor.UserID)
	actions := append([]string{"agent.thread.read", "agent.thread.write", "agent.run.cancel"}, jarvisPGDeviceActions...)
	role := grantJarvisPGRole(t, db, actor.UserID, project, nodeWest, false, actions...)
	bindJarvisPGRole(t, db, actor.UserID, role, project, nodeOther, false)
	ctx := t.Context()
	s := NewPGStore(db)
	thread, err := s.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "Synthetic scoped thread")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("targetless owned thread admits a node-scoped principal", func(t *testing.T) {
		got, err := s.GetJarvisAgentThread(ctx, actor, thread.ID, JarvisAgentMessageQuery{})
		if err != nil || got.ID != thread.ID {
			t.Fatalf("node capability did not admit an owned targetless thread: %+v %v", got, err)
		}
	})
	run, err := s.CreateJarvisAgentTurn(ctx, actor, thread.ID, JarvisAgentTurnInput{
		RequestID: uuid.NewString(), ExpectedRevision: thread.Revision, Text: "Synthetic scoped request", DeviceID: deviceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Q: "scoped"})
	if err != nil || list.Counts.Active != 1 || len(list.Items) != 1 || list.Items[0].ID != thread.ID {
		t.Fatalf("scoped list/count: %+v %v", list, err)
	}
	if _, err := s.GetJarvisAgentThread(ctx, admin, thread.ID, JarvisAgentMessageQuery{}); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("cross-owner thread exposure: %v", err)
	}
	batch, err := s.ReadJarvisAgentStream(ctx, actor, thread.ID, run.ID, 0, 12)
	if err != nil || batch.AuthorityVersion <= 0 || len(batch.Events) != 1 {
		t.Fatalf("scope-bound event batch: %+v %v", batch, err)
	}
	if err := s.CheckJarvisAgentStreamAuthority(ctx, actor, thread.ID, batch.AuthorityVersion, batch.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	workers, err := s.PullJarvisAgentWork(ctx, "worker-A", 1, 15*time.Second)
	if err != nil || len(workers) != 1 {
		t.Fatalf("claim scoped authority: %+v %v", workers, err)
	}
	lease := workers[0].Lease
	input := json.RawMessage(`{"device_id":"` + deviceID + `"}`)
	if _, err := s.ReadJarvisAgentTool(ctx, "worker-A", lease, "device_status", input); err != nil {
		t.Fatal(err)
	}

	migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	if _, err := s.RenewJarvisAgentWork(ctx, "worker-A", lease, 15*time.Second); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("stale lease renewed: %v", err)
	}
	if _, err := s.ReadJarvisAgentTool(ctx, "worker-A", lease, "device_status", input); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("stale lease read telemetry: %v", err)
	}
	if err := s.CheckJarvisAgentStreamAuthority(ctx, actor, thread.ID, batch.AuthorityVersion, batch.AuthorityDigest); !errors.Is(err, ErrJarvisAgentCursor) {
		t.Fatalf("stale batch passed the output fence: %v", err)
	}
	migrationAssert(t, db, "no extra tool event or governance side effect", `SELECT
		(SELECT count(*) FROM jarvis.run_authority)=1
		AND (SELECT count(*) FROM jarvis.stream_events WHERE event_type='step')=1
		AND NOT EXISTS(SELECT 1 FROM jarvis.governance_links)`)

	migrationExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2 AND node_id=$3`, actor.UserID, role, nodeWest)
	list, err = s.ListJarvisAgentThreads(ctx, actor, JarvisAgentListQuery{Q: "scoped"})
	if err != nil || list.Counts.Active != 0 || len(list.Items) != 0 {
		t.Fatalf("revoked target visible before filtering: %+v %v", list, err)
	}
	if _, err := s.ReadJarvisAgentStream(ctx, actor, thread.ID, run.ID, 0, 12); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("revoked target SSE discovery: %v", err)
	}
}
