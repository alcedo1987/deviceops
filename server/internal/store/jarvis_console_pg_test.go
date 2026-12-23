//go:build integration

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/google/uuid"
)

func TestJarvisConsoleTurnPostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	ctx := t.Context()
	st := NewPGStore(db)
	actor := jarvisAgentPGActor(t, db, "jarvis-console-operator", "operator", "restricted")
	outsider := jarvisAgentPGActor(t, db, "jarvis-console-viewer", "viewer", "global")
	const accessProject = "console-turn-fixture"
	node := seedJarvisPGNode(t, db, accessProject, "A")
	deviceRole := grantJarvisPGRole(t, db, actor.UserID, accessProject, node, false, jarvisPGDeviceActions...)
	newThread := func(t *testing.T) JarvisAgentThread {
		t.Helper()
		thread, err := st.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "Synthetic console")
		if err != nil {
			t.Fatal(err)
		}
		return thread
	}
	admit := func(t *testing.T, threadID, input string) JarvisConsoleAdmission {
		t.Helper()
		entry, err := st.AdmitJarvisConsoleTurn(ctx, actor, threadID,
			JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: input, Kind: "query"})
		if err != nil || entry.Turn.Status != "pending" || entry.Turn.CompletedAt != nil {
			t.Fatalf("admit failed: %+v %v", entry, err)
		}
		return entry
	}
	complete := func(t *testing.T, threadID string, admission JarvisConsoleAdmission) JarvisConsoleTurn {
		t.Helper()
		at := time.Now().UTC()
		query := jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: 1,
			Action: "aggregate", Filters: []jarvisquery.Filter{{Field: "name", Op: "eq", Value: "synthetic-narrow-condition"}}}
		turn, err := st.CompleteJarvisConsoleTurn(ctx, actor, threadID, admission.Turn.ID, JarvisConsoleCompletion{
			Kind: "query", Status: "completed", DatasetID: jarvisquery.DatasetDevices, Action: "aggregate", AuditStatus: "READY",
			Query: &query, ObservedAt: &at, Result: json.RawMessage(`{"totals":{"device_count":190867},"rows":[]}`),
			Display: json.RawMessage(`{"message":"synthetic result"}`), TokenUsage: json.RawMessage(`{"prompt_tokens":12}`),
		})
		if err != nil || turn.Status != "completed" || turn.CompletedAt == nil || turn.Query == nil {
			t.Fatalf("completion failed: %+v %v", turn, err)
		}
		return turn
	}
	clarificationCompletion := func(c jarvisquery.Clarification, allowRemote bool) JarvisConsoleCompletion {
		message, choices := c.Display(allowRemote)
		display, _ := json.Marshal(jarvisConsoleClarifyDisplay{Kind: "intent", Message: message, Choices: choices})
		return JarvisConsoleCompletion{Kind: "clarify", Status: "completed", Display: display,
			RequiresRemote: c.RemoteSelection, Clarification: &c}
	}
	createClarification := func(t *testing.T, ctx context.Context, threadID, kind string, c jarvisquery.Clarification) JarvisConsoleTurn {
		t.Helper()
		first, err := st.AdmitJarvisConsoleTurn(ctx, actor, threadID, JarvisConsoleTurnInput{
			RequestID: uuid.NewString(), Text: "合成澄清", Kind: kind,
		})
		if err != nil {
			t.Fatal(err)
		}
		turn, err := st.CompleteJarvisConsoleTurn(ctx, actor, threadID, first.Turn.ID, clarificationCompletion(c, true))
		if err != nil || turn.Masked || !turn.ClarificationActive || turn.Status != "completed" || turn.Query != nil {
			t.Fatalf("clarification completion: %+v %v", turn, err)
		}
		return turn
	}

	t.Run("idempotency_and_actor_authority_version", func(t *testing.T) {
		thread := newThread(t)
		in := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: "合成在线设备统计", Kind: "query"}
		var entries [2]JarvisConsoleAdmission
		var errs [2]error
		var admissions sync.WaitGroup
		for i := range entries {
			admissions.Go(func() {
				entries[i], errs[i] = st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, in)
			})
		}
		admissions.Wait()
		first, repeat := entries[0], entries[1]
		if first.Replay {
			first, repeat = repeat, first
		}
		if errs[0] != nil || errs[1] != nil || first.Turn.Ordinal != 1 || first.Replay || first.Previous != nil ||
			!repeat.Replay || repeat.Turn.ID != first.Turn.ID {
			t.Fatalf("concurrent same ID and body: %+v %v", entries, errs)
		}
		in.Text += "异体"
		if _, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, in); !errors.Is(err, ErrJarvisAgentConflict) {
			t.Fatalf("same ID different body: %v", err)
		}
		if _, err := st.AdmitJarvisConsoleTurn(ctx, outsider, thread.ID, in); !errors.Is(err, ErrJarvisAgentForbidden) {
			t.Fatalf("viewer write: %v", err)
		}
		if _, err := st.ListJarvisConsoleTurns(ctx, outsider, thread.ID, 0, 20); !errors.Is(err, ErrJarvisAgentNotFound) {
			t.Fatalf("foreign reader: %v", err)
		}
		migrationAssert(t, db, "Legacy pending version is authoritative instead of zero", `
			SELECT t.actor_authz_version=a.authz_version AND a.authz_version>0 AND t.completed_at IS NULL
			FROM jarvis.turns t CROSS JOIN iam.rbac_authority a WHERE t.id=$1 AND a.id=1`, first.Turn.ID)
		if _, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "archive", thread.Revision); !errors.Is(err, ErrJarvisAgentConflict) {
			t.Fatalf("archive pending: %v", err)
		}
	})
	t.Run("masked_planner_denial_replays_as_forbidden", func(t *testing.T) {
		thread := newThread(t)
		denyRemote := WithJarvisConsoleRemoteAuthority(ctx, false)
		input := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: "合成远控选台", Kind: "query"}
		first, err := st.AdmitJarvisConsoleTurn(denyRemote, actor, thread.ID, input)
		if err != nil || first.AllowRemote {
			t.Fatalf("remote admission snapshot: %+v %v", first, err)
		}
		result, err := st.CompleteJarvisConsoleTurn(denyRemote, actor, thread.ID, first.Turn.ID, JarvisConsoleCompletion{
			Kind: "remote_select", Status: "failed", DatasetID: jarvisquery.DatasetDevices,
			Action: jarvisquery.List, AuditStatus: "FORBIDDEN",
			Display: json.RawMessage(`{"error_code":"FORBIDDEN"}`),
			Planner: jarvisquery.PlannerAudit{Source: jarvisquery.PlannerRejected, FallbackReason: jarvisquery.PermissionDenied},
		})
		if err != nil || !result.Masked || result.Display != nil {
			t.Fatalf("denied remote turn did not mask its contents: %+v %v", result, err)
		}
		if _, err := st.AdmitJarvisConsoleTurn(denyRemote, actor, thread.ID, input); !errors.Is(err, ErrJarvisAgentForbidden) {
			t.Fatalf("masked retry lost the original denial: %v", err)
		}
		input.Text += "异体"
		if _, err := st.AdmitJarvisConsoleTurn(denyRemote, actor, thread.ID, input); !errors.Is(err, ErrJarvisAgentConflict) {
			t.Fatalf("changed input did not conflict: %v", err)
		}
	})
	t.Run("intent_clarification_accepts_one_reply_without_organization_access", func(t *testing.T) {
		thread := newThread(t)
		noOrg := WithJarvisConsoleDisclosure(ctx, true, false)
		clarification := jarvisquery.Clarification{Reason: "missing_intent", MissingField: "action", Platform: "android"}
		parent := createClarification(t, noOrg, thread.ID, "query", clarification)
		page, err := st.ListJarvisConsoleTurns(noOrg, actor, thread.ID, 0, 20)
		if err != nil || len(page.Items) != 1 || !page.Items[0].ClarificationActive || page.Items[0].Masked {
			t.Fatalf("organization-less history: %+v %v", page, err)
		}
		inputs := []JarvisConsoleTurnInput{
			{RequestID: uuid.NewString(), Kind: "query", ParentOrdinal: parent.Ordinal, OptionID: "action:aggregate"},
			{RequestID: uuid.NewString(), Kind: "query", ParentOrdinal: parent.Ordinal, OptionID: "action:list"},
		}
		var results [2]JarvisConsoleAdmission
		var replyErrors [2]error
		var replies sync.WaitGroup
		for i, input := range inputs {
			replies.Go(func() { results[i], replyErrors[i] = st.AdmitJarvisConsoleTurn(noOrg, actor, thread.ID, input) })
		}
		replies.Wait()
		winner := 0
		if replyErrors[0] != nil {
			winner = 1
		}
		child := results[winner]
		if replyErrors[winner] != nil || !errors.Is(replyErrors[1-winner], ErrJarvisAgentConflict) ||
			child.Turn.Ordinal != parent.Ordinal+1 || child.Turn.ParentOrdinal != parent.Ordinal ||
			!child.Turn.ClarificationReply || child.ClarificationQuery == nil {
			t.Fatalf("competing replies: %+v %v", results, replyErrors)
		}
		wantAction := []string{jarvisquery.Aggregate, jarvisquery.List}[winner]
		if child.ClarificationQuery.Action != wantAction || !slices.Equal(child.ClarificationQuery.Filters,
			[]jarvisquery.Filter{{Field: "platform", Op: "eq", Value: "android"}}) {
			t.Fatalf("wrong bound choice: %+v", child.ClarificationQuery)
		}
		if _, err := st.CompleteJarvisConsoleTurn(noOrg, actor, thread.ID, child.Turn.ID,
			clarificationCompletion(clarification, true)); !errors.Is(err, ErrJarvisAgentInvalid) {
			t.Fatalf("derived turn allowed another intent clarification: %v", err)
		}
		migrationAssert(t, db, "exactly one clarification reply exists", `SELECT count(*)=1
			FROM jarvis.turns WHERE thread_id=$1 AND parent_ordinal=$2 AND meta->>'clarification_reply'='true'`, thread.ID, parent.Ordinal)
		replayed, err := st.AdmitJarvisConsoleTurn(noOrg, actor, thread.ID, inputs[winner])
		if err != nil || !replayed.Replay || replayed.Turn.ID != child.Turn.ID || replayed.ClarificationQuery != nil {
			t.Fatalf("same ID retry: %+v %v", replayed, err)
		}
		persisted, err := st.GetJarvisConsoleTurn(noOrg, actor, thread.ID, parent.Ordinal)
		if err != nil || persisted.ClarificationActive || persisted.Masked {
			t.Fatalf("consumed clarification history: %+v %v", persisted, err)
		}
		completion := JarvisConsoleCompletion{Kind: "query", Status: "completed", Query: child.ClarificationQuery,
			DatasetID: jarvisquery.DatasetDevices}
		if _, err := st.CompleteJarvisConsoleTurn(noOrg, actor, thread.ID, child.Turn.ID, completion); err != nil {
			t.Fatal(err)
		}
		next := admit(t, thread.ID, "那 Android 呢")
		completion.ClarificationReply = true
		linked, err := st.CompleteJarvisConsoleTurn(noOrg, actor, thread.ID, next.Turn.ID, completion)
		if err != nil || !linked.ClarificationReply {
			t.Fatalf("linked continuation lost the clarification marker: %+v %v", linked, err)
		}
	})
	t.Run("clarification_remote_and_device_authority_rechecked", func(t *testing.T) {
		thread := newThread(t)
		parent := createClarification(t, ctx, thread.ID, "remote_select", jarvisquery.Clarification{
			Reason: "missing_scope", MissingField: "platform", RemoteSelection: true,
		})
		migrationAssert(t, db, "remote clarification retains private authority marker", `SELECT meta->>'requires_remote'='true'
			AND normalized_query IS NULL AND result_payload IS NULL FROM jarvis.turns WHERE id=$1`, parent.ID)
		remoteReply := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Kind: "query", ParentOrdinal: parent.Ordinal, OptionID: "platform:android"}
		for _, restricted := range []context.Context{WithJarvisConsoleRemoteAuthority(ctx, false),
			WithJarvisConsoleDisclosure(ctx, false, true)} {
			masked, err := st.GetJarvisConsoleTurn(restricted, actor, thread.ID, parent.Ordinal)
			if err != nil || !masked.Masked || masked.ClarificationActive || masked.Display != nil {
				t.Fatalf("revoked clarification leaked: %+v %v", masked, err)
			}
			if _, err := st.AdmitJarvisConsoleTurn(restricted, actor, thread.ID, remoteReply); !errors.Is(err, ErrJarvisAgentForbidden) {
				t.Fatalf("revoked clarification was admitted: %v", err)
			}
		}
		child, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, remoteReply)
		if err != nil || !child.AllowRemote || child.Turn.Kind != "remote_select" || child.Turn.Ordinal != parent.Ordinal+1 ||
			child.ClarificationQuery == nil || !child.ClarificationQuery.RemoteSelection || child.ClarificationQuery.Limit != jarvisquery.RemoteLimit {
			t.Fatalf("authorized remote clarification reply: %+v %v", child, err)
		}
	})
	t.Run("ordinary_clarification_hides_revoked_remote_alternative", func(t *testing.T) {
		thread := newThread(t)
		parent := createClarification(t, ctx, thread.ID, "query", jarvisquery.Clarification{Reason: "missing_intent", MissingField: "action"})
		noRemote := WithJarvisConsoleRemoteAuthority(ctx, false)
		turn, err := st.GetJarvisConsoleTurn(noRemote, actor, thread.ID, parent.Ordinal)
		if err != nil || turn.Masked || !turn.ClarificationActive || bytes.Contains(turn.Display, []byte("action:remote")) ||
			!bytes.Contains(turn.Display, []byte("action:list")) {
			t.Fatalf("revoked remote option disclosure: %+v %v", turn, err)
		}
		input := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Kind: "query", ParentOrdinal: parent.Ordinal, OptionID: "action:remote"}
		if _, err := st.AdmitJarvisConsoleTurn(noRemote, actor, thread.ID, input); !errors.Is(err, ErrJarvisAgentForbidden) {
			t.Fatalf("revoked optional remote choice was admitted: %v", err)
		}
		newer := admit(t, thread.ID, "后续独立问题")
		input.OptionID = "action:list"
		if _, err := st.AdmitJarvisConsoleTurn(noRemote, actor, thread.ID, input); !errors.Is(err, ErrJarvisAgentConflict) || newer.Turn.Ordinal != parent.Ordinal+1 {
			t.Fatalf("stale clarification consumed an ordinal or admitted: %+v %v", newer, err)
		}
	})
	t.Run("ops_interleave_with_fast_queries_and_keyset_pages", func(t *testing.T) {
		thread := newThread(t)
		run, err := st.CreateJarvisAgentTurn(ctx, actor, thread.ID, JarvisAgentTurnInput{
			RequestID: uuid.NewString(), ExpectedRevision: thread.Revision, Text: "合成慢调查", Intent: "read_only",
		})
		if err != nil {
			t.Fatal(err)
		}
		first := admit(t, thread.ID, "合成快查询一")
		second := admit(t, thread.ID, "合成快查询二")
		if first.Turn.Ordinal != 2 || second.Turn.Ordinal != 3 || first.Previous == nil ||
			first.Previous.Kind != "ops_run" || second.Previous == nil || second.Previous.Status != "pending" {
			t.Fatalf("incorrect adjacency: first=%+v second=%+v", first, second)
		}
		complete(t, thread.ID, second)
		page, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, 0, 2)
		if err != nil || len(page.Items) != 2 || page.NextBefore != 2 ||
			page.Items[0].Ordinal != 2 || page.Items[0].Status != "pending" ||
			page.Items[1].Ordinal != 3 || page.Items[1].Status != "completed" {
			t.Fatalf("latest page: %+v %v", page, err)
		}
		previous, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, page.NextBefore, 2)
		if err != nil || len(previous.Items) != 1 || previous.Items[0].RunID != run.ID ||
			previous.Items[0].Ordinal != 1 || previous.Items[0].Status != "pending" {
			t.Fatalf("earlier run page: %+v %v", previous, err)
		}
		complete(t, thread.ID, first)
		if _, err := st.CancelJarvisAgentRun(ctx, actor, thread.ID, run.ID, run.Revision); err != nil {
			t.Fatal(err)
		}
		row, err := st.GetJarvisConsoleTurn(ctx, actor, thread.ID, 1)
		if err != nil || row.Status != "failed" || row.CompletedAt == nil {
			t.Fatalf("run terminal mapping: %+v %v", row, err)
		}
		migrationAssert(t, db, "exact console audit metadata", `
			SELECT count(*)=2 AND bool_and(entry='console' AND action='aggregate' AND dataset_id='devices.current'
			AND result_status='READY' AND user_id=$3) FROM jarvis.query_audit WHERE query_id IN ($1,$2)`,
			first.Turn.ID, second.Turn.ID, actor.UserID)
	})
	t.Run("history_revocation_and_unrelated_authority_change", func(t *testing.T) {
		thread := newThread(t)
		admission := admit(t, thread.ID, "Synthetic text synthetic-narrow-condition")
		complete(t, thread.ID, admission)
		// An unrelated change triggers revalidation. The synthetic old card has
		// no contributor proof, so even unchanged grants cannot justify it.
		migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		rechecked, err := st.GetJarvisConsoleTurn(ctx, actor, thread.ID, admission.Turn.Ordinal)
		if err != nil || !rechecked.Masked || rechecked.Result != nil {
			t.Fatalf("unproven old result was redisclosed: %+v %v", rechecked, err)
		}
		migrationExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, actor.UserID, deviceRole)
		defer bindJarvisPGRole(t, db, actor.UserID, deviceRole, accessProject, node, false)
		migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		page, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, 0, 20)
		raw, jsonErr := json.Marshal(page)
		if err != nil || jsonErr != nil || len(page.Items) != 1 || !page.Items[0].Masked ||
			bytes.Contains(raw, []byte("190867")) || bytes.Contains(raw, []byte("synthetic-narrow-condition")) {
			t.Fatalf("masked history leaked a result: %s (%v, %v)", raw, err, jsonErr)
		}
	})
	t.Run("organization_history_projects_only_a_missing_clarification_kind", func(t *testing.T) {
		const fields = `"message":"合成组织选择","conditions":[{"field":"status","op":"eq","value":"online","origin":"explicit"}],` +
			`"options":[{"project_id":"synthetic-project","org_node_id":"synthetic-node","org_path":["合成组织"],"name":"合成组织"}],` +
			`"future_field":{"preserve":[1,null,"wire"]}`
		for _, tc := range []struct{ name, kindJSON string }{
			{"missing", ""}, {"null", `,"clarify_kind":null`}, {"empty", `,"clarify_kind":""`},
			{"explicit", `,"clarify_kind":"organization"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				thread := newThread(t)
				admission := admit(t, thread.ID, "合成组织查询")
				original := "{" + fields + tc.kindJSON + "}"
				migrationExec(t, db, `UPDATE jarvis.turns SET turn_kind='clarify', status='completed', completed_at=clock_timestamp(),
					dataset_id='devices.current', normalized_query='{"dataset_id":"devices.current","dataset_version":1,"action":"aggregate","filters":[{"field":"status","op":"eq","value":"online"}]}'::jsonb,
					meta=jsonb_set(meta - 'requires_organization', '{display}', $2::jsonb) WHERE id=$1`, admission.Turn.ID, original)
				var want map[string]any
				if err := json.Unmarshal([]byte(original), &want); err != nil {
					t.Fatal(err)
				}
				if tc.kindJSON == "" {
					want["clarify_kind"] = "organization"
				}
				authorized, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, 0, 20)
				if err != nil || len(authorized.Items) != 1 || authorized.Items[0].Masked || authorized.Items[0].ClarificationActive {
					t.Fatalf("authorized historical organization row: %+v %v", authorized, err)
				}
				var got map[string]any
				if err := json.Unmarshal(authorized.Items[0].Display, &got); err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("history projection changed wire fields: got=%#v want=%#v err=%v", got, want, err)
				}
				noOrg := WithJarvisConsoleDisclosure(ctx, true, false)
				masked, err := st.GetJarvisConsoleTurn(noOrg, actor, thread.ID, admission.Turn.Ordinal)
				if err != nil || !masked.Masked || masked.Display != nil || masked.Query != nil || masked.UserInput != "" {
					t.Fatalf("organization history leaked after withdrawal: %+v %v", masked, err)
				}
				migrationAssert(t, db, "history projection does not rewrite stored display or authorization marker", `
					SELECT meta->'display'=$2::jsonb AND NOT (meta ? 'requires_organization')
					FROM jarvis.turns WHERE id=$1`, admission.Turn.ID, original)
			})
		}
	})
	t.Run("organization_disclosure_during_completion", func(t *testing.T) {
		thread := newThread(t)
		turn := admit(t, thread.ID, "以下内部合成组织")
		denyOrg := WithJarvisConsoleDisclosure(ctx, true, false)
		result, err := st.CompleteJarvisConsoleTurn(denyOrg, actor, thread.ID, turn.Turn.ID, JarvisConsoleCompletion{
			Kind: "clarify", Status: "completed",
			Display: json.RawMessage(`{"options":[{"org_path":["synthetic private org"]}]}`),
		})
		if err != nil || !result.Masked || result.UserInput != "" || result.Status != "failed" || result.Display != nil {
			t.Fatalf("scope changed during planning: %+v %v", result, err)
		}
		migrationAssert(t, db, "revoked organization was never written as a result", `
			SELECT status='failed' AND result_payload IS NULL AND NOT (meta ? 'display')
			FROM jarvis.turns WHERE id=$1`, turn.Turn.ID)
	})
	t.Run("stale_pending_does_not_accept_late_completion", func(t *testing.T) {
		thread := newThread(t)
		first := admit(t, thread.ID, "合成遗留查询")
		migrationExec(t, db, `UPDATE jarvis.turns SET created_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, first.Turn.ID)
		if err := st.ExpireJarvisConsoleTurns(ctx, 30*time.Second, 10); err != nil {
			t.Fatal(err)
		}
		out, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, first.Turn.ID, JarvisConsoleCompletion{
			Kind: "query", Status: "completed", Result: json.RawMessage(`{"totals":{"device_count":2}}`),
		})
		if err != nil || out.Status != "failed" || out.CompletedAt == nil || out.Result != nil ||
			!bytes.Contains(out.Display, []byte("QUERY_INTERRUPTED")) {
			t.Fatalf("stale pending was not sealed: %+v %v", out, err)
		}
	})
}
