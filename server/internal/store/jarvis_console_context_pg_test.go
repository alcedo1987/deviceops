//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/google/uuid"
)

func TestJarvisConsoleContextPostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	st := NewPGStore(db)
	reader := &JarvisQueryReader{db: db}
	allow := JarvisConsoleModuleAccess{Allowed: true}
	deny := JarvisConsoleModuleAccess{}
	ctx := WithJarvisConsoleModules(t.Context(), allow, allow)
	actor := jarvisAgentPGActor(t, db, "jarvis-context-operator", "operator", "restricted")
	const accessProject = "s1-region-fixture"
	node := seedJarvisPGNode(t, db, accessProject, "A")
	seedJarvisPGNode(t, db, accessProject, "B")
	grantJarvisPGRole(t, db, actor.UserID, accessProject, node, false, jarvisPGDeviceActions...)
	seed := func(id, name, region string) {
		t.Helper()
		migrationExec(t, db, `INSERT INTO fleet.devices
			(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
			VALUES ($1,$2,'fixture','','online',CURRENT_TIMESTAMP,'','{}',CURRENT_TIMESTAMP,'{}','android')`, id, name)
		migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region',$2)`, id, region)
	}
	const visibleID, hiddenID = "s1-visible-device", "s1-hidden-device"
	seed(visibleID, "s1 row copy never sent", "A")
	seed(hiddenID, "s1 hidden device", "B")
	newThread := func(t *testing.T) JarvisAgentThread {
		t.Helper()
		thread, err := st.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "Synthetic context fixture")
		if err != nil {
			t.Fatal(err)
		}
		return thread
	}
	admit := func(t *testing.T, thread JarvisAgentThread) (JarvisConsoleAdmission, JarvisConsoleTurnInput) {
		t.Helper()
		in := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: "s1 original text never sent"}
		a, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, in)
		if err != nil {
			t.Fatal(err)
		}
		return a, in
	}
	complete := func(t *testing.T, thread JarvisAgentThread, admission JarvisConsoleAdmission, completionCtx context.Context,
		query jarvisquery.Query, sources JarvisConsoleSources, organization ...jarvisquery.Organization,
	) JarvisConsoleTurn {
		t.Helper()
		plan, err := jarvisquery.NewPlan(query, admission.Scope)
		if err != nil {
			t.Fatal(err)
		}
		result, err := reader.Execute(WithJarvisContextContributors(ctx), plan, admission.Turn.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		normalized := plan.Query()
		display := json.RawMessage(`{"message":"s1 card copy never sent"}`)
		if len(organization) == 1 {
			display, err = json.Marshal(map[string]any{"organization": organization[0]})
			if err != nil {
				t.Fatal(err)
			}
		}
		kind := "query"
		if normalized.RemoteSelection {
			kind = "remote_select"
		}
		turn, err := st.CompleteJarvisConsoleTurn(completionCtx, actor, thread.ID, admission.Turn.ID, JarvisConsoleCompletion{
			Kind: kind, Status: "completed", DatasetID: query.DatasetID, Action: query.Action,
			Query: &normalized, ObservedAt: &result.ObservedAt, Result: raw, Sources: sources, ContextDeviceIDs: result.ContextDeviceIDs,
			Display: display,
		})
		if err != nil {
			t.Fatal(err)
		}
		return turn
	}
	load := func(t *testing.T, auth context.Context, thread JarvisAgentThread, before int64) JarvisConsoleContext {
		t.Helper()
		got, err := st.JarvisConsoleContext(auth, actor, thread.ID, before)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	candidate := func(t *testing.T, window JarvisConsoleContext, ordinal int64) JarvisConsoleSources {
		t.Helper()
		sources, err := window.Dependencies(ordinal)
		if err != nil {
			t.Fatal(err)
		}
		return sources
	}
	newQuery := func(dataset, action, field, value string) jarvisquery.Query {
		return jarvisquery.Query{DatasetID: dataset, DatasetVersion: 1, Action: action,
			Filters: []jarvisquery.Filter{{Field: field, Op: "eq", Value: value}}}
	}
	deviceQuery := newQuery(jarvisquery.DatasetDevices, jarvisquery.List, "device_id", visibleID)
	draftAccess := JarvisActionDraftAccess{Actor: actor,
		Authorize: func(_ context.Context, _ *sql.Tx, _ JarvisActionDraftPrincipal, id string) (JarvisActionDraftTarget, [32]byte, error) {
			return JarvisActionDraftTarget{DeviceID: id}, [32]byte{1}, nil
		},
	}
	draftRequest := func(source *int64) JarvisActionDraftRequest {
		return JarvisActionDraftRequest{RequestID: uuid.NewString(), TargetID: visibleID, SourceOrdinal: source,
			RequestSHA256: sha256.Sum256([]byte("synthetic draft request"))}
	}
	reserveDraft := func(t *testing.T, thread JarvisAgentThread, after int64, source *int64) JarvisActionDraft {
		t.Helper()
		draft, created, err := st.ReserveJarvisActionDraft(ctx, draftAccess, thread.ID, draftRequest(source))
		if err != nil || !created || draft.AfterOrdinal != after || draft.State != "PLANNING" {
			t.Fatalf("reservation should establish waterline %d: %+v created=%v err=%v", after, draft, created, err)
		}
		return draft
	}
	rejectDraft := func(t *testing.T, thread JarvisAgentThread, draft JarvisActionDraft) {
		t.Helper()
		rejected, err := st.RejectJarvisActionDraft(ctx, draftAccess, thread.ID, draft.ID, "REJECTED", "DEVICE_NOT_READY")
		if err != nil || rejected.State != "REJECTED" {
			t.Fatalf("reject synthetic draft: %+v %v", rejected, err)
		}
	}
	assertWaterline := func(t *testing.T, thread JarvisAgentThread, before, after int64, ordinals ...int64) {
		t.Helper()
		window := load(t, ctx, thread, before)
		var actual []int64
		for _, turn := range window.Window {
			actual = append(actual, turn.Ordinal)
		}
		raw, err := window.Window.ModelJSON()
		if err != nil || window.DraftAfterOrdinal != after || !slices.Equal(actual, ordinals) ||
			len(ordinals) == 0 && string(raw) != "[]" || strings.Contains(string(raw), "draft") {
			t.Fatalf("before=%d want waterline %d and turns %v: %+v, %s, %v", before, after, ordinals, window, raw, err)
		}
		if after > 0 {
			if _, err := window.Dependencies(after); !errors.Is(err, ErrJarvisDatasetForbidden) {
				t.Fatalf("excluded turn %d retained source authority: %v", after, err)
			}
		}
	}

	t.Run("draft_expiry_keeps_waterline", func(t *testing.T) {
		thread := newThread(t)
		prior, _ := admit(t, thread)
		complete(t, thread, prior, ctx, deviceQuery, JarvisConsoleSources{})
		draftID := uuid.NewString()
		sum := sha256.Sum256([]byte("synthetic expired draft"))
		migrationExec(t, db, `WITH t0 AS (SELECT clock_timestamp()-interval '31 seconds' AS ts)
			INSERT INTO jarvis.action_drafts(id,thread_id,after_ordinal,creator_id,creator_generation,session_id,
			  request_id,request_sha256,requested_target_id,action,risk,schema_version,state,created_at,planning_expires_at)
			SELECT $1,$2,$3,u.id,u.created_at,a.session_id,$4,$5,$6,'controlled_reboot','R1',1,'PLANNING',ts,ts+interval '30 seconds'
			FROM iam.users u JOIN iam.auth_tokens a ON a.user_id=u.id CROSS JOIN t0 WHERE a.token_hash=$7`,
			draftID, thread.ID, prior.Turn.Ordinal, uuid.NewString(), sum[:], visibleID, actor.SessionSHA)
		assertWaterline(t, thread, prior.Turn.Ordinal+1, prior.Turn.Ordinal)
		detail, err := st.GetJarvisAgentThread(ctx, actor, thread.ID, JarvisAgentMessageQuery{})
		if err != nil || !detail.Manageable {
			t.Fatalf("expired planning slot still blocks management: %+v %v", detail, err)
		}
		cleaned, err := st.ExpireJarvisActionDrafts(ctx, 10)
		if err != nil || cleaned != 1 {
			t.Fatalf("expiry sweep: cleaned=%d %v", cleaned, err)
		}
		assertWaterline(t, thread, prior.Turn.Ordinal+1, prior.Turn.Ordinal)
		migrationAssert(t, db, "expiry retains draft waterline and event", `SELECT d.state='EXPIRED' AND d.after_ordinal=$2 AND EXISTS (
			SELECT FROM jarvis.action_draft_events e WHERE e.draft_id=d.id AND e.to_state='EXPIRED')
			FROM jarvis.action_drafts d WHERE d.id=$1`, draftID, prior.Turn.Ordinal)
	})

	t.Run("draft_planning_blocks_archive_and_soft_delete", func(t *testing.T) {
		thread := newThread(t)
		draft := reserveDraft(t, thread, 0, nil)
		detail, err := st.GetJarvisAgentThread(ctx, actor, thread.ID, JarvisAgentMessageQuery{})
		if err != nil || detail.Manageable {
			t.Fatalf("planning draft still projected manageable: %+v %v", detail, err)
		}
		if _, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "archive", detail.Revision); !errors.Is(err, ErrJarvisAgentConflict) {
			t.Fatalf("archive while planning = %v", err)
		}
		// Direct fixture setup isolates the soft-delete predicate, which
		// normally only sees archived threads without an active reservation.
		migrationExec(t, db, `UPDATE jarvis.threads SET archived_at=clock_timestamp() WHERE id=$1`, thread.ID)
		if _, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "delete", detail.Revision); !errors.Is(err, ErrJarvisAgentConflict) {
			t.Fatalf("delete while planning = %v", err)
		}
		restored, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "restore", detail.Revision)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		rejectDraft(t, thread, draft)
		archived, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "archive", restored.Revision)
		if err != nil {
			t.Fatalf("archive after terminal draft: %v", err)
		}
		if _, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "delete", archived.Revision); err != nil {
			t.Fatalf("soft delete after terminal draft: %v", err)
		}
		migrationAssert(t, db, "soft delete retains terminal draft lineage", `SELECT t.deleted_at IS NOT NULL AND d.state='REJECTED'
			FROM jarvis.action_drafts d JOIN jarvis.threads t ON t.id=d.thread_id WHERE d.id=$1`, draft.ID)
	})

	t.Run("draft_reservation_and_archive_share_thread_lock", func(t *testing.T) {
		thread := newThread(t)
		in := draftRequest(nil)
		start := make(chan struct{})
		type reservationResult struct {
			created bool
			err     error
		}
		reserved := make(chan reservationResult, 1)
		archiveResult := make(chan error, 1)
		go func() {
			<-start
			_, created, err := st.ReserveJarvisActionDraft(ctx, draftAccess, thread.ID, in)
			reserved <- reservationResult{created, err}
		}()
		go func() {
			<-start
			_, err := st.SetJarvisAgentThreadState(ctx, actor, thread.ID, "archive", thread.Revision)
			archiveResult <- err
		}()
		close(start)
		reservation, archiveErr := <-reserved, <-archiveResult
		if reservation.created && (reservation.err != nil || !errors.Is(archiveErr, ErrJarvisAgentConflict)) ||
			!reservation.created && (!errors.Is(reservation.err, ErrJarvisDraftStale) || archiveErr != nil) {
			t.Fatalf("expected exactly one committed outcome: draft=%+v archive=%v", reservation, archiveErr)
		}
		migrationAssert(t, db, "locked predicate left a single consistent thread state", `SELECT
			(archived_at IS NULL) = EXISTS(SELECT FROM jarvis.action_drafts d WHERE d.thread_id=t.id AND d.state='PLANNING')
			FROM jarvis.threads t WHERE t.id=$1`, thread.ID)
	})

	t.Run("draft_does_not_displace_active_remote_selection", func(t *testing.T) {
		thread := newThread(t)
		run, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, JarvisConsoleTurnInput{
			RequestID: uuid.NewString(), Text: "synthetic remote selection", Kind: "remote_select",
		})
		if err != nil {
			t.Fatal(err)
		}
		q := deviceQuery
		q.RemoteSelection, q.Limit = true, jarvisquery.RemoteLimit
		q.Filters = append(slices.Clone(q.Filters), jarvisquery.Filter{Field: "status", Op: "eq", Value: "online"})
		turn := complete(t, thread, run, ctx, q, JarvisConsoleSources{})
		draft := reserveDraft(t, thread, turn.Ordinal, &turn.Ordinal)
		active, err := st.JarvisRemoteSelectionActive(ctx, actor, thread.ID, turn.Ordinal, false)
		if err != nil || !active {
			t.Fatalf("draft changed the latest remote selection: active=%v err=%v", active, err)
		}
		rejectDraft(t, thread, draft)
	})

	t.Run("release_to_monitor_to_devices_rechecks_all_ancestors", func(t *testing.T) {
		file, task, batch, seedBatch := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
		migrationExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id)
			VALUES($1,'synthetic',1,'custom','fixture','/synthetic','restricted','region','A','fixture')`, file)
		migrationExec(t, db, `INSERT INTO delivery.release_tasks(task_id,name,file_type,file_id)
			VALUES($1,'synthetic','custom',$2)`, task, file)
		migrationExec(t, db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,is_seed_batch)
			VALUES($1,$2,1,false),($1,$3,0,true)`, task, batch, seedBatch)
		migrationExec(t, db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status)
			VALUES($1,$2,$3,'install_failed')`, batch, visibleID, file)
		thread := newThread(t)
		release, _ := admit(t, thread)
		q := newQuery(jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List, "task_id", task)
		t.Run("draft_waterline_and_ordering", func(t *testing.T) {
			thread := newThread(t)
			release, _ := admit(t, thread)
			complete(t, thread, release, ctx, q, JarvisConsoleSources{})
			device, _ := admit(t, thread)
			complete(t, thread, device, ctx, deviceQuery, JarvisConsoleSources{})
			draft := reserveDraft(t, thread, device.Turn.Ordinal, &release.Turn.Ordinal)
			assertWaterline(t, thread, device.Turn.Ordinal, 0, release.Turn.Ordinal)
			assertWaterline(t, thread, device.Turn.Ordinal+1, device.Turn.Ordinal)
			rejectDraft(t, thread, draft)
			assertWaterline(t, thread, device.Turn.Ordinal+1, device.Turn.Ordinal)

			fresh, _ := admit(t, thread)
			if fresh.Turn.Ordinal != device.Turn.Ordinal+1 {
				t.Fatalf("draft consumed a turn ordinal: old=%d new=%d", device.Turn.Ordinal, fresh.Turn.Ordinal)
			}
			complete(t, thread, fresh, ctx, deviceQuery, JarvisConsoleSources{})
			inFlight, _ := admit(t, thread)
			later := reserveDraft(t, thread, inFlight.Turn.Ordinal, nil)
			// The later reservation followed an already allocated query and
			// cannot displace the earlier boundary for that query's read.
			assertWaterline(t, thread, inFlight.Turn.Ordinal, device.Turn.Ordinal, fresh.Turn.Ordinal)
			assertWaterline(t, thread, inFlight.Turn.Ordinal+1, inFlight.Turn.Ordinal)
			rejectDraft(t, thread, later)
			assertWaterline(t, thread, inFlight.Turn.Ordinal+1, inFlight.Turn.Ordinal)

			first, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, 0, 2)
			if err != nil || len(first.Items) != 2 || first.NextBefore != fresh.Turn.Ordinal ||
				first.Items[0].Ordinal != fresh.Turn.Ordinal || first.Items[1].Ordinal != inFlight.Turn.Ordinal {
				t.Fatalf("latest history page: %+v %v", first, err)
			}
			second, err := st.ListJarvisConsoleTurns(ctx, actor, thread.ID, first.NextBefore, 2)
			if err != nil || len(second.Items) != 2 || second.NextBefore != 0 ||
				second.Items[0].Ordinal != release.Turn.Ordinal || second.Items[1].Ordinal != device.Turn.Ordinal {
				t.Fatalf("earlier history page: %+v %v", second, err)
			}
		})
		if turn := complete(t, thread, release, ctx, q, JarvisConsoleSources{}); turn.Masked {
			t.Fatalf("authorized release turn was masked: %+v", turn)
		}
		aggregateThread := newThread(t)
		aggregate, _ := admit(t, aggregateThread)
		grouped := q
		grouped.Action = jarvisquery.Aggregate
		grouped.GroupBy, grouped.Metrics = []string{"platform"}, []string{jarvisquery.DeviceCount}
		complete(t, aggregateThread, aggregate, ctx, grouped, JarvisConsoleSources{})
		aggregateWindow := load(t, ctx, aggregateThread, aggregate.Turn.Ordinal+1)
		if len(aggregateWindow.Window) != 1 || !slices.Equal(aggregateWindow.Window[0].TaskIDs, []string{task}) ||
			len(aggregateWindow.Window[0].DeviceIDs) != 0 {
			t.Fatalf("release aggregate evidence did not yield a non-positional task anchor: %+v", aggregateWindow)
		}
		aggregateDeps := candidate(t, aggregateWindow, aggregate.Turn.Ordinal).deps
		if aggregateDeps == nil || !slices.Equal(aggregateDeps.DeviceIDs, []string{visibleID}) {
			t.Fatalf("release aggregate did not preserve the bounded contributor proof")
		}
		for _, tc := range []struct {
			name, dataset, auditDataset string
			wantReleaseBarrier          bool
		}{
			{"direct_dataset", jarvisquery.DatasetDeliveryOutcomes, "", true},
			{"planner_audit_dataset", "", jarvisquery.DatasetDeliveryOutcomes, true},
			{"explicit_dataset_takes_precedence", jarvisquery.DatasetDevices, jarvisquery.DatasetDeliveryOutcomes, false},
		} {
			t.Run("failed_release_reference/"+tc.name, func(t *testing.T) {
				thread := newThread(t)
				source, _ := admit(t, thread)
				complete(t, thread, source, ctx, q, JarvisConsoleSources{})
				failed, _ := admit(t, thread)
				audit := jarvisquery.PlannerAudit{Source: jarvisquery.PlannerRejected, FallbackReason: jarvisquery.ModelUnavailable, DatasetID: tc.auditDataset}
				if _, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, failed.Turn.ID, JarvisConsoleCompletion{
					Kind: "query", Status: "failed", DatasetID: tc.dataset, Planner: audit,
				}); err != nil {
					t.Fatal(err)
				}
				window := load(t, ctx, thread, failed.Turn.Ordinal+1)
				var releaseBarrier int64
				if tc.wantReleaseBarrier {
					releaseBarrier = failed.Turn.Ordinal
				}
				if len(window.Window) != 1 || !slices.Equal(window.Window[0].TaskIDs, []string{task}) ||
					window.BlockedContextOrdinal != failed.Turn.Ordinal || window.BlockedReleaseOrdinal != releaseBarrier {
					t.Fatalf("failed release barrier or explicit dataset precedence: %+v", window)
				}
			})
		}
		health, _ := admit(t, thread)
		first := load(t, ctx, thread, health.Turn.Ordinal)
		if len(first.Window) != 1 || !slices.Equal(first.Window[0].TaskIDs, []string{task}) ||
			!slices.Equal(first.Window[0].DeviceIDs, []string{visibleID}) {
			t.Fatalf("release window = %+v", first.Window)
		}
		q = newQuery(jarvisquery.DatasetDeviceHealth, jarvisquery.Lookup, "device_id", visibleID)
		complete(t, thread, health, ctx, q, candidate(t, first, release.Turn.Ordinal))
		devices, replay := admit(t, thread)
		second := load(t, ctx, thread, devices.Turn.Ordinal)
		complete(t, thread, devices, ctx, deviceQuery, candidate(t, second, health.Turn.Ordinal))
		next, _ := admit(t, thread)
		migrationAssert(t, db, "both source modules and identifiers persisted", `
			SELECT meta#>>'{context_sources,requires_release}' = 'true'
			AND meta#>>'{context_sources,requires_monitor}' = 'true'
			AND meta#>>'{context_sources,source_release_task_ids,0}' = $2 AND meta#>>'{context_sources,source_device_ids,0}' = $3
			FROM jarvis.turns WHERE id = $1`, devices.Turn.ID, task, visibleID)
		final := load(t, ctx, thread, next.Turn.Ordinal)
		if len(final.Window) != 3 {
			t.Fatalf("authorized window = %+v", final.Window)
		}
		derived := candidate(t, final, devices.Turn.Ordinal)
		if err := st.RecheckJarvisConsoleSources(ctx, actor, thread.ID, derived); err != nil {
			t.Fatalf("auth original dependencies: %v", err)
		}
		for _, tc := range []struct {
			name      string
			authority context.Context
			change    func(*testing.T)
			restore   func(*testing.T)
			remaining int
		}{
			{name: "release read revoked", authority: WithJarvisConsoleModules(ctx, deny, allow)},
			{name: "monitor read revoked", authority: WithJarvisConsoleModules(ctx, allow, deny), remaining: 1},
			{name: "restricted file ACL moves", authority: ctx,
				change: func(t *testing.T) {
					migrationExec(t, db, `UPDATE delivery.files SET scope_value='B' WHERE file_id=$1`, file)
				}, restore: func(t *testing.T) {
					migrationExec(t, db, `UPDATE delivery.files SET scope_value='A' WHERE file_id=$1`, file)
				}},
			{name: "invisible member added to seed batch", authority: ctx,
				change: func(t *testing.T) {
					migrationExec(t, db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status)
						VALUES($1,$2,$3,'ready')`, seedBatch, hiddenID, file)
				}, restore: func(t *testing.T) {
					migrationExec(t, db, `DELETE FROM delivery.release_batch_devices WHERE batch_id=$1 AND device_id=$2`, seedBatch, hiddenID)
				}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.change != nil {
					tc.change(t)
					defer tc.restore(t)
				}
				got := load(t, tc.authority, thread, next.Turn.Ordinal)
				if len(got.Window) != tc.remaining || got.BlockedContextOrdinal != devices.Turn.Ordinal {
					t.Fatalf("stale source survived in S1: %+v", got)
				}
				if err := st.RecheckJarvisConsoleSources(tc.authority, actor, thread.ID, derived); !errors.Is(err, ErrJarvisDatasetForbidden) {
					t.Fatalf("stale sources recheck = %v", err)
				}
				aggregateWindow := load(t, tc.authority, aggregateThread, aggregate.Turn.Ordinal+1)
				if tc.remaining == 0 && (len(aggregateWindow.Window) != 0 || aggregateWindow.BlockedReleaseOrdinal != aggregate.Turn.Ordinal) {
					t.Fatalf("stale release aggregate could bind 'this release': %+v", aggregateWindow)
				}
				page, err := st.ListJarvisConsoleTurns(tc.authority, actor, thread.ID, 0, 20)
				if err != nil || len(page.Items) != 4 || !page.Items[1].Masked || !page.Items[2].Masked ||
					page.Items[2].UserInput != "" || page.Items[2].Query != nil || len(page.Items[2].Result) != 0 {
					t.Fatalf("derived history exposed: %+v %v", page, err)
				}
				if _, err := st.AdmitJarvisConsoleTurn(tc.authority, actor, thread.ID, replay); !errors.Is(err, ErrJarvisDatasetForbidden) {
					t.Fatalf("derived idempotent replay = %v", err)
				}
			})
		}
		revoked := WithJarvisConsoleModules(ctx, deny, allow)
		result := complete(t, thread, next, revoked, deviceQuery, derived)
		if !result.Masked || result.Status != "failed" || result.DatasetFailure != JarvisDatasetForbidden || result.Query != nil || len(result.Result) != 0 {
			t.Fatalf("stale completion did not persist a redacted 403 outcome: %+v", result)
		}
	})

	t.Run("same_grants_device_move_masks_context_only_until_derived", func(t *testing.T) {
		thread := newThread(t)
		detail, _ := admit(t, thread)
		complete(t, thread, detail, ctx, deviceQuery, JarvisConsoleSources{})
		followUp, _ := admit(t, thread)
		before := load(t, ctx, thread, followUp.Turn.Ordinal)
		complete(t, thread, followUp, ctx, deviceQuery, candidate(t, before, detail.Turn.Ordinal))
		aggregate, _ := admit(t, thread)
		aggregateQuery := newQuery(jarvisquery.DatasetDevices, jarvisquery.Aggregate, "platform", "android")
		complete(t, thread, aggregate, ctx, aggregateQuery, JarvisConsoleSources{})
		safe := load(t, ctx, thread, aggregate.Turn.Ordinal+1)
		if len(safe.Window) != 3 || len(safe.Window[2].DeviceIDs) != 0 {
			t.Fatalf("scope-covered aggregate absent or exposes positional IDs: %+v", safe)
		}
		if err := st.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: visibleID, Key: "region", Value: "B"}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := st.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: visibleID, Key: "region", Value: "A"}); err != nil {
				t.Error(err)
			}
		}()
		stale := load(t, ctx, thread, aggregate.Turn.Ordinal+1)
		if len(stale.Window) != 0 || stale.BlockedContextOrdinal != aggregate.Turn.Ordinal {
			t.Fatalf("moved device still allowed as context: %+v", stale)
		}
		for _, tc := range []struct {
			ordinal int64
			masked  bool
		}{{detail.Turn.Ordinal, true}, {followUp.Turn.Ordinal, true}, {aggregate.Turn.Ordinal, true}} {
			card, err := st.GetJarvisConsoleTurn(ctx, actor, thread.ID, tc.ordinal)
			if err != nil || card.Masked != tc.masked {
				t.Fatalf("history semantics ordinal %d: %+v %v", tc.ordinal, card, err)
			}
		}
	})

	t.Run("organization_membership_change_within_current_scope", func(t *testing.T) {
		const site, project, priorSite = "s1-site", "s1-project", "Old site fixture"
		if err := st.UpsertLabelKey(ctx, LabelKey{Key: site, Kind: LabelKindDimension, Controlled: true}); err != nil {
			t.Fatal(err)
		}
		for _, value := range []LabelValue{{Key: site, Value: priorSite}, {Key: site, Value: "New site fixture"}} {
			if err := st.UpsertLabelValue(ctx, value); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.UpsertProject(ctx, Project{ID: project, DisplayName: "S1 project", Dimensions: []string{site}}); err != nil {
			t.Fatal(err)
		}
		grantJarvisPGRole(t, db, actor.UserID, project, OrganizationNodeID(project, nil), true, "device.read", "device.organization.read")
		migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,$2,$3)`, visibleID, site, priorSite)
		org, _, err := st.RegisterOrganizationPath(ctx, project, []LabelValue{{Key: site, Value: priorSite}})
		if err != nil {
			t.Fatal(err)
		}
		node := org.ID
		thread := newThread(t)
		source, _ := admit(t, thread)
		orgQuery := deviceQuery
		orgQuery.Filters = slices.Concat(orgQuery.Filters, []jarvisquery.Filter{
			{Field: "project_id", Op: "eq", Value: project},
			{Field: "org_node_id", Op: "eq", Value: node},
		})
		complete(t, thread, source, ctx, orgQuery, JarvisConsoleSources{},
			jarvisquery.Organization{ProjectID: project, OrgNodeID: node, Name: priorSite})
		derived, _ := admit(t, thread)
		window := load(t, ctx, thread, derived.Turn.Ordinal)
		if len(window.Window) != 1 || window.Window[0].Organization == nil || window.Window[0].Organization.OrgNodeID != node {
			t.Fatalf("authorized organization context lost: %+v", window)
		}
		raw, err := window.Window.ModelJSON()
		if err != nil || strings.Contains(string(raw), priorSite) || strings.Contains(string(raw), project) || strings.Contains(string(raw), node) {
			t.Fatalf("organization display or identifiers sent to the model: %s %v", raw, err)
		}
		deps := candidate(t, window, source.Turn.Ordinal)
		complete(t, thread, derived, ctx, deviceQuery, deps)
		migrationExec(t, db, `UPDATE fleet.device_labels SET value='New site fixture' WHERE device_id=$1 AND key=$2`, visibleID, site)
		stale := load(t, ctx, thread, derived.Turn.Ordinal+1)
		if len(stale.Window) != 0 || stale.BlockedContextOrdinal != derived.Turn.Ordinal {
			t.Fatalf("a still visible device reintroduced stale organization membership: %+v", stale)
		}
		if err := st.RecheckJarvisConsoleSources(ctx, actor, thread.ID, deps); !errors.Is(err, ErrJarvisDatasetForbidden) {
			t.Fatalf("organization membership recheck = %v", err)
		}
		card, err := st.GetJarvisConsoleTurn(ctx, actor, thread.ID, derived.Turn.Ordinal)
		if err != nil || !card.Masked || card.Query != nil {
			t.Fatalf("organization-derived history escaped masking: %+v %v", card, err)
		}
	})

	t.Run("terminal_turns_break_implicit_inheritance", func(t *testing.T) {
		for _, kind := range []string{"ops_run", "remote_organization_clarification", "failed_query"} {
			t.Run(kind, func(t *testing.T) {
				thread := newThread(t)
				source, _ := admit(t, thread)
				complete(t, thread, source, ctx, deviceQuery, JarvisConsoleSources{})
				var barrier int64
				switch kind {
				case "ops_run":
					run, err := st.CreateJarvisAgentTurn(ctx, actor, thread.ID, JarvisAgentTurnInput{
						RequestID: uuid.NewString(), ExpectedRevision: thread.Revision, Text: "synthetic operation", Intent: "read_only",
					})
					if err != nil {
						t.Fatal(err)
					}
					migrationExec(t, db, `UPDATE jarvis.turns SET status='completed',completed_at=clock_timestamp() WHERE run_id=$1`, run.ID)
					barrier = source.Turn.Ordinal + 1
				case "remote_organization_clarification":
					clarify, _ := admit(t, thread)
					q := newQuery(jarvisquery.DatasetDevices, jarvisquery.List, "status", "online")
					q.RemoteSelection, q.Limit = true, jarvisquery.RemoteLimit
					if _, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, clarify.Turn.ID, JarvisConsoleCompletion{
						Kind: "clarify", Status: "completed", DatasetID: q.DatasetID, Query: &q,
						Display: json.RawMessage(`{"clarify_kind":"organization","options":[{}]}`),
					}); err != nil {
						t.Fatal(err)
					}
					barrier = clarify.Turn.Ordinal
				case "failed_query":
					failed, _ := admit(t, thread)
					if _, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, failed.Turn.ID,
						JarvisConsoleCompletion{Kind: "query", Status: "failed"}); err != nil {
						t.Fatal(err)
					}
					barrier = failed.Turn.Ordinal
				}
				pending, _ := admit(t, thread)
				window := load(t, ctx, thread, pending.Turn.Ordinal+1)
				if len(window.Window) != 1 || window.Window[0].Ordinal != source.Turn.Ordinal ||
					window.BlockedContextOrdinal != barrier || window.BlockedReleaseOrdinal != 0 {
					t.Fatalf("completed or failed turn did not break the chain, or pending replaced barrier: %+v", window)
				}
			})
		}
	})

	t.Run("unanswered_clarification_blocks_only_implicit_binding", func(t *testing.T) {
		thread := newThread(t)
		source, _ := admit(t, thread)
		complete(t, thread, source, ctx, deviceQuery, JarvisConsoleSources{})
		question, _ := admit(t, thread)
		clarification := jarvisquery.Clarification{Reason: "missing_scope", MissingField: "platform"}
		message, choices := clarification.Display(true)
		display, err := json.Marshal(jarvisConsoleClarifyDisplay{Kind: "intent", Message: message, Choices: choices})
		if err != nil {
			t.Fatal(err)
		}
		turn, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, question.Turn.ID, JarvisConsoleCompletion{
			Kind: "clarify", Status: "completed", Clarification: &clarification, Display: display,
		})
		if err != nil || turn.Masked || !turn.ClarificationActive || turn.Query != nil {
			t.Fatalf("ordinary clarification seed: %+v %v", turn, err)
		}
		assertBarrier := func(window JarvisConsoleContext) {
			t.Helper()
			if len(window.Window) != 1 || window.Window[0].Ordinal != source.Turn.Ordinal ||
				!slices.Equal(window.Window[0].DeviceIDs, []string{visibleID}) ||
				window.BlockedImplicitOrdinal != question.Turn.Ordinal ||
				window.BlockedContextOrdinal != 0 || window.BlockedReleaseOrdinal != 0 {
				t.Fatalf("ordinary clarification must interrupt only the new implicit binding: %+v", window)
			}
		}
		assertBarrier(load(t, ctx, thread, question.Turn.Ordinal+1))

		child, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, JarvisConsoleTurnInput{
			RequestID: uuid.NewString(), ParentOrdinal: question.Turn.Ordinal, OptionID: "platform:android",
		})
		if err != nil || child.ClarificationQuery == nil || child.Turn.Ordinal != question.Turn.Ordinal+1 {
			t.Fatalf("explicit option should still be admitted: %+v %v", child, err)
		}
		assertBarrier(load(t, ctx, thread, child.Turn.Ordinal+1))
		complete(t, thread, child, ctx, *child.ClarificationQuery, child.Sources)
		window := load(t, ctx, thread, child.Turn.Ordinal+1)
		if len(window.Window) != 2 || window.Window[1].Ordinal != child.Turn.Ordinal ||
			!slices.Equal(window.Window[1].DeviceIDs, []string{visibleID}) ||
			window.BlockedImplicitOrdinal != question.Turn.Ordinal || window.BlockedContextOrdinal != 0 {
			t.Fatalf("new executed child should supersede the ordinary clarification barrier: %+v", window)
		}
	})

	t.Run("completed_picker_blocks_older_positional_context_without_exposing_picker", func(t *testing.T) {
		thread := newThread(t)
		detail, _ := admit(t, thread)
		complete(t, thread, detail, ctx, deviceQuery, JarvisConsoleSources{})
		admitRemote := func() JarvisConsoleAdmission {
			t.Helper()
			input := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: "synthetic picker", Kind: "remote_select"}
			admission, err := st.AdmitJarvisConsoleTurn(ctx, actor, thread.ID, input)
			if err != nil {
				t.Fatal(err)
			}
			return admission
		}
		const remoteDevice = "s1-private-picker-device"
		seed(remoteDevice, "s1 private picker row", "A")
		picker := admitRemote()
		q := newQuery(jarvisquery.DatasetDevices, jarvisquery.List, "device_id", remoteDevice)
		q.RemoteSelection, q.Limit = true, jarvisquery.RemoteLimit
		q.Filters = append(q.Filters, jarvisquery.Filter{Field: "status", Op: "eq", Value: "online"})
		if turn := complete(t, thread, picker, ctx, q, JarvisConsoleSources{}); turn.Masked || turn.Kind != "remote_select" {
			t.Fatalf("failed to seed a completed picker: %+v", turn)
		}
		failed := admitRemote()
		if _, err := st.CompleteJarvisConsoleTurn(ctx, actor, thread.ID, failed.Turn.ID,
			JarvisConsoleCompletion{Kind: "remote_select", Status: "failed"}); err != nil {
			t.Fatal(err)
		}
		pending := admitRemote()
		for _, auth := range []context.Context{ctx, WithJarvisConsoleRemoteAuthority(ctx, false)} {
			for _, tc := range []struct{ before, blocked int64 }{
				{failed.Turn.Ordinal, picker.Turn.Ordinal}, {pending.Turn.Ordinal + 1, failed.Turn.Ordinal},
			} {
				window := load(t, auth, thread, tc.before)
				raw, err := window.Window.ModelJSON()
				if err != nil || len(window.Window) != 1 || window.Window[0].Ordinal != detail.Turn.Ordinal ||
					window.BlockedContextOrdinal != tc.blocked || window.BlockedReleaseOrdinal != 0 ||
					strings.Contains(string(raw), remoteDevice) {
					t.Fatalf("picker projection or fallback barrier: %+v %v", window, err)
				}
			}
		}
	})

	t.Run("bounded_scan_complete_rows_utf8_and_no_card_copy", func(t *testing.T) {
		thread := newThread(t)
		for range 8 {
			a, _ := admit(t, thread)
			complete(t, thread, a, ctx, deviceQuery, JarvisConsoleSources{})
		}
		limited := load(t, ctx, thread, 9)
		if len(limited.Window) != jarvisquery.MaxContextTurns ||
			limited.Window[0].Ordinal != 3 || limited.Window[5].Ordinal != 8 {
			t.Fatalf("window count/order: %+v", limited)
		}
		for i := range 50 {
			name := "s1 utf8 name"
			if i >= 25 {
				name += " suffix"
			}
			seed(strings.Repeat("合", 31)+fmt.Sprintf("%02d", i), name, "A")
		}
		q := newQuery(jarvisquery.DatasetDevices, jarvisquery.List, "name", "s1 utf8 name")
		q.Limit = 1
		truncated, _ := admit(t, thread)
		if got := complete(t, thread, truncated, ctx, q, JarvisConsoleSources{}); got.Masked {
			t.Fatalf("UI cannot show truncated list: %+v", got)
		}
		capped := load(t, ctx, thread, 10)
		if capped.BlockedContextOrdinal != truncated.Turn.Ordinal ||
			slices.ContainsFunc(capped.Window, func(row jarvisquery.ContextTurn) bool { return row.Ordinal == truncated.Turn.Ordinal }) {
			t.Fatalf("truncated list used as complete context: %+v", capped)
		}
		q.Limit = 50
		large, _ := admit(t, thread)
		complete(t, thread, large, ctx, q, JarvisConsoleSources{})
		q.Filters[0].Value += " suffix"
		larger, _ := admit(t, thread)
		complete(t, thread, larger, ctx, q, JarvisConsoleSources{})
		window := load(t, ctx, thread, larger.Turn.Ordinal+1)
		raw, err := window.Window.ModelJSON()
		if err != nil || len(raw) > 4096 || len(raw) < 2000 || !utf8.Valid(raw) ||
			len(window.Window) != 1 || window.Window[0].Ordinal != larger.Turn.Ordinal ||
			window.BlockedContextOrdinal != large.Turn.Ordinal ||
			strings.Contains(string(raw), "never sent") || strings.Contains(string(raw), "utf8 name") {
			t.Fatalf("bad UTF-8 budget or older small turns refilled the window: %d bytes, window %+v, error %v", len(raw), window, err)
		}
		for range jarvisConsoleContextScan {
			admit(t, thread)
		}
		pending := load(t, ctx, thread, larger.Turn.Ordinal+jarvisConsoleContextScan+1)
		if len(pending.Window) != 0 {
			t.Fatalf("bounded scan crossed pending lookback: %+v", pending)
		}
		t.Run("single_oversized_middle_does_not_refill_from_older_turn", func(t *testing.T) {
			thread := newThread(t)
			old, _ := admit(t, thread)
			complete(t, thread, old, ctx, deviceQuery, JarvisConsoleSources{})
			middle, _ := admit(t, thread)
			allNames := q
			allNames.Filters = []jarvisquery.Filter{{Field: "name", Op: "contains", Value: "s1 utf8 name"}}
			if turn := complete(t, thread, middle, ctx, allNames, JarvisConsoleSources{}); turn.Masked {
				t.Fatalf("oversized for context unexpectedly masked the card: %+v", turn)
			}
			latest, _ := admit(t, thread)
			complete(t, thread, latest, ctx, deviceQuery, JarvisConsoleSources{})
			window := load(t, ctx, thread, latest.Turn.Ordinal+1)
			if len(window.Window) != 1 || window.Window[0].Ordinal != latest.Turn.Ordinal ||
				window.BlockedContextOrdinal != middle.Turn.Ordinal {
				t.Fatalf("single oversized model entry did not truncate the older suffix: %+v", window)
			}
			if _, err := window.Dependencies(old.Turn.Ordinal); !errors.Is(err, ErrJarvisDatasetForbidden) {
				t.Fatalf("older source still accepted after cutoff: %v", err)
			}
		})
	})

	t.Run("source_union_overflow_does_not_refill_from_older_turn", func(t *testing.T) {
		var sources [2]JarvisConsoleSources
		for group := range sources {
			deps := &jarvisConsoleDependencies{Version: 1}
			for i := range jarvisConsoleSourceIDs / 2 {
				id := fmt.Sprintf("s1-union-%d-%03d", group, i)
				seed(id, "provenance-only synthetic fixture", "A")
				deps.DeviceIDs = append(deps.DeviceIDs, id)
			}
			sources[group] = JarvisConsoleSources{deps: deps}
		}
		thread := newThread(t)
		old, _ := admit(t, thread)
		complete(t, thread, old, ctx, deviceQuery, JarvisConsoleSources{})
		middle, _ := admit(t, thread)
		complete(t, thread, middle, ctx, deviceQuery, sources[0])
		latest, _ := admit(t, thread)
		complete(t, thread, latest, ctx, deviceQuery, sources[1])
		beforeLatest := load(t, ctx, thread, latest.Turn.Ordinal)
		if len(beforeLatest.Window) != 2 || beforeLatest.Window[1].Ordinal != middle.Turn.Ordinal {
			t.Fatalf("middle source by itself must fit: %+v", beforeLatest)
		}
		window := load(t, ctx, thread, latest.Turn.Ordinal+1)
		if len(window.Window) != 1 || window.Window[0].Ordinal != latest.Turn.Ordinal ||
			window.BlockedContextOrdinal != middle.Turn.Ordinal {
			t.Fatalf("source union overflow did not truncate the older suffix: %+v", window)
		}
		deps, err := window.Dependencies()
		want := mergeJarvisSourceIDs([]string{visibleID}, sources[1].deps.DeviceIDs)
		if err != nil || deps.deps == nil || !slices.Equal(deps.deps.DeviceIDs, want) {
			t.Fatalf("source cutoff retained stale provenance: %+v %v", deps, err)
		}
	})
}
