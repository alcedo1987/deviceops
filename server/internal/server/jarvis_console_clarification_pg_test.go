//go:build integration

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisConsoleIntentClarificationPostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	const password = "Synthetic-Jarvis-Clarification-Only"
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, password, files)
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	const askText = "帮我看看 Android 设备概况"
	const linkedQuery = "那 Linux 呢？"
	const followUp = "只看离线的"
	const afterFailedReply = "还有呢？"
	var modelCalls atomic.Int32
	var followUpSawClarification atomic.Bool
	srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, tools []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			modelCalls.Add(1)
			switch messages[len(messages)-1].Content {
			case linkedQuery:
				return consolePGModelReply(`{"action":"aggregate","platform":"linux","inherit_previous":true}`), nil
			case followUp, afterFailedReply:
				followUpSawClarification.Store(slices.ContainsFunc(tools, func(tool jarvisquery.ToolDefinition) bool {
					return tool.Function.Name == "ask_clarification"
				}))
				reply := consolePGModelReply(`{"reason":"ambiguous"}`)
				reply.Call.Function.Name = "reject_unsupported_query"
				return reply, nil
			}
			reply := consolePGModelReply(`{"clarify_reason":"missing_intent","missing_field":"action","platform":"android","remote_selection":false}`)
			reply.Call.Function.Name = "ask_clarification"
			return reply, nil
		},
	)))
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	const threads = jarvisAgentRoot + "/threads"
	var thread store.JarvisAgentThread
	jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, threads,
		string(jarvisTestJSON(t, map[string]string{"request_id": uuid.NewString(), "title": "Synthetic clarification"})), operator), http.StatusCreated), &thread)
	queries, history := threads+"/"+thread.ID+"/queries", threads+"/"+thread.ID+"/turns"
	post := func(req jarvisConsoleRequest) *http.Request {
		t.Helper()
		return w1aPGRequest(http.MethodPost, queries, string(jarvisTestJSON(t, req)), operator)
	}
	readTurn := func(response *httptest.ResponseRecorder) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, response, &turn)
		return turn
	}
	readHistory := func() []store.JarvisConsoleTurn {
		t.Helper()
		var page store.JarvisConsoleTurnPage
		jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, history, "", operator), http.StatusOK), &page)
		return page.Items
	}
	ask := func() store.JarvisConsoleTurn {
		t.Helper()
		return readTurn(w1aPGExpect(t, handler, post(jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: askText}), http.StatusOK))
	}
	parent := ask()
	var display jarvisConsoleDisplay
	if json.Unmarshal(parent.Display, &display) != nil || parent.Kind != "clarify" || parent.Status != "completed" ||
		parent.Query != nil || len(parent.Result) != 0 || !parent.ClarificationActive || display.ClarifyKind != "intent" ||
		!strings.Contains(display.Message, "Android") || !slices.ContainsFunc(display.Choices, func(choice jarvisquery.ClarificationChoice) bool {
		return choice.OptionID == "action:aggregate"
	}) {
		t.Fatalf("unexpected live clarification: %+v, display=%+v", parent, display)
	}
	if turns := readHistory(); len(turns) != 1 || !turns[0].ClarificationActive || turns[0].ID != parent.ID {
		t.Fatalf("clarification was not active after refresh: %+v", turns)
	}
	w1aPGAssert(t, db, "asking for clarification never reaches M3", `SELECT NOT EXISTS(SELECT 1 FROM jarvis.query_audit WHERE query_id=$1)`, parent.ID)
	invalid := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", ParentOrdinal: parent.Ordinal, OptionID: "platform:linux"}
	w1aPGExpect(t, handler, post(invalid), http.StatusBadRequest)

	choice := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", ParentOrdinal: parent.Ordinal, OptionID: "action:aggregate"}
	other := choice
	other.RequestID = uuid.NewString()
	requests := []*http.Request{post(choice), post(other)}
	start := make(chan struct{})
	responses := make(chan indexedClarificationResponse, 2)
	for i, request := range requests {
		go func() {
			<-start
			responses <- indexedClarificationResponse{index: i, response: w1aPGServe(handler, request)}
		}()
	}
	close(start)
	first, second := <-responses, <-responses
	if first.response.Code != http.StatusOK {
		first, second = second, first
	}
	w1aPGResponse(t, first.response, http.StatusOK)
	w1aPGResponse(t, second.response, http.StatusConflict)
	child := readTurn(first.response)
	winner := []jarvisConsoleRequest{choice, other}[first.index]
	replayed := readTurn(w1aPGExpect(t, handler, post(winner), http.StatusOK))
	if child.ID != replayed.ID || child.Query == nil || child.Query.Action != jarvisquery.Aggregate ||
		!slices.Equal(child.Query.Filters, []jarvisquery.Filter{{Field: "platform", Op: "eq", Value: "android"}}) ||
		len(child.Result) == 0 || modelCalls.Load() != 1 {
		t.Fatalf("clarification reply changed scope or re-ran the model: %+v, calls=%d", child, modelCalls.Load())
	}
	w1aPGAssert(t, db, "exactly one clarification reply executed M3", `SELECT
		(SELECT count(*)=1 FROM jarvis.turns WHERE thread_id=$1 AND parent_ordinal=$2)
		AND (SELECT count(*)=1 FROM jarvis.query_audit WHERE query_id=$3 AND result_status='READY')`, thread.ID, parent.Ordinal, child.ID)
	if turns := readHistory(); len(turns) != 2 || slices.ContainsFunc(turns, func(turn store.JarvisConsoleTurn) bool { return turn.ClarificationActive }) {
		t.Fatalf("consumed clarification was active after refresh: %+v", turns)
	}
	linked := readTurn(w1aPGExpect(t, handler, post(jarvisConsoleRequest{
		RequestID: uuid.NewString(), Intent: "query", Text: linkedQuery,
	}), http.StatusOK))
	if linked.Kind != "query" || linked.Query == nil || !slices.Equal(linked.Query.Filters, []jarvisquery.Filter{{Field: "platform", Op: "eq", Value: "linux"}}) {
		t.Fatalf("the clarified query could not be refined: %+v", linked)
	}
	w1aPGAssert(t, db, "linked query kept the clarification lineage", `SELECT meta->>'clarification_reply'='true' FROM jarvis.turns WHERE id=$1`, linked.ID)
	continued := readTurn(w1aPGExpect(t, handler, post(jarvisConsoleRequest{
		RequestID: uuid.NewString(), Intent: "query", Text: followUp,
	}), http.StatusOK))
	if continued.Kind == "clarify" || followUpSawClarification.Load() || modelCalls.Load() != 3 {
		t.Fatalf("same-chain follow-up attempted another clarification: %+v", continued)
	}

	stale := ask()
	latest := ask()
	if stale.Ordinal >= latest.Ordinal || !latest.ClarificationActive {
		t.Fatal("an independent query could not start a new clarification")
	}
	choice.RequestID, choice.ParentOrdinal = uuid.NewString(), stale.Ordinal
	w1aPGExpect(t, handler, post(choice), http.StatusConflict)

	srv.EnableJarvisBuddy(nil)
	choice.RequestID, choice.ParentOrdinal = uuid.NewString(), latest.Ordinal
	failedChild := readTurn(w1aPGExpect(t, handler, post(choice), http.StatusOK))
	if failedChild.Status != "failed" || failedChild.Query != nil {
		t.Fatalf("unavailable reporting returned device data: %+v", failedChild)
	}
	afterFailure := readTurn(w1aPGExpect(t, handler, post(jarvisConsoleRequest{
		RequestID: uuid.NewString(), Intent: "query", Text: afterFailedReply,
	}), http.StatusOK))
	if afterFailure.Kind == "clarify" || followUpSawClarification.Load() {
		t.Fatalf("failed child lost the clarification lineage: %+v", afterFailure)
	}

	for _, test := range []struct {
		name           string
		admittedRemote bool
	}{
		{"remote revoked before admission", false},
		{"remote granted at admission and revoked before completion", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: "Android"}
			actor := store.JarvisAgentActor{UserID: fixture.Users["operator"], SessionSHA: hashDashboardAuthToken(operator.Value)}
			admitCtx := store.WithJarvisConsoleRemoteAuthority(t.Context(), test.admittedRemote)
			admission, err := pg.AdmitJarvisConsoleTurn(admitCtx, actor, thread.ID, store.JarvisConsoleTurnInput{
				RequestID: req.RequestID, Text: req.Text, Kind: req.Intent, Parameters: jarvisTestJSON(t, req),
			})
			if err != nil || admission.AllowRemote != test.admittedRemote || admission.Turn.Status != "pending" {
				t.Fatalf("unexpected admission for remote=%t: %+v, %v", test.admittedRemote, admission, err)
			}
			// Model planning sees the old route sample and the newer transactional
			// snapshot. Completion must compare a display built from the latter.
			result := srv.runJarvisConsole(t.Context(), post(req), thread.ID, req,
				jarvisConsoleAccess{remote: !test.admittedRemote}, admission, admission.Previous)
			var display jarvisConsoleDisplay
			if err := json.Unmarshal(result.Display, &display); err != nil || result.Status != "completed" ||
				slices.ContainsFunc(display.Choices, isRemoteClarificationChoice) != test.admittedRemote {
				t.Fatalf("display did not use admitted remote=%t: %+v, %v", test.admittedRemote, display, err)
			}
			completeCtx := store.WithJarvisConsoleRemoteAuthority(t.Context(), false)
			turn, err := pg.CompleteJarvisConsoleTurn(completeCtx, actor, thread.ID, admission.Turn.ID, result)
			if err != nil || turn.Status != "completed" || turn.Masked {
				t.Fatalf("ordinary clarification failed to complete after permission change: %+v, %v", turn, err)
			}
			if err := json.Unmarshal(turn.Display, &display); err != nil || len(display.Choices) != 2 ||
				slices.ContainsFunc(display.Choices, isRemoteClarificationChoice) {
				t.Fatalf("completion exposed a revoked remote choice: %+v, %v", display, err)
			}
			w1aPGAssert(t, db, "permission change leaves a completed turn", `SELECT status='completed' FROM jarvis.turns WHERE id=$1`, turn.ID)
		})
	}
}

func isRemoteClarificationChoice(choice jarvisquery.ClarificationChoice) bool {
	return choice.OptionID == "action:remote"
}

type indexedClarificationResponse struct {
	index    int
	response *httptest.ResponseRecorder
}
