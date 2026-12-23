package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	jarvisAgentSSEBatch        = 16
	jarvisAgentSSEPoll         = 300 * time.Millisecond
	jarvisAgentSSEHeartbeat    = 15 * time.Second
	jarvisAgentSSELifetime     = 120 * time.Second
	jarvisAgentSSEWriteTimeout = 5 * time.Second
)

type jarvisAgentStreamLimits struct {
	mu      sync.Mutex
	users   map[string]int
	threads map[string]int
	open    int
}

func (l *jarvisAgentStreamLimits) enter(user, thread string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= 256 || l.users[user] >= 4 || l.threads[thread] >= 2 {
		return nil, false
	}
	if l.users == nil {
		l.users, l.threads = make(map[string]int), make(map[string]int)
	}
	l.users[user]++
	l.threads[thread]++
	l.open++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.users[user]--
		l.threads[thread]--
		l.open--
		if l.users[user] == 0 {
			delete(l.users, user)
		}
		if l.threads[thread] == 0 {
			delete(l.threads, thread)
		}
	}, true
}

func jarvisAgentEventCursor(r *http.Request, run string) (uint64, error) {
	values := r.Header.Values("Last-Event-ID")
	if len(values) == 0 {
		return 0, nil
	}
	if len(values) != 1 || len(values[0]) > 56 {
		return 0, store.ErrJarvisAgentCursor
	}
	id, seq, ok := strings.Cut(values[0], ":")
	n, err := strconv.ParseUint(seq, 10, 53)
	if !ok || id != run || err != nil || seq != strconv.FormatUint(n, 10) {
		return 0, store.ErrJarvisAgentCursor
	}
	return n, nil
}

func jarvisAgentAuthorityEpoch(ctx context.Context) (uint64, error) {
	var epoch uint64
	err := authbarrier.View(ctx, func(_ context.Context, value uint64) error {
		epoch = value
		return nil
	})
	return epoch, err
}

// Only one batched database read runs under the Scope lease. The browser
// credential is rechecked for each batch and no socket writes occur here.
func (srv *Server) jarvisAgentStreamBatch(ctx context.Context, r *http.Request, st jarvisAgentBrowserStore,
	actor *store.JarvisAgentActor, route jarvisAgentRoute, cursor uint64) (store.JarvisAgentStreamBatch, uint64, error) {
	if !srv.jarvisAgentEnabled.Load() {
		return store.JarvisAgentStreamBatch{}, 0, store.ErrJarvisAgentNotFound
	}
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	epoch, err := jarvisAgentAuthorityEpoch(short)
	if err != nil {
		return store.JarvisAgentStreamBatch{}, 0, err
	}
	var batch store.JarvisAgentStreamBatch
	var readErr error
	read := func(held context.Context) {
		if actor.UserID == "" {
			if len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
				readErr = errJarvisAgentLogin
				return
			}
			*actor, readErr = st.ResolveJarvisAgentActor(held, accountCookieDigest(r))
			if readErr != nil {
				return
			}
		}
		batch, readErr = st.ReadJarvisAgentStream(held, *actor, route.thread, route.run, cursor, jarvisAgentSSEBatch)
	}
	if authority, ok := st.(store.ContextScopeAuthority); ok {
		err = authority.WithScopeAuthorityContext(short, false, read)
	} else {
		err = st.WithScopeAuthority(short, false, func() { read(short) })
	}
	if err != nil {
		return batch, 0, err
	}
	return batch, epoch, readErr
}

func (srv *Server) streamJarvisAgent(w http.ResponseWriter, r *http.Request, st jarvisAgentBrowserStore, route jarvisAgentRoute) {
	if accountCookieDigest(r) == "" {
		writeJarvisAgentError(w, errJarvisAgentLogin)
		return
	}
	cursor, err := jarvisAgentEventCursor(r, route.run)
	if err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), jarvisAgentSSELifetime)
	defer cancel()
	var actor store.JarvisAgentActor
	batch, epoch, err := srv.jarvisAgentStreamBatch(ctx, r, st, &actor, route, cursor)
	if err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	release, ok := srv.jarvisAgentStreams.enter(actor.UserID, route.thread)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "TOO_MANY_STREAMS", "Agent stream quota reached")
		return
	}
	defer release()

	writer := http.NewResponseController(w)
	deadline := func() error {
		until, _ := ctx.Deadline()
		writeUntil := time.Now().Add(jarvisAgentSSEWriteTimeout)
		if until.Before(writeUntil) {
			writeUntil = until
		}
		return writer.SetWriteDeadline(writeUntil)
	}
	if err := deadline(); err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	defer writer.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if _, err := w.Write([]byte(": ready\n\n")); err != nil || writer.Flush() != nil {
		return
	}

	poll := time.NewTicker(jarvisAgentSSEPoll)
	defer poll.Stop()
	heartbeat := time.NewTicker(jarvisAgentSSEHeartbeat)
	defer heartbeat.Stop()
	for {
		if len(batch.Events) > jarvisAgentSSEBatch {
			return
		}
		if len(batch.Events) != 0 {
			short, stop := context.WithTimeout(ctx, time.Second)
			current, err := jarvisAgentAuthorityEpoch(short)
			stop()
			if err != nil {
				return
			}
			// An intervening local authentication mutation invalidates this
			// buffered batch. A new read rebinds it to current authority.
			if current == epoch {
				if batch.AuthorityVersion != 0 {
					checker, ok := st.(interface {
						CheckJarvisAgentStreamAuthority(context.Context, store.JarvisAgentActor, string, int64, [32]byte) error
					})
					if !ok {
						return
					}
					short, stop := context.WithTimeout(ctx, time.Second)
					checkErr := checker.CheckJarvisAgentStreamAuthority(short, actor, route.thread, batch.AuthorityVersion, batch.AuthorityDigest)
					stop()
					if checkErr != nil {
						return
					}
				}
				if err := deadline(); err != nil {
					return
				}
				for _, event := range batch.Events {
					if event.Seq != cursor+1 || event.Seq > jarvisAgentMaxSafeInt {
						return
					}
					frame, valid := jarvisAgentSSEFrame(route.run, event)
					if !valid {
						return
					}
					if _, err = w.Write(frame); err != nil {
						return
					}
					cursor = event.Seq
				}
				if writer.Flush() != nil {
					return
				}
			}
		}
		if cursor >= batch.Run.LastSeq && jarvisAgentTerminalState(batch.Run.State) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			// Revalidate before writing even an empty heartbeat, so logout
			// or Scope revocation closes an idle stream on the next poll.
			batch, epoch, err = srv.jarvisAgentStreamBatch(ctx, r, st, &actor, route, cursor)
			if err != nil {
				return
			}
			if deadline() != nil {
				return
			}
			if _, err = w.Write([]byte(": heartbeat\n\n")); err != nil || writer.Flush() != nil {
				return
			}
			continue
		case <-poll.C:
		}
		batch, epoch, err = srv.jarvisAgentStreamBatch(ctx, r, st, &actor, route, cursor)
		if err != nil {
			return
		}
	}
}

func jarvisAgentTerminalState(value string) bool {
	return oneOfConsoleTabs(value, "COMPLETED", "CANCELLED", "TIMED_OUT", "FAILED")
}

func jarvisAgentRunState(value string) bool {
	return jarvisAgentTerminalState(value) || oneOfConsoleTabs(value, "QUEUED", "INVESTIGATING", "INTERRUPTED",
		"WAITING_GO", "RESUME_READY", "REVIEWING", "HOLD")
}

func jarvisAgentStableCode(value string) bool {
	if len(value) < 1 || len(value) > 80 {
		return false
	}
	for _, c := range value {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func jarvisAgentSSEFrame(run string, event store.JarvisAgentStreamEvent) ([]byte, bool) {
	payload, ok := jarvisAgentEventPayload(event.Type, event.Payload)
	if !ok || event.Seq == 0 || event.Seq > jarvisAgentMaxSafeInt {
		return nil, false
	}
	payload["v"], payload["run_id"], payload["seq"] = 1, run, event.Seq
	data, err := json.Marshal(payload)
	if err != nil || len(data) > 8192 {
		return nil, false
	}
	id := run + ":" + strconv.FormatUint(event.Seq, 10)
	return []byte("id: " + id + "\nevent: " + event.Type + "\ndata: " + string(data) + "\n\n"), true
}

func jarvisAgentEventPayload(kind string, raw []byte) (map[string]any, bool) {
	// Every outbound event has a separate allowlist, independent of its
	// database JSON representation. Unknown data never reaches the writer.
	var out map[string]any
	switch kind {
	case "run", "checkpoint":
		var p struct {
			State           string `json:"state"`
			Stage           int    `json:"stage"`
			Revision        uint64 `json:"revision"`
			ProposalID      string `json:"proposal_id"`
			GovernanceState string `json:"governance_state"`
		}
		if !configJSON(raw, &p) || !jarvisAgentRunState(p.State) || p.Stage < 1 || p.Stage > 5 ||
			!jarvisAgentRevision(p.Revision) || p.ProposalID != "" && !jarvisUUID(p.ProposalID) ||
			p.GovernanceState != "" && (kind != "run" || p.ProposalID == "" || !jarvisAgentGovernanceState(p.GovernanceState)) {
			return nil, false
		}
		out = map[string]any{"state": p.State, "stage": p.Stage, "revision": p.Revision}
		if p.ProposalID != "" {
			out["proposal_id"] = p.ProposalID
		}
		if p.GovernanceState != "" {
			out["governance_state"] = p.GovernanceState
		}
	case "step":
		var p struct {
			Tool    string `json:"tool"`
			Status  string `json:"status"`
			Summary string `json:"summary"`
			Stage   int    `json:"stage"`
		}
		if !configJSON(raw, &p) || !jarvisAgentToolName(p.Tool) || !jarvisAgentStableCode(p.Status) ||
			!jarvisAgentStableCode(p.Summary) || p.Stage < 1 || p.Stage > 5 {
			return nil, false
		}
		out = map[string]any{"tool": p.Tool, "status": p.Status, "summary": p.Summary, "stage": p.Stage}
	case "delta", "message":
		var p struct {
			Sender  string `json:"sender"`
			Text    string `json:"text"`
			Ordinal int    `json:"ordinal"`
			Part    int    `json:"part"`
		}
		if !configJSON(raw, &p) || len(p.Text) > 4096 || !configText([]byte(p.Text)) ||
			p.Ordinal < 1 || p.Ordinal > 32767 {
			return nil, false
		}
		out = map[string]any{"text": p.Text, "ordinal": p.Ordinal}
		if kind == "message" && p.Sender == "assistant" && p.Part == 0 {
			out["sender"] = p.Sender
		} else if kind == "delta" && p.Sender == "" && p.Part > 0 && p.Part <= 32767 {
			out["part"] = p.Part
		} else {
			return nil, false
		}
	case "action":
		var p struct {
			Kind  string `json:"kind"`
			Type  string `json:"entity_type"`
			ID    string `json:"id"`
			Focus string `json:"focus"`
		}
		if !configJSON(raw, &p) || p.Kind != "open_entity" ||
			!oneOfConsoleTabs(p.Type, "incident", "recovery", "canary", "shadow", "device") ||
			(p.Type == "device" && !validManagementDeviceID(p.ID) || p.Type != "device" && !jarvisUUID(p.ID)) ||
			p.Focus != "" && !oneOfConsoleTabs(p.Focus, "detail", "proposal", "health", "evidence") {
			return nil, false
		}
		out = map[string]any{"kind": p.Kind, "entity_type": p.Type, "id": p.ID}
		if p.Focus != "" {
			out["focus"] = p.Focus
		}
	case "terminal":
		var p struct {
			State string `json:"state"`
			Code  string `json:"code"`
		}
		if !configJSON(raw, &p) || !jarvisAgentTerminalState(p.State) || !jarvisAgentStableCode(p.Code) {
			return nil, false
		}
		out = map[string]any{"state": p.State, "code": p.Code}
	default:
		return nil, false
	}
	return out, true
}

func jarvisAgentGovernanceState(value string) bool {
	return oneOfConsoleTabs(value, "PROPOSED", "APPROVED", "QUEUED", "EFFECT_UNKNOWN", "SCHEDULED", "VERIFIED",
		"UNHEALTHY", "EXPIRED", "FAILED")
}
