package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func operationReadParams(r *http.Request, keys ...string) (map[string]string, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.URL.RawQuery) > 4096 || r.URL.ForceQuery {
		return nil, store.ErrOperationInvalid
	}
	out := map[string]string{}
	for key, values := range q {
		if !slices.Contains(keys, key) || len(values) != 1 || values[0] == "" {
			return nil, store.ErrOperationInvalid
		}
		out[key] = values[0]
	}
	return out, nil
}
func operationViewJSON(v store.OperationView) map[string]any {
	if !v.Full {
		return map[string]any{"request_id": v.Receipt.ID, "state": v.Receipt.State, "redacted": true}
	}
	out := operationReceiptJSON(v.Receipt)
	out["kind"], out["verb"], out["source"] = v.Kind, v.Verb, v.Source
	out["policy_mode"], out["effective_mode"], out["domain_minimum"] = v.Policy.PolicyMode, v.Policy.EffectiveMode, v.Policy.DomainMinimum
	out["allowed_actions"], out["target_count"] = v.AllowedActions, v.TargetCount
	if v.Frozen != nil {
		out["frozen"] = v.Frozen
		out["domain_receipt"] = v.DomainReceipt
		out["decision_reason"] = v.DecisionReason
	}
	if v.AgentDraft != nil {
		out["agent_draft"] = v.AgentDraft
	}
	return out
}
func (s *Server) handleOperationRead(w http.ResponseWriter, r *http.Request, id, source string, targets bool) {
	actor, ok := s.operationBrowserActor(w, r)
	if !ok {
		return
	}
	pg := s.store.(*store.PGStore)
	if id != "" {
		var keys []string
		if targets {
			keys = []string{"limit", "cursor"}
		}
		params, err := operationReadParams(r, keys...)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		read := pg.ReadOperation
		if targets {
			read = pg.ReadOperationTargets
		}
		out, err := read(r.Context(), actor, id, source)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		if targets {
			if !out.Full {
				writeOperationError(w, store.ErrOperationTarget)
				return
			}
			s.writeOperationTargets(w, actor, id, out.Targets, out.TargetChanges, params)
			return
		}
		writeJSON(w, 200, operationViewJSON(out))
		return
	}
	params, err := operationReadParams(r, "view", "kind", "state", "limit", "cursor")
	if err != nil {
		writeOperationError(w, err)
		return
	}
	q := store.OperationQuery{Source: source, View: params["view"], Kind: store.OperationKind(params["kind"]), State: params["state"], Limit: 50}
	if q.View == "" {
		q.View = "initiated_by_me"
		if source != "" {
			q.View = "assigned_to_me"
		}
	}
	if p := params["limit"]; p != "" {
		q.Limit, err = strconv.Atoi(p)
		if err != nil || strconv.Itoa(q.Limit) != p {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
	}
	if token := params["cursor"]; token != "" {
		raw, e := base64.RawURLEncoding.DecodeString(token)
		parts := strings.Split(string(raw), ".")
		if e != nil || len(parts) != 2 || !validTerminalFileUUID(parts[0]) ||
			subtle.ConstantTimeCompare([]byte(token), []byte(operationCursor(actor, q, parts[0]))) != 1 {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		q.After = parts[0]
	}
	out, err := pg.ListOperations(r.Context(), actor, q)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(out.Items))
	for _, item := range out.Items {
		items = append(items, operationViewJSON(item))
	}
	next := ""
	if out.Next != "" {
		next = operationCursor(actor, q, out.Next)
		if next == "" {
			writeOperationError(w, store.ErrRBACPolicyUnavailable)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_cursor": next})
}
func operationCursor(actor store.RBACManagementActor, q store.OperationQuery, id string) string {
	q.After = ""
	raw, _ := json.Marshal(q)
	mac, ok := operationProofMAC(actor, append([]byte("cursor:"+id+":"), raw...))
	if !ok {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(id + "." + base64.RawURLEncoding.EncodeToString(mac)))
}

func (s *Server) writeOperationTargets(w http.ResponseWriter, actor store.RBACManagementActor, id string, targets []string,
	changes map[string]store.OperationTargetChange, params map[string]string) {
	limit := 100
	if raw := params["limit"]; raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 || strconv.Itoa(limit) != raw {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
	}
	start := 0
	if token := params["cursor"]; token != "" {
		left, _, ok := strings.Cut(token, ".")
		raw, err := base64.RawURLEncoding.DecodeString(left)
		if !ok || err != nil || len(raw) > 100 ||
			subtle.ConstantTimeCompare([]byte(token), []byte(operationTargetCursor(actor, id, limit, string(raw)))) != 1 {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		at := sort.SearchStrings(targets, string(raw))
		if at >= len(targets) || targets[at] != string(raw) {
			writeOperationError(w, store.ErrOperationConflict)
			return
		}
		start = at + 1
	}
	end := min(len(targets), start+limit)
	next := ""
	if end < len(targets) {
		next = operationTargetCursor(actor, id, limit, targets[end-1])
		if next == "" {
			writeOperationError(w, store.ErrRBACPolicyUnavailable)
			return
		}
	}
	page := targets[start:end]
	out := map[string]any{"device_ids": page, "next_cursor": next}
	if len(changes) > 0 {
		projected := make([]store.OperationTargetChange, 0, len(page))
		for _, device := range page {
			if row, ok := changes[device]; ok {
				projected = append(projected, row)
			}
		}
		out["target_changes"] = projected
	}
	writeJSON(w, 200, out)
}

func operationTargetCursor(actor store.RBACManagementActor, id string, limit int, last string) string {
	raw, _ := json.Marshal([]string{"targets", id, strconv.Itoa(limit), last})
	mac, ok := operationProofMAC(actor, raw)
	if !ok {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(last)) + "." + base64.RawURLEncoding.EncodeToString(mac)
}
