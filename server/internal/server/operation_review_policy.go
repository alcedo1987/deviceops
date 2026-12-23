package server

import (
	"net/http"
	"strconv"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type operationPolicyBody struct {
	Version      string                         `json:"expected_policy_version"`
	AuthzVersion string                         `json:"expected_authz_version"`
	Reason       string                         `json:"reason"`
	Defaults     []store.OperationPolicyDefault `json:"defaults"`
	Rules        []store.OperationPolicyRule    `json:"rules"`
	Sets         []store.OperationProtectionSet `json:"protection_sets"`
}
type operationPolicySimulation struct {
	Verb          store.OperationVerb           `json:"verb"`
	DeviceIDs     []string                      `json:"device_ids,omitempty"`
	SyntheticN    int                           `json:"synthetic_count,omitempty"`
	SyntheticNode *store.OperationSyntheticNode `json:"synthetic_node,omitempty"`
	Candidate     *operationPolicyBody          `json:"candidate,omitempty"`
}

func operationParseVersion(value string, optional bool) (int64, bool) {
	if value == "" && optional {
		return 0, true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}
func (s *Server) registerOperationPolicy(m *http.ServeMux) {
	for _, suffix := range []string{"", "/versions/{version}", "/audit", "/protection-sets"} {
		m.HandleFunc("GET "+operationPolicyPath+suffix, func(w http.ResponseWriter, r *http.Request) { s.handleOperationPolicy(w, r, suffix) })
	}
	m.HandleFunc("PUT "+operationPolicyPath, func(w http.ResponseWriter, r *http.Request) { s.handleOperationPolicy(w, r, "publish") })
	m.HandleFunc("POST "+operationPolicyPath+"/simulate", func(w http.ResponseWriter, r *http.Request) { s.handleOperationPolicy(w, r, "simulate") })
}
func (s *Server) handleOperationPolicy(w http.ResponseWriter, r *http.Request, op string) {
	actor, ok := s.operationBrowserActor(w, r)
	if !ok {
		return
	}
	pg := s.store.(*store.PGStore)
	switch op {
	case "publish":
		var in operationPolicyBody
		if !readOperationJSON(w, r, &in) {
			return
		}
		key, ok := operationIdempotencyKey(w, r, false)
		if !ok {
			return
		}
		v, vOK := operationParseVersion(in.Version, false)
		a, aOK := operationParseVersion(in.AuthzVersion, false)
		if !vOK || !aOK {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		out, err := pg.PublishOperationPolicyProjection(r.Context(), actor, store.OperationPolicyUpdate{
			ExpectedVersion: v, IdempotencyKey: key, Reason: in.Reason, Defaults: in.Defaults, Rules: in.Rules, Sets: in.Sets,
		}, a)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"policy_version": strconv.FormatInt(out, 10)})
	case "simulate":
		var in operationPolicySimulation
		if !readOperationJSON(w, r, &in) {
			return
		}
		if in.Candidate != nil {
			if in.Verb != "" || in.SyntheticN != 0 || in.SyntheticNode != nil || len(in.DeviceIDs) != 0 {
				writeOperationError(w, store.ErrOperationInvalid)
				return
			}
			c := in.Candidate
			v, vOK := operationParseVersion(c.Version, false)
			a, aOK := operationParseVersion(c.AuthzVersion, false)
			if !vOK || !aOK {
				writeOperationError(w, store.ErrOperationInvalid)
				return
			}
			out, err := pg.AssessOperationPolicyProjection(r.Context(), actor, store.OperationPolicyUpdate{
				ExpectedVersion: v, Defaults: c.Defaults, Rules: c.Rules, Sets: c.Sets,
			}, a)
			if err != nil {
				writeOperationError(w, err)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		out, err := pg.SimulateOperationPolicyNode(r.Context(), actor, in.Verb, in.DeviceIDs, in.SyntheticN, in.SyntheticNode)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"policy_version": strconv.FormatInt(out.PolicyVersion, 10), "target_count": out.TargetCount,
			"policy_mode": out.PolicyMode, "domain_minimum": out.DomainMinimum, "effective_mode": out.EffectiveMode, "matches": out.Matches})
	case "/audit":
		q, err := operationReadParams(r, "before")
		if err != nil {
			writeOperationError(w, err)
			return
		}
		v, ok := operationParseVersion(q["before"], true)
		if !ok {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		rows, err := pg.ReadOperationPolicyAudit(r.Context(), actor, v)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, map[string]any{"policy_version": strconv.FormatInt(row.Version, 10), "published_at": row.At})
		}
		writeJSON(w, 200, map[string]any{"items": out})
	case "/protection-sets":
		q, err := operationReadParams(r, "device_id", "device_query", "page")
		if err != nil {
			writeOperationError(w, err)
			return
		}
		if id := q["device_id"]; id != "" {
			if len(q) != 1 {
				writeOperationError(w, store.ErrOperationInvalid)
				return
			}
			member, err := pg.OperationPolicyDevice(r.Context(), actor, id)
			if err != nil {
				writeOperationError(w, err)
				return
			}
			writeJSON(w, 200, member)
			return
		}
		if len(q) != 0 {
			page, err := strconv.Atoi(q["page"])
			if err != nil || page < 1 || page > 100000 || strconv.Itoa(page) != q["page"] ||
				!validOrganizationSearch(q["device_query"]) {
				writeOperationError(w, store.ErrOperationInvalid)
				return
			}
			out, err := pg.ReadOperationPolicyDevices(r.Context(), actor, q["device_query"], page)
			if err != nil {
				writeOperationError(w, err)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		fallthrough
	default:
		if _, err := operationReadParams(r); err != nil {
			writeOperationError(w, err)
			return
		}
		v, ok := operationParseVersion(r.PathValue("version"), op != "/versions/{version}")
		if !ok {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		out, err := pg.ReadOperationPolicy(r.Context(), actor, v)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		payload := map[string]any{"policy_version": strconv.FormatInt(out.Policy.Version, 10), "authz_version": strconv.FormatInt(out.AuthzVersion, 10),
			"protection_sets": out.Policy.Sets, "restricted_protection_sets": out.RestrictedSets}
		if op != "/protection-sets" {
			payload["defaults"], payload["rules"], payload["restricted_rules"] = out.Policy.Defaults, out.Policy.Rules, out.RestrictedRules
		}
		writeJSON(w, 200, payload)
	}
}
