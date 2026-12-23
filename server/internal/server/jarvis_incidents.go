package server

import (
	"database/sql"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (a businessJarvis) shadowRules(w http.ResponseWriter, r *http.Request) {
	if !requireJarvisGlobal(w, r) {
		return
	}
	if offset, ok := jarvisOffset(w, r); ok {
		rules, err := a.pg.ListJarvisShadowRules(r.Context(), offset)
		jarvisReply(w, http.StatusOK, map[string]any{"rules": rules, "offset": offset}, err)
	}
}

func (a businessJarvis) shadowDeviceRules(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("device_id")
	if !validManagementDeviceID(id) {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	if _, ok := a.server.scopedDevice(w, r, id); !ok {
		return
	}
	if offset, ok := jarvisOffset(w, r); ok {
		rows, err := a.pg.ListJarvisDeviceRules(r.Context(), id, offset)
		jarvisReply(w, http.StatusOK, map[string]any{"rules": rows, "offset": offset}, err)
	}
}

func (a businessJarvis) createShadowRule(w http.ResponseWriter, r *http.Request) {
	var body store.JarvisShadowRuleConfig
	if !requireJarvisGlobal(w, r) || !jarvisDecode(w, r, &body) {
		return
	}
	rule, err := a.pg.CreateJarvisShadowRule(r.Context(), body, UserFromContext(r).ID)
	jarvisReply(w, http.StatusCreated, rule, err)
}

func (a businessJarvis) enableShadowRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !requireJarvisGlobal(w, r) || !jarvisDecode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	if id := jarvisID(w, r); id != "" {
		rule, err := a.pg.SetJarvisShadowRuleEnabled(r.Context(), id, *body.Enabled)
		jarvisReply(w, http.StatusOK, rule, err)
	}
}

func (a businessJarvis) evaluateShadow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RuleID   string `json:"rule_id"`
		DeviceID string `json:"device_id"`
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	if !jarvisUUID(body.RuleID) || !validManagementDeviceID(body.DeviceID) {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	if _, ok := a.server.scopedDevice(w, r, body.DeviceID); !ok {
		return
	}
	e, err := a.pg.EvaluateJarvisShadow(r.Context(), body.RuleID, body.DeviceID, UserFromContext(r).ID)
	jarvisReply(w, http.StatusOK, map[string]any{"matched": e != nil, "event": e}, err)
}

func (a businessJarvis) shadowEvents(w http.ResponseWriter, r *http.Request) {
	offset, ok := jarvisOffset(w, r)
	if !ok {
		return
	}
	global, ids, ok := a.visibleDevices(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	rows, err := a.pg.ListJarvisShadowEvents(r.Context(), global, ids, q.Get("device_id"), q.Get("state"), offset)
	jarvisReply(w, http.StatusOK, map[string]any{"events": rows, "offset": offset}, err)
}

func (a businessJarvis) shadowFor(w http.ResponseWriter, r *http.Request) (store.JarvisShadowEvent, bool) {
	id := jarvisID(w, r)
	if id == "" {
		return store.JarvisShadowEvent{}, false
	}
	e, err := a.pg.GetJarvisShadowEvent(r.Context(), id)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return e, false
	}
	_, ok := a.server.scopedDevice(w, r, e.DeviceID)
	return e, ok
}

func (a businessJarvis) shadowEvent(w http.ResponseWriter, r *http.Request) {
	if e, ok := a.shadowFor(w, r); ok {
		jarvisReply(w, http.StatusOK, e, nil)
	}
}

func (a businessJarvis) changeShadowState(w http.ResponseWriter, r *http.Request) {
	e, ok := a.shadowFor(w, r)
	if !ok {
		return
	}
	var body struct {
		State    string `json:"state"`
		Revision int    `json:"revision"`
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	e, err := a.pg.ChangeJarvisShadowState(r.Context(), e.ID, body.Revision, body.State, UserFromContext(r).ID)
	jarvisReply(w, http.StatusOK, e, err)
}

func (a businessJarvis) shadowRecovery(w http.ResponseWriter, r *http.Request) {
	e, ok := a.shadowFor(w, r)
	if !ok {
		return
	}
	var body struct {
		Action     string `json:"action"`
		Reason     string `json:"reason"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if jarvisDecode(w, r, &body) {
		a.createRecovery(w, r, jarvisProposalBody{DeviceID: e.DeviceID, Action: body.Action, Reason: body.Reason,
			TTLSeconds: body.TTLSeconds}, e.ID)
	}
}

func (a businessJarvis) createIncident(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceID string `json:"device_id"`
		Title    string `json:"title"`
		Summary  string `json:"summary"`
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	if !validManagementDeviceID(body.DeviceID) {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	if _, ok := a.server.scopedDevice(w, r, body.DeviceID); !ok {
		return
	}
	row, err := a.pg.CreateJarvisIncident(r.Context(), body.DeviceID, body.Title, body.Summary, UserFromContext(r).ID)
	jarvisReply(w, http.StatusCreated, row, err)
}

func (a businessJarvis) incidentFor(w http.ResponseWriter, r *http.Request) (store.JarvisIncident, *device.Device, bool) {
	id := jarvisID(w, r)
	if id == "" {
		return store.JarvisIncident{}, nil, false
	}
	row, err := a.pg.GetJarvisIncident(r.Context(), id)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return row, nil, false
	}
	dev, ok := a.server.scopedDevice(w, r, row.DeviceID)
	return row, dev, ok
}

func (a businessJarvis) readIncidentCanary(r *http.Request, id string) (*store.JarvisCanary, error) {
	if id == "" {
		return nil, nil
	}
	p, err := a.pg.GetJarvisCanary(r.Context(), id)
	if err != nil {
		return nil, err
	}
	allowed, err := a.canaryAllowed(r, p)
	if !allowed || err != nil {
		return nil, err
	}
	return &p, nil
}

func (a businessJarvis) incidents(w http.ResponseWriter, r *http.Request) {
	offset, ok := jarvisOffset(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	search := q.Get("q")
	if len(search) > 200 {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	global, ids, ok := a.visibleDevices(w, r)
	if !ok {
		return
	}
	rows, err := a.pg.ListJarvisIncidents(r.Context(), global, ids, q.Get("device_id"), search, offset)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return
	}
	for i := range rows {
		plan, err := a.readIncidentCanary(r, rows[i].CanaryID)
		if err != nil {
			jarvisReply(w, 0, nil, err)
			return
		}
		if plan == nil {
			rows[i].CanaryID = ""
		}
	}
	jarvisReply(w, http.StatusOK, map[string]any{"incidents": rows, "offset": offset}, nil)
}

func (a businessJarvis) incident(w http.ResponseWriter, r *http.Request) {
	row, dev, ok := a.incidentFor(w, r)
	if !ok {
		return
	}
	plan, err := a.readIncidentCanary(r, row.CanaryID)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return
	}
	if plan == nil {
		row.CanaryID = ""
	}
	result := map[string]any{"incident": row, "device": map[string]any{
		"id": dev.ID, "status": dev.Status, "last_device_activity": dev.LastHeartbeat,
	}}
	if source := a.agentGovernanceSource(r, "incident", row.ID); source != nil {
		result["agent_source"] = source
	}
	if row.RecoveryID != "" {
		job, err := a.pg.GetJarvisRecovery(r.Context(), row.RecoveryID)
		if err != nil {
			jarvisReply(w, 0, nil, err)
			return
		}
		result["recovery"] = job
	}
	if row.ShadowID != "" {
		event, err := a.pg.GetJarvisShadowEvent(r.Context(), row.ShadowID)
		if err != nil {
			jarvisReply(w, 0, nil, err)
			return
		}
		result["shadow_oncall"] = event
	}
	if plan != nil {
		result["canary"] = plan
	}
	payload := []map[string]any{}
	if visible, err := a.canReadIncidentLogs(r, dev.ID); err != nil {
		jarvisReply(w, 0, nil, err)
		return
	} else if visible {
		logs, ok := a.server.scopedLogs(w, r, device.LogFilters{DeviceID: dev.ID, Days: 7, Limit: 20})
		if !ok {
			return
		}
		for _, item := range logs {
			payload = append(payload, faultLogPayload(item))
		}
	}
	result["diagnostic_logs"] = payload
	jarvisReply(w, http.StatusOK, result, nil)
}

func (a businessJarvis) canReadIncidentLogs(r *http.Request, deviceID string) (bool, error) {
	for _, action := range []string{"device.read", "device.monitor.read"} {
		permission, err := a.pg.ReadScopedRBACAction(r.Context(), UserFromContext(r).ID, action, []string{deviceID})
		if err != nil || !permission.Allowed {
			return false, err
		}
	}
	return true, nil
}

func (a businessJarvis) linkIncident(w http.ResponseWriter, r *http.Request) {
	row, _, ok := a.incidentFor(w, r)
	if !ok {
		return
	}
	var body struct {
		store.JarvisIncidentLinks
		Revision int `json:"revision"`
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	for _, id := range []string{body.RecoveryID, body.CanaryID, body.ShadowID} {
		if id != "" && !jarvisUUID(id) {
			jarvisReply(w, 0, nil, store.ErrJarvisInput)
			return
		}
	}
	for _, id := range []string{row.CanaryID, body.CanaryID} {
		if id == "" {
			continue
		}
		plan, err := a.readIncidentCanary(r, id)
		if err == nil && plan == nil {
			err = sql.ErrNoRows
		}
		if err != nil {
			jarvisReply(w, 0, nil, err)
			return
		}
	}
	row, err := a.pg.LinkJarvisIncident(r.Context(), row.ID, body.Revision, body.JarvisIncidentLinks, UserFromContext(r).ID)
	jarvisReply(w, http.StatusOK, row, err)
}
