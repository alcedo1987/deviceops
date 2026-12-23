package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (a businessJarvis) recoveries(w http.ResponseWriter, r *http.Request) {
	offset, ok := jarvisOffset(w, r)
	if !ok {
		return
	}
	global, ids, ok := a.visibleDevices(w, r)
	if !ok {
		return
	}
	rows, err := a.pg.ListJarvisRecoveries(r.Context(), global, ids, r.URL.Query().Get("device_id"), offset)
	jarvisReply(w, http.StatusOK, map[string]any{"jobs": rows, "offset": offset}, err)
}

type jarvisProposalBody struct {
	DeviceID   string `json:"device_id"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	TTLSeconds int    `json:"ttl_seconds"`
}

func (a businessJarvis) proposeRecovery(w http.ResponseWriter, r *http.Request) {
	var body jarvisProposalBody
	if !jarvisDecode(w, r, &body) {
		return
	}
	a.createRecovery(w, r, body, "")
}

func (a businessJarvis) createRecovery(w http.ResponseWriter, r *http.Request, body jarvisProposalBody, shadowID string) {
	if !validManagementDeviceID(body.DeviceID) || body.TTLSeconds < 60 || body.TTLSeconds > 86400 {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	if _, ok := a.server.scopedDevice(w, r, body.DeviceID); !ok {
		return
	}
	job, err := a.pg.CreateJarvisRecovery(r.Context(), body.DeviceID, body.Action, body.Reason, UserFromContext(r).ID,
		time.Duration(body.TTLSeconds)*time.Second, shadowID)
	jarvisReply(w, http.StatusCreated, job, err)
}

func (a businessJarvis) recoveryFor(w http.ResponseWriter, r *http.Request) (store.JarvisRecovery, bool) {
	id := jarvisID(w, r)
	if id == "" {
		return store.JarvisRecovery{}, false
	}
	job, err := a.pg.GetJarvisRecovery(r.Context(), id)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return store.JarvisRecovery{}, false
	}
	_, ok := a.server.scopedDevice(w, r, job.DeviceID)
	return job, ok
}

func (a businessJarvis) recovery(w http.ResponseWriter, r *http.Request) {
	if job, ok := a.recoveryFor(w, r); ok {
		attempt, err := a.pg.GetJarvisReboot(r.Context(), job.ID)
		var execution *store.JarvisReboot
		if err == nil {
			execution = &attempt
		} else if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		jarvisReply(w, http.StatusOK, struct {
			store.JarvisRecovery
			Execution   *store.JarvisReboot    `json:"execution,omitempty"`
			AgentSource *jarvisAgentSourceView `json:"agent_source,omitempty"`
		}{job, execution, a.agentGovernanceSource(r, "recovery", job.ID)}, err)
	}
}

type jarvisAgentSourceView struct {
	Kind     string `json:"kind"`
	ThreadID string `json:"thread_id,omitempty"`
}

func (a businessJarvis) agentGovernanceSource(r *http.Request, kind, id string) *jarvisAgentSourceView {
	enable, _ := a.server.jarvisAgentCapabilities(r)
	if !enable {
		return nil
	}
	ctx := r.Context()
	linked, err := a.pg.JarvisAgentGovernanceOrigin(ctx, kind, id)
	if err != nil || !linked {
		return nil
	}
	identity := store.JarvisAgentActor{UserID: UserFromContext(r).ID, SessionSHA: accountCookieDigest(r)}
	threadID, _ := a.pg.JarvisAgentThreadSource(ctx, identity, kind, id)
	return &jarvisAgentSourceView{Kind: "agent_draft", ThreadID: threadID}
}

func (a businessJarvis) originalProposal(w http.ResponseWriter, r *http.Request) {
	if job, ok := a.recoveryFor(w, r); ok {
		if !job.VerifyProposal() {
			jarvisReply(w, 0, nil, store.ErrJarvisConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(job.Proposal)
	}
}

func (a businessJarvis) approveRecovery(w http.ResponseWriter, r *http.Request) {
	job, ok := a.recoveryFor(w, r)
	if !ok {
		return
	}
	var body struct {
		SHA string `json:"proposal_sha256"`
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	if !releasereview.ValidSHA(body.SHA) {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	job, err := a.pg.ApproveJarvisRecovery(r.Context(), job.ID, body.SHA, UserFromContext(r).ID)
	jarvisReply(w, http.StatusOK, job, err)
}

type jarvisSigningBody struct {
	Original  []byte `json:"original"`
	Signature []byte `json:"signature"`
}

func (a businessJarvis) registerSigner(w http.ResponseWriter, r *http.Request) {
	var body store.JarvisSigner
	if !requireAdmin(w, principalFromRequest(r)) || !jarvisDecode(w, r, &body) {
		return
	}
	err := a.pg.PutJarvisSigner(r.Context(), body, UserFromContext(r).ID)
	jarvisReply(w, http.StatusCreated, body, err)
}

func jarvisCatalogRef(w http.ResponseWriter, r *http.Request) (string, int64, bool) {
	track := r.PathValue("track")
	sequence, err := strconv.ParseInt(r.PathValue("sequence"), 10, 64)
	if err != nil || sequence < 1 || !releasereview.ValidID(track) {
		jarvisReply(w, 0, nil, sql.ErrNoRows)
		return "", 0, false
	}
	return track, sequence, true
}

func (a businessJarvis) catalogTracks(w http.ResponseWriter, r *http.Request) {
	if !requireJarvisGlobal(w, r) {
		return
	}
	if offset, ok := jarvisOffset(w, r); ok {
		rows, err := a.pg.ListJarvisTracks(r.Context(), offset)
		jarvisReply(w, http.StatusOK, map[string]any{"tracks": rows, "offset": offset}, err)
	}
}

func (a businessJarvis) catalogSigners(w http.ResponseWriter, r *http.Request) {
	if !requireJarvisGlobal(w, r) {
		return
	}
	if offset, ok := jarvisOffset(w, r); ok {
		rows, err := a.pg.ListJarvisSigners(r.Context(), r.URL.Query().Get("track"), offset)
		jarvisReply(w, http.StatusOK, map[string]any{"signers": rows, "offset": offset}, err)
	}
}

func (a businessJarvis) catalog(w http.ResponseWriter, r *http.Request) {
	if !requireJarvisGlobal(w, r) {
		return
	}
	offset, ok := jarvisOffset(w, r)
	if !ok {
		return
	}
	rows, err := a.pg.ListJarvisCatalog(r.Context(), r.URL.Query().Get("track"), offset)
	jarvisReply(w, http.StatusOK, map[string]any{"entries": rows, "offset": offset}, err)
}

func (a businessJarvis) catalogEntry(w http.ResponseWriter, r *http.Request) {
	if !requireJarvisGlobal(w, r) {
		return
	}
	if track, seq, ok := jarvisCatalogRef(w, r); ok {
		entry, err := a.pg.GetJarvisCatalog(r.Context(), track, seq)
		jarvisReply(w, http.StatusOK, entry, err)
	}
}

func (a businessJarvis) catalogOriginal(w http.ResponseWriter, r *http.Request) {
	if !a.requireJarvisControl(w, r, "governance.catalog.write") {
		return
	}
	if track, seq, ok := jarvisCatalogRef(w, r); ok {
		entry, err := a.pg.GetJarvisCatalog(r.Context(), track, seq)
		jarvisReply(w, http.StatusOK, map[string]any{"manifest_sha256": entry.ManifestSHA, "original": entry.Raw,
			"signature": entry.Signature, "withdrawal": entry.Withdrawal, "withdrawal_signature": entry.WithdrawalSig}, err)
	}
}

func (a businessJarvis) registerCatalog(w http.ResponseWriter, r *http.Request) {
	var body jarvisSigningBody
	if !requireAdmin(w, principalFromRequest(r)) || !jarvisDecode(w, r, &body) {
		return
	}
	entry, err := a.pg.RegisterJarvisCatalog(r.Context(), body.Original, body.Signature, UserFromContext(r).ID)
	jarvisReply(w, http.StatusCreated, entry, err)
}

func (a businessJarvis) withdrawCatalog(w http.ResponseWriter, r *http.Request) {
	var body jarvisSigningBody
	if !requireAdmin(w, principalFromRequest(r)) || !jarvisDecode(w, r, &body) {
		return
	}
	if track, seq, ok := jarvisCatalogRef(w, r); ok {
		entry, err := a.pg.WithdrawJarvisCatalog(r.Context(), track, seq, body.Original, body.Signature, UserFromContext(r).ID)
		jarvisReply(w, http.StatusOK, entry, err)
	}
}

func (a businessJarvis) canaryAllowed(r *http.Request, p store.JarvisCanary) (bool, error) {
	allowed, err := a.server.releaseAllowed(r, p.TaskID)
	if err != nil || !allowed || principalFromRequest(r).global {
		return allowed, err
	}
	for _, sequence := range []int64{p.Sequence, p.RollbackSequence} {
		entry, err := a.pg.GetJarvisCatalog(r.Context(), p.Track, sequence)
		if err != nil {
			return false, err
		}
		file, err := a.pg.GetFileByID(entry.FileID)
		if err != nil {
			return false, err
		}
		if allowed, err := a.server.fileAllowed(r.Context(), principalFromRequest(r), file); !allowed || err != nil {
			return false, err
		}
	}
	for _, id := range p.TargetIDs {
		dev, err := a.pg.GetDevice(id)
		if err != nil {
			return false, err
		}
		if allowed, err := a.server.deviceAllowed(r.Context(), principalFromRequest(r), dev); !allowed || err != nil {
			return false, err
		}
	}
	return true, nil
}

func (a businessJarvis) canaries(w http.ResponseWriter, r *http.Request) {
	offset, ok := jarvisOffset(w, r)
	if !ok {
		return
	}
	global, ids, ok := a.visibleDevices(w, r)
	if !ok {
		return
	}
	rows, err := a.pg.ListJarvisCanaries(r.Context(), global, ids, r.URL.Query().Get("task_id"), offset)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return
	}
	out := make([]store.JarvisCanary, 0, len(rows))
	for _, p := range rows {
		allowed, err := a.canaryAllowed(r, p)
		if err != nil {
			jarvisReply(w, 0, nil, err)
			return
		}
		if allowed {
			out = append(out, p)
		}
	}
	jarvisReply(w, http.StatusOK, map[string]any{"plans": out, "offset": offset}, nil)
}

func (a businessJarvis) canaryFor(w http.ResponseWriter, r *http.Request) (store.JarvisCanary, bool) {
	id := jarvisID(w, r)
	if id == "" {
		return store.JarvisCanary{}, false
	}
	p, err := a.pg.GetJarvisCanary(r.Context(), id)
	if err == nil {
		var allowed bool
		allowed, err = a.canaryAllowed(r, p)
		if err == nil && !allowed {
			err = sql.ErrNoRows
		}
	}
	if err != nil {
		jarvisReply(w, 0, nil, err)
	}
	return p, err == nil
}

func (a businessJarvis) canary(w http.ResponseWriter, r *http.Request) {
	if p, ok := a.canaryFor(w, r); ok {
		jarvisReply(w, http.StatusOK, p, nil)
	}
}

func (a businessJarvis) createCanary(w http.ResponseWriter, r *http.Request) {
	var body store.JarvisCanarySpec
	if !requireAdmin(w, principalFromRequest(r)) || !jarvisDecode(w, r, &body) {
		return
	}
	if !jarvisUUID(body.TaskID) || !jarvisUUID(body.BatchID) || !releasereview.ValidID(body.Track) ||
		!releasereview.ValidSHA(body.ManifestSHA) || !releasereview.ValidSHA(body.RollbackSHA) {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return
	}
	allowed, err := a.server.releaseAllowed(r, body.TaskID)
	if err == nil && !allowed {
		err = sql.ErrNoRows
	}
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return
	}
	p, err := a.pg.CreateJarvisCanary(r.Context(), body, UserFromContext(r).ID)
	jarvisReply(w, http.StatusCreated, p, err)
}

func (a businessJarvis) advanceCanary(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, principalFromRequest(r)) {
		return
	}
	p, ok := a.canaryFor(w, r)
	if !ok {
		return
	}
	var body struct {
		State    string `json:"state"`
		Revision int    `json:"revision"`
		jarvisSigningBody
	}
	if !jarvisDecode(w, r, &body) {
		return
	}
	p, err := a.pg.AdvanceJarvisCanary(r.Context(), p.ID, body.Revision, body.State, UserFromContext(r).ID, body.Original, body.Signature)
	jarvisReply(w, http.StatusOK, p, err)
}

func (a businessJarvis) canaryOriginal(w http.ResponseWriter, r *http.Request) {
	if !a.requireJarvisControl(w, r, "governance.canary.write") {
		return
	}
	if p, ok := a.canaryFor(w, r); ok {
		raw, signature, err := a.pg.GetJarvisCanaryEvidence(r.Context(), p.ID)
		jarvisReply(w, http.StatusOK, jarvisSigningBody{Original: raw, Signature: signature}, err)
	}
}

func (a businessJarvis) requireJarvisControl(w http.ResponseWriter, r *http.Request, action string) bool {
	permission, err := a.pg.ReadScopedRBACAction(r.Context(), UserFromContext(r).ID, action, nil)
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return false
	}
	if !permission.Allowed {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "the corresponding governance action is required")
		return false
	}
	return true
}
