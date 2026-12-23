package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type operationPreviewInput struct {
	store.OperationInput
	Kind store.OperationKind `json:"kind"`
}
type operationSubmitInput struct {
	operationPreviewInput
	Proof         string `json:"preview_proof"`
	PreviewSHA    string `json:"preview_sha256"`
	PolicyVersion string `json:"expected_policy_version"`
	AuthzVersion  string `json:"expected_authz_version"`
}

func operationProofMAC(actor store.RBACManagementActor, raw []byte) ([]byte, bool) {
	// All instances use the same independently provisioned 32-byte key.
	key, err := hex.DecodeString(os.Getenv("DEVICEOPS_OPERATION_PREVIEW_KEY"))
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return nil, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("deviceops-operation-preview-v1\x00"))
	mac.Write(actor.SessionDigest[:])
	mac.Write(raw)
	return mac.Sum(nil), true
}
func encodeOperationProof(actor store.RBACManagementActor, p store.OperationProof) (string, bool) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", false
	}
	mac, ok := operationProofMAC(actor, raw)
	if !ok {
		return "", false
	}
	token := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(mac)
	return token, len(token) <= 60<<10
}
func decodeOperationProof(actor store.RBACManagementActor, token string) (store.OperationProof, bool) {
	var p store.OperationProof
	left, right, found := strings.Cut(token, ".")
	if !found || len(token) > 60<<10 {
		return p, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(left)
	sig, sigErr := base64.RawURLEncoding.DecodeString(right)
	if err != nil || sigErr != nil {
		return p, false
	}
	mac, ok := operationProofMAC(actor, raw)
	if !ok || !hmac.Equal(sig, mac) || json.Unmarshal(raw, &p) != nil {
		return store.OperationProof{}, false
	}
	return p, true
}
func agentOperationReference(in operationPreviewInput) bool {
	return in.Source == "agent_draft" && in.ThreadID != "" && in.SourceOrdinal > 0 && in.Kind != "" &&
		in.Verb == "" && in.ObjectID == "" && in.DraftID == "" && len(in.DeviceIDs) == 0 && len(in.Input) == 0
}

func (s *Server) handleOperationPreview(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var in operationPreviewInput
	if !readOperationJSON(w, r, &in) {
		return
	}
	pg := s.store.(*store.PGStore)
	if agentOperationReference(in) {
		candidate, previous, err := pg.ReadJarvisOperationCandidate(r.Context(), actor, in.ThreadID, in.SourceOrdinal, in.Kind)
		if err != nil {
			writeOperationError(w, err)
			return
		}
		if previous != "" {
			view, err := pg.ReadOperation(r.Context(), actor, previous, "agent_draft")
			if err != nil {
				writeOperationError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"operation_request": operationViewJSON(view)})
			return
		}
		in.OperationInput = candidate
	}
	if in.Kind == "" || store.OperationVerbKind(in.Verb) != in.Kind || in.Verb == store.OperationControlledBoot {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	if in.Kind == store.OperationOTA && (s.ota == nil || !s.ota.accept) ||
		in.Verb == store.OperationRebootRecovery && !s.jarvisRebootEnabled {
		writeOperationError(w, store.ErrOperationDenied)
		return
	}
	out, err := pg.PreviewOperation(r.Context(), actor, in.OperationInput)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	token, ok := encodeOperationProof(actor, out.Proof)
	if !ok {
		writeOperationError(w, store.ErrRBACPolicyUnavailable)
		return
	}
	view := map[string]any{"device_ids": out.Proof.Input.DeviceIDs, "policy_mode": out.Policy.PolicyMode,
		"domain_minimum": out.Policy.DomainMinimum, "effective_mode": out.Policy.EffectiveMode, "matches": out.Policy.Matches,
		"preview_sha256": hex.EncodeToString(out.Proof.CandidateSHA[:]), "preview_proof": token, "expires_at": out.Proof.ExpiresAt,
		"policy_version": strconv.FormatInt(out.Proof.PolicyVersion, 10), "authz_version": strconv.FormatInt(out.Proof.AuthzVersion, 10)}
	if len(out.Proof.ResolvedOTADeviceIDs) != 0 {
		view["device_ids"] = out.Proof.ResolvedOTADeviceIDs
		view["excluded_targets"] = otaViewExcluded(out.OTAExcluded)
	}
	writeJSON(w, 200, view)
}
func (s *Server) submitNativeOperation(w http.ResponseWriter, r *http.Request, alias store.OperationInput) {
	actor, ok := s.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var in operationSubmitInput
	if !readOperationJSON(w, r, &in) {
		return
	}
	key, ok := operationIdempotencyKey(w, r, false)
	if !ok {
		return
	}
	p, ok := decodeOperationProof(actor, in.Proof)
	if !ok || hex.EncodeToString(p.CandidateSHA[:]) != in.PreviewSHA ||
		strconv.FormatInt(p.PolicyVersion, 10) != in.PolicyVersion || strconv.FormatInt(p.AuthzVersion, 10) != in.AuthzVersion {
		writeOperationError(w, store.ErrOperationConflict)
		return
	}
	input := in.OperationInput
	if alias.Verb != "" {
		if input.Verb != "" || in.Kind != "" || !alias.MatchesProofInput(p.Input) {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		input = alias
	} else if agentOperationReference(in.operationPreviewInput) {
		if p.Input.Source != "agent_draft" || p.Input.ThreadID != in.ThreadID ||
			p.Input.SourceOrdinal != in.SourceOrdinal || store.OperationVerbKind(p.Input.Verb) != in.Kind ||
			p.Input.Verb == store.OperationControlledBoot {
			writeOperationError(w, store.ErrOperationConflict)
			return
		}
		input = p.Input
	} else if in.Kind == "" || store.OperationVerbKind(input.Verb) != in.Kind || input.Verb == store.OperationControlledBoot ||
		len(input.Input) == 0 && len(p.Input.Input) > 0 {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	s.submitOperationWithProof(w, r, actor, input, p, key)
}
func (s *Server) submitNativeOperationIntent(w http.ResponseWriter, r *http.Request, actor store.RBACManagementActor, in store.OperationInput) {
	key, ok := operationIdempotencyKey(w, r, true)
	if !ok {
		return
	}
	p, err := s.store.(*store.PGStore).PreviewOperation(r.Context(), actor, in)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	s.submitOperationWithProof(w, r, actor, p.Proof.Input, p.Proof, key)
}
func (s *Server) submitOperationWithProof(w http.ResponseWriter, r *http.Request, actor store.RBACManagementActor, in store.OperationInput, p store.OperationProof, key string) {
	if store.OperationVerbKind(in.Verb) == store.OperationOTA && (s.ota == nil || !s.ota.accept) ||
		in.Verb == store.OperationRebootRecovery && !s.jarvisRebootEnabled {
		writeOperationError(w, store.ErrOperationDenied)
		return
	}
	ctx := r.Context()
	if in.Verb == store.OperationConfigConfirm {
		var err error
		ctx, err = s.withTerminalConfigReviewEvidence(ctx, actor, p.Input.ObjectID, "")
		if err != nil {
			writeOperationError(w, err)
			return
		}
	}
	out, err := s.store.(*store.PGStore).SubmitOperation(ctx, actor, in, p, key)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	writeOperationReceipt(w, out)
}
