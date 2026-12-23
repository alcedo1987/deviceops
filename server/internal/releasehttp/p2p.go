//go:build darwin || linux

package releasehttp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/releasep2p"
)

const P2PCommandType = "release_p2p_v1"
const P2PRevokeCommandType = "release_p2p_revoke_v1"

type P2PDelivery struct {
	Command   Command `json:"command"`
	ClaimRef  string  `json:"claimRef"`
	Manifest  []byte  `json:"manifest"`
	Signature []byte  `json:"signature"`
}

// PublishP2P leaves the original authority, reservation and StartClaim
// lifecycle in place. Capability and artifact/source policy are independent
// authenticated inputs. This adapter does not register a production route.
func (l *Ledger) PublishP2P(request, owner string, epoch uint64, capable bool,
	binding releasep2p.Binding, keyID string, key ed25519.PublicKey, signed releasep2p.Signed,
	send func(*v1.Command) error) (Command, bool, error) {
	if !capable || send == nil {
		return Command{}, false, ErrDenied
	}
	state, err := l.Snapshot()
	if err != nil {
		return Command{}, false, err
	}
	expected := state.operation().Command
	if !p2pBindingMatches(expected, binding) {
		return Command{}, false, ErrDenied
	}
	if _, err := releasep2p.Verify(signed, binding, keyID, key, l.now()/1000); err != nil {
		return Command{}, false, ErrDenied
	}
	payload, err := json.Marshal(P2PDelivery{expected, expected.Attempt, signed.Manifest, signed.Signature})
	if err != nil {
		return Command{}, false, err
	}
	c, reserved, err := l.reserveDispatch(ManagedStream, request, owner, epoch, &expected,
		releasep2p.Digest(signed.Manifest), binding.NotBefore, binding.ExpiresAt)
	if err != nil || !reserved {
		return c, reserved, err
	}
	if c != expected {
		return c, true, ErrConflict
	}
	return c, true, send(&v1.Command{
		DeviceId: c.Target.Device, CommandId: c.Command, CommandType: P2PCommandType, PayloadJson: string(payload),
	})
}

func p2pBindingMatches(c Command, b releasep2p.Binding) bool {
	return c.Validate() == nil && b.Tenant == c.Target.Tenant && b.Domain == c.Target.Site &&
		b.Version == c.Artifact.Version && b.SHA256 == c.Artifact.SHA256 && b.Length == c.Artifact.Size &&
		b.URL == c.Artifact.URL && b.ExpiresAt <= c.DeadlineMS/1000
}

func DecodeP2PEnvelope(e *v1.Command) (P2PDelivery, error) {
	var d P2PDelivery
	if e == nil || e.GetCommandType() != P2PCommandType ||
		len(e.GetPayloadJson()) > (releasep2p.MaxManifest+2)/3*4+8192 ||
		json.Unmarshal([]byte(e.GetPayloadJson()), &d) != nil || d.Command.Validate() != nil ||
		d.Command.Command != e.GetCommandId() || d.Command.Target.Device != e.GetDeviceId() ||
		d.ClaimRef != d.Command.Attempt || len(d.Manifest) == 0 || len(d.Manifest) > releasep2p.MaxManifest ||
		len(d.Signature) != ed25519.SignatureSize {
		return P2PDelivery{}, ErrDenied
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, []byte(e.GetPayloadJson())) {
		return P2PDelivery{}, ErrDenied
	}
	return d, nil
}

// AuthorizeP2PSource runs after transport authentication of the device.
func (l *Ledger) AuthorizeP2PSource(peer Target, c Command, manifestDigest string) bool {
	return l.authorizeP2PSource(peer, c, manifestDigest, "")
}

func (l *Ledger) authorizeP2PSource(peer Target, c Command, manifestDigest, claim string) bool {
	allowed := false
	err := l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if peer != c.Target || op.Command != c || s.Phase != "ACTIVE" || op.Conflict || op.Outcome != "" ||
			len(op.Dispatches) == 0 || !digest.MatchString(manifestDigest) || op.P2PManifest != manifestDigest {
			return false, ErrDenied
		}
		if claim != "" && (op.Claim == nil || op.Claim.ID != claim || op.Claim.Command != c) {
			return false, ErrDenied
		}
		grant, err := l.grant(s, c, op.Purpose, now, op.Purpose == "install")
		allowed = err == nil && grant.ID == op.GrantID
		return false, nil
	})
	return err == nil && allowed
}

// ManagedP2PSource is a private authority endpoint, not a public route.
// The caller provisions a per-operation random 32-byte token out of band and
// supplies its SHA-256 over the lowercase hex wire value.
type ManagedP2PSource struct{ *releasep2p.Source }

func (l *Ledger) OpenManagedP2PSource(path string, binding releasep2p.Binding, target Target,
	c Command, claim, manifestDigest string, tokenDigest [sha256.Size]byte) (*ManagedP2PSource, error) {
	if !p2pBindingMatches(c, binding) || target != c.Target || !validIDs(claim) ||
		!digest.MatchString(manifestDigest) || tokenDigest == [sha256.Size]byte{} ||
		!l.authorizeP2PSource(target, c, manifestDigest, claim) {
		return nil, ErrDenied
	}
	source, err := releasep2p.OpenSource(path, binding, func() time.Time { return time.UnixMilli(l.now()) },
		func(r *http.Request, _ releasep2p.Binding) bool {
			values := r.Header.Values("Authorization")
			if len(values) != 1 || len(values[0]) != len("Bearer ")+64 || values[0][:7] != "Bearer " {
				return false
			}
			token := values[0][7:]
			decoded, err := hex.DecodeString(token)
			if err != nil || hex.EncodeToString(decoded) != token {
				return false
			}
			actual := sha256.Sum256([]byte(token))
			return subtle.ConstantTimeCompare(actual[:], tokenDigest[:]) == 1 &&
				l.authorizeP2PSource(target, c, manifestDigest, claim)
		})
	if err != nil {
		return nil, err
	}
	return &ManagedP2PSource{source}, nil
}

func (s *ManagedP2PSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		s.Probe(w, r)
		return
	}
	s.Source.ServeHTTP(w, r)
}

// FreezeManagedP2P closes source grants before returning the command for the
// same authenticated stream. If send later fails, the authority stays frozen.
func (l *Ledger) FreezeManagedP2P(peer Target, c Command, claim, manifestDigest, revokeCommand string) (*v1.Command, error) {
	if !validIDs(revokeCommand, claim) || revokeCommand == c.Command || peer != c.Target {
		return nil, ErrDenied
	}
	state, err := l.Snapshot()
	if err != nil {
		return nil, err
	}
	op := state.operation()
	if op.Command != c || op.Claim == nil || op.Claim.ID != claim ||
		!digest.MatchString(manifestDigest) || op.P2PManifest != manifestDigest {
		return nil, ErrDenied
	}
	wire, err := json.Marshal(map[string]string{"operationId": c.Operation, "claimId": claim})
	if err != nil {
		return nil, err
	}
	if err := l.Freeze(state.Head); err != nil {
		return nil, err
	}
	return &v1.Command{DeviceId: peer.Device, CommandId: revokeCommand, CommandType: P2PRevokeCommandType, PayloadJson: string(wire)}, nil
}

// AcceptManagedP2PResult binds the normal authenticated command result to the
// download receipt and its original Claim. It grants no installer action.
func (l *Ledger) AcceptManagedP2PResult(peer Target, c Command, result *v1.CommandResult) error {
	var receipt P2PReceipt
	if result == nil || result.GetCommandId() != c.Command ||
		(result.GetDeviceId() != "" && result.GetDeviceId() != peer.Device) ||
		len(result.GetMessage()) > 8192 || !decodeManagedReceipt([]byte(result.GetMessage()), &receipt) {
		return ErrDenied
	}
	expectedStatus := "failed"
	if receipt.Terminal == "READY" {
		expectedStatus = "success"
	}
	if result.GetStatus() != expectedStatus {
		return ErrDenied
	}
	return l.ReportP2P(peer, c, receipt)
}

func decodeManagedReceipt(raw []byte, receipt *P2PReceipt) bool {
	expected := map[string]bool{
		"schema": true, "operationId": true, "claimId": true, "generation": true, "manifestSha256": true,
		"artifactSha256": true, "terminal": true, "reason": true, "verifiedPeerBytes": true,
		"verifiedReusedBytes": true, "httpPayloadBytes": true, "duplicateBytes": true, "rejectedBytes": true,
		"retryCount": true, "elapsedMs": true,
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || !expected[name] {
			return false
		}
		delete(expected, name)
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || len(expected) != 0 {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF && json.Unmarshal(raw, receipt) == nil
}

type P2PReceipt struct {
	Schema              string `json:"schema"`
	OperationID         string `json:"operationId"`
	ClaimID             string `json:"claimId"`
	Generation          uint64 `json:"generation"`
	ManifestSHA256      string `json:"manifestSha256"`
	ArtifactSHA256      string `json:"artifactSha256"`
	Terminal            string `json:"terminal"`
	Reason              string `json:"reason"`
	VerifiedPeerBytes   uint64 `json:"verifiedPeerBytes"`
	VerifiedReusedBytes uint64 `json:"verifiedReusedBytes"`
	HTTPPayloadBytes    uint64 `json:"httpPayloadBytes"`
	DuplicateBytes      uint64 `json:"duplicateBytes"`
	RejectedBytes       uint64 `json:"rejectedBytes"`
	RetryCount          uint64 `json:"retryCount"`
	ElapsedMS           uint64 `json:"elapsedMs"`
}

func (l *Ledger) ReportP2P(peer Target, c Command, r P2PReceipt) error {
	if c.Validate() != nil || r.Schema != "deviceops.slice2.download-receipt.v1" || r.OperationID != c.Operation ||
		r.ArtifactSHA256 != c.Artifact.SHA256 || r.Generation == 0 ||
		r.VerifiedPeerBytes > uint64(c.Artifact.Size) || r.VerifiedReusedBytes > uint64(c.Artifact.Size) ||
		r.VerifiedPeerBytes+r.VerifiedReusedBytes > uint64(c.Artifact.Size) || !validIDs(r.Reason) {
		return ErrDenied
	}
	switch r.Terminal {
	case "READY", "FAILED", "CANCELLED", "REVOKED", "HOLD":
	default:
		return ErrDenied
	}
	return l.update(func(s *State, _ int64) (bool, error) {
		op := s.operation()
		if op.Command != c {
			op = &s.Install
		}
		if peer != c.Target || op.Command != c || op.Claim == nil || op.Claim.ID != r.ClaimID ||
			op.P2PManifest == "" || op.P2PManifest != r.ManifestSHA256 {
			return false, ErrDenied
		}
		if op.P2PResult != nil {
			if *op.P2PResult == r {
				return false, nil
			}
			return false, ErrConflict
		}
		op.P2PResult = &r
		return true, nil
	})
}
