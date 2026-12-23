package labrecovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	Restart          = contract.Restart
	MaxProposalBytes = 8192
)

var (
	validTarget = regexp.MustCompile(`^(mac|win|and)-[a-f0-9]{64}$`)
)

func ValidEvent(value string) bool  { return contract.ValidEvent(value) }
func ValidDigest(value string) bool { return contract.ValidDigest(value) }

type Proposal = contract.Proposal

// ReadProposal binds the display fields to the exact bytes supplied by the Worker.
func ReadProposal(raw []byte, id, action, digest string) (*Proposal, error) {
	h := sha256.Sum256(raw)
	if len(raw) > MaxProposalBytes || !utf8.Valid(raw) || hex.EncodeToString(h[:]) != digest {
		return nil, errors.New("proposal bytes do not match the digest")
	}
	if strings.HasPrefix(id, planPrefix) {
		return readPlanningProposal(raw, id, action)
	}
	var envelope struct {
		Schema   string   `json:"schema"`
		EventID  string   `json:"eventId"`
		Status   string   `json:"status"`
		Proposal Proposal `json:"proposal"`
	}
	// The receipt can carry model usage and timing. Enforce uniqueness even
	// for fields this reader does not use.
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkJSONValue(dec, 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing proposal JSON")
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	p := envelope.Proposal
	if envelope.Schema != "deviceops.lab.proposal-receipt.v1" || envelope.Status != "PASS" ||
		envelope.EventID != id || p.RecommendedAction != action ||
		(action != Restart && action != "inspect") || p.State != "PROPOSAL_ONLY" || !p.RequiresHumanApproval {
		return nil, errors.New("proposal does not match the lab contract")
	}
	for _, value := range []string{p.Diagnosis, p.Rationale} {
		if strings.TrimSpace(value) == "" || utf8.RuneCountInString(value) > 550 {
			return nil, errors.New("invalid proposal text")
		}
	}
	if len(p.EvidenceRefs) == 0 || len(p.EvidenceRefs) > 2 {
		return nil, errors.New("invalid evidence references")
	}
	seen := map[string]bool{}
	for _, ref := range p.EvidenceRefs {
		if (ref != "fixture-health" && ref != "fixture-scope") || seen[ref] {
			return nil, errors.New("invalid evidence reference")
		}
		seen[ref] = true
	}
	return &p, nil
}

func checkJSONValue(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("proposal JSON too deeply nested")
	}
	value, err := dec.Token()
	if err != nil {
		return err
	}
	delim, nested := value.(json.Delim)
	if !nested {
		return nil
	}
	keys := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			token, err := dec.Token()
			key, ok := token.(string)
			key = strings.ToLower(key)
			if err != nil || !ok || keys[key] {
				return errors.New("duplicate or invalid proposal field")
			}
			keys[key] = true
		}
		if err := checkJSONValue(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}
