package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	JarvisAgentWorkerQueue   = "jarvis-console-agent-v1"
	jarvisAgentWorkerRoot    = "/jarvis-agent-worker/v1/"
	jarvisAgentWorkerTTL     = 30 * time.Second
	jarvisAgentWorkerTimeout = 3 * time.Second
	jarvisAgentDraftReason   = "依据已授权的设备观察结果起草重启提案"
)

var jarvisAgentWorkerID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)

// JarvisAgentWorkerGrant is the allowlist for the dedicated Agent listener.
type JarvisAgentWorkerGrant struct {
	Worker        string   `json:"worker"`
	Tenants       []string `json:"tenants"`
	Duty          bool     `json:"duty"`
	Aggregate     bool     `json:"aggregate"`
	MoleSummaryV1 bool     `json:"mole_summary_v1,omitempty"`
}

func ValidJarvisAgentWorkerGrant(fingerprint string, grant JarvisAgentWorkerGrant) bool {
	return jarvisAgentLowerHex(fingerprint, sha256.Size) && jarvisAgentWorkerID.MatchString(grant.Worker) &&
		!grant.Duty && !grant.Aggregate && len(grant.Tenants) == 1 && grant.Tenants[0] == JarvisAgentWorkerQueue
}

func jarvisAgentLowerHex(raw string, size int) bool {
	if len(raw) != size*2 || strings.ToLower(raw) != raw {
		return false
	}
	_, err := hex.DecodeString(raw)
	return err == nil
}

type jarvisAgentWorkerStore interface {
	PullJarvisAgentWork(context.Context, string, int, time.Duration) ([]store.JarvisAgentWorkerItem, error)
	RenewJarvisAgentWork(context.Context, string, store.JarvisAgentLease, time.Duration) (store.JarvisAgentWorkerProgress, error)
	ReadbackJarvisAgentWork(context.Context, string, store.JarvisAgentLease) (store.JarvisAgentWorkerProgress, error)
	CheckpointJarvisAgentWork(context.Context, string, store.JarvisAgentCheckpointInput, store.JarvisAgentInterruptTx) (store.JarvisAgentWorkerProgress, error)
	ReadJarvisAgentTool(context.Context, string, store.JarvisAgentLease, string, json.RawMessage) (store.JarvisAgentToolResult, error)
}

// JarvisAgentWorkerOptions is server-side rollout configuration for the listener.
type JarvisAgentWorkerOptions struct {
	MoleSummaryV1      bool
	MolePeripheralMask uint8
}

// NewJarvisAgentWorkerHandler is mounted only on the dedicated loopback mTLS
// listener. It deliberately does not expose the persistent device-offer routes.
func NewJarvisAgentWorkerHandler(st *store.PGStore, grants map[string]JarvisAgentWorkerGrant, options ...JarvisAgentWorkerOptions) http.Handler {
	var backend jarvisAgentWorkerStore
	if st != nil {
		backend = st
	}
	return newJarvisAgentWorkerHandler(backend, grants, options...)
}

func newJarvisAgentWorkerHandler(st jarvisAgentWorkerStore, grants map[string]JarvisAgentWorkerGrant, options ...JarvisAgentWorkerOptions) http.Handler {
	workers := make(map[string]JarvisAgentWorkerGrant, len(grants))
	var mole *store.MolePolicy
	if len(options) == 1 && options[0].MoleSummaryV1 {
		mole = &store.MolePolicy{AllowedPeripheralMask: options[0].MolePeripheralMask}
	}
	for fingerprint, grant := range grants {
		if ValidJarvisAgentWorkerGrant(fingerprint, grant) {
			workers[fingerprint] = grant
		}
	}
	slots := make(chan struct{}, 24)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		action, ok := strings.CutPrefix(r.URL.Path, jarvisAgentWorkerRoot)
		if !ok || r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			!oneOfConsoleTabs(action, "pull", "renew", "readback", "checkpoint", "tool-read") {
			http.NotFound(w, r)
			return
		}
		grant := jarvisAgentWorkerIdentity(r, workers)
		if grant.Worker == "" {
			writeJarvisAgentError(w, store.ErrJarvisAgentForbidden)
			return
		}
		if st == nil {
			writeJarvisAgentError(w, errConfigUnavailable)
			return
		}
		content := r.Header.Values("Content-Type")
		if len(content) != 1 || !jarvisAgentJSONContentType(content[0]) || len(r.Header.Values("Content-Encoding")) != 0 {
			writeJarvisAgentError(w, store.ErrJarvisAgentInvalid)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			writeError(w, http.StatusTooManyRequests, "BACKPRESSURE", "Agent Worker is busy")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), jarvisAgentWorkerTimeout)
		defer cancel()
		var grantedMole *store.MolePolicy
		if grant.MoleSummaryV1 {
			grantedMole = mole
		}
		value, err := jarvisAgentWorkerAPI(ctx, w, r, st, grant.Worker, action, grantedMole)
		if err != nil {
			writeJarvisAgentError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, value)
	})
}

func jarvisAgentWorkerIdentity(r *http.Request, workers map[string]JarvisAgentWorkerGrant) JarvisAgentWorkerGrant {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(remote).IsLoopback() || r.TLS == nil || !r.TLS.HandshakeComplete ||
		len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 ||
		len(r.Header.Values("X-Device-ID")) != 0 {
		return JarvisAgentWorkerGrant{}
	}
	leaf := r.TLS.VerifiedChains[0][0]
	now := time.Now()
	if leaf == nil || r.TLS.PeerCertificates[0] == nil || len(leaf.Raw) == 0 ||
		!bytes.Equal(leaf.Raw, r.TLS.PeerCertificates[0].Raw) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return JarvisAgentWorkerGrant{}
	}
	sum := sha256.Sum256(leaf.Raw)
	return workers[hex.EncodeToString(sum[:])]
}

func jarvisAgentJSONContentType(raw string) bool {
	media, options, err := mime.ParseMediaType(raw)
	if err != nil || media != "application/json" {
		return false
	}
	return len(options) == 0 || len(options) == 1 && strings.EqualFold(options["charset"], "utf-8")
}

func decodeJarvisAgentWorkerLease(raw []byte) (store.JarvisAgentLease, bool) {
	var lease store.JarvisAgentLease
	if !exactJarvisAgentJSON(raw, "tenant", "parent", "operation", "generation", "epoch", "fence", "eventSha") ||
		json.Unmarshal(raw, &lease) != nil || lease.Tenant != JarvisAgentWorkerQueue ||
		!jarvisUUID(lease.Parent) || !jarvisUUID(lease.Operation) ||
		(lease.Generation != 1 && lease.Generation != 2) || !jarvisAgentRevision(lease.Fence) ||
		!jarvisAgentLowerHex(lease.Epoch, 16) || !jarvisAgentLowerHex(lease.EventSHA, 32) {
		return store.JarvisAgentLease{}, false
	}
	return lease, true
}

func jarvisAgentWorkerAPI(ctx context.Context, w http.ResponseWriter, r *http.Request, st jarvisAgentWorkerStore, worker, action string, mole *store.MolePolicy) (any, error) {
	switch action {
	case "pull":
		var in struct {
			Limit int `json:"limit"`
		}
		if err := decodeJarvisAgent(w, r, 8192, &in); err != nil {
			return nil, err
		}
		if in.Limit < 1 || in.Limit > 16 {
			return nil, store.ErrJarvisAgentInvalid
		}
		items, err := st.PullJarvisAgentWork(ctx, worker, in.Limit, jarvisAgentWorkerTTL)
		if items == nil {
			items = []store.JarvisAgentWorkerItem{}
		}
		return items, err
	case "renew", "readback":
		var in struct {
			Lease json.RawMessage `json:"lease"`
		}
		if err := decodeJarvisAgent(w, r, 8192, &in); err != nil {
			return nil, err
		}
		lease, ok := decodeJarvisAgentWorkerLease(in.Lease)
		if !ok {
			return nil, store.ErrJarvisAgentInvalid
		}
		if action == "renew" {
			return st.RenewJarvisAgentWork(ctx, worker, lease, jarvisAgentWorkerTTL)
		}
		return st.ReadbackJarvisAgentWork(ctx, worker, lease)
	case "tool-read":
		var in struct {
			Lease json.RawMessage `json:"lease"`
			Tool  string          `json:"tool"`
			Args  json.RawMessage `json:"args"`
		}
		if err := decodeJarvisAgent(w, r, 8192, &in); err != nil {
			return nil, err
		}
		var args struct {
			DeviceID string `json:"device_id"`
		}
		lease, ok := decodeJarvisAgentWorkerLease(in.Lease)
		if !ok || !jarvisAgentToolName(in.Tool) || !exactJarvisAgentJSON(in.Args, "device_id") ||
			json.Unmarshal(in.Args, &args) != nil || !validManagementDeviceID(args.DeviceID) {
			return nil, store.ErrJarvisAgentInvalid
		}
		if mole != nil && in.Tool == "device_status" {
			if extended, ok := st.(interface {
				ReadJarvisAgentToolWithMole(context.Context, string, store.JarvisAgentLease, string, json.RawMessage, store.MolePolicy) (store.JarvisAgentToolResult, error)
			}); ok {
				return extended.ReadJarvisAgentToolWithMole(ctx, worker, lease, in.Tool, in.Args, *mole)
			}
		}
		return st.ReadJarvisAgentTool(ctx, worker, lease, in.Tool, in.Args)
	case "checkpoint":
		return jarvisAgentWorkerCheckpoint(ctx, w, r, st, worker)
	default:
		return nil, store.ErrJarvisAgentInvalid
	}
}

func jarvisAgentToolName(tool string) bool {
	return oneOfConsoleTabs(tool, "device_status", "device_alerts", "log_summary", "governance_refs")
}

func jarvisAgentWorkerCheckpoint(ctx context.Context, w http.ResponseWriter, r *http.Request, st jarvisAgentWorkerStore, worker string) (any, error) {
	var in struct {
		Lease            json.RawMessage `json:"lease"`
		ExpectedRevision uint64          `json:"expected_revision"`
		Kind             string          `json:"kind"`
		NodeState        json.RawMessage `json:"node_state"`
		Draft            json.RawMessage `json:"draft"`
	}
	if err := decodeJarvisAgent(w, r, 72<<10, &in); err != nil {
		return nil, err
	}
	lease, ok := decodeJarvisAgentWorkerLease(in.Lease)
	node := bytes.TrimSpace(in.NodeState)
	if !ok || in.ExpectedRevision > jarvisAgentMaxSafeInt || !oneOfConsoleTabs(in.Kind, "checkpoint", "interrupt", "complete", "failed") ||
		len(node) == 0 || len(node) > 65536 || node[0] != '{' || (in.Kind == "interrupt") != (len(in.Draft) != 0) {
		return nil, store.ErrJarvisAgentInvalid
	}
	var draft *store.JarvisAgentDraft
	if in.Kind == "interrupt" {
		draft = new(store.JarvisAgentDraft)
		if !exactJarvisAgentJSON(in.Draft, "kind", "reason", "evidence_refs") || json.Unmarshal(in.Draft, draft) != nil ||
			draft.Kind != "reboot" || draft.Reason != jarvisAgentDraftReason || len(draft.EvidenceRefs) == 0 || len(draft.EvidenceRefs) > 8 {
			return nil, store.ErrJarvisAgentInvalid
		}
		for _, ref := range draft.EvidenceRefs {
			if len(ref) == 0 || len(ref) > 128 || !configText([]byte(ref)) {
				return nil, store.ErrJarvisAgentInvalid
			}
		}
	}
	return st.CheckpointJarvisAgentWork(ctx, worker, store.JarvisAgentCheckpointInput{
		Lease: lease, ExpectedRevision: in.ExpectedRevision, Kind: in.Kind, NodeState: node, Draft: draft,
	}, nil)
}
