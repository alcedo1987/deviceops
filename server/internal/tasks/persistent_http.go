package tasks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
)

// WorkerGrant binds the fingerprint of a TLS-verified leaf to an isolated role.
type WorkerGrant struct {
	Worker    string   `json:"worker"`
	Tenants   []string `json:"tenants"`
	Duty      bool     `json:"duty"`
	Aggregate bool     `json:"aggregate"`
}

type SchedulerMetrics struct {
	Ready            int   `json:"queueReady"`
	OldestReadyMS    int64 `json:"oldestReadyMs"`
	WakeCommitted    int   `json:"wakeCommitted"`
	WakePending      int   `json:"wakePending"`
	ActiveLeases     int   `json:"activeLeases"`
	Takeovers        int   `json:"takeovers"`
	HeldUnknown      int   `json:"heldUnknown"`
	OriginalReceipts int   `json:"originalReceipts"`
	ReceiptConflicts int   `json:"receiptConflicts"`
	StoppedScopes    int   `json:"stoppedScopes"`
}

func (s *Store) PersistentMetrics(ctx context.Context) (SchedulerMetrics, error) {
	var result SchedulerMetrics
	if s.persistence == nil {
		return result, ErrAuthority
	}
	err := s.persistence.control.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM s4_outbox),
		(SELECT COALESCE(GREATEST(0,(extract(epoch from clock_timestamp())*1000)::bigint-min(o.enqueued_at)),0)
		 FROM s4_outbox q JOIN s4_op o ON o.id=q.id),
		(SELECT count(*) FROM p104_event WHERE kind='wake'),
		(SELECT count(*) FROM s4_outbox q WHERE NOT EXISTS(SELECT FROM p104_event e WHERE e.operation=q.id AND e.kind='ack')),
		(SELECT count(*) FROM s4_op WHERE held AND state IN(2,3)),
		(SELECT count(*) FROM s4_op WHERE fence>1),
		(SELECT count(*) FROM s4_op WHERE state=8),
		(SELECT count(*) FROM s4_report),
		(SELECT count(*) FROM s4_conflict),
		(SELECT count(*) FROM p104_stop)`).Scan(&result.Ready, &result.OldestReadyMS, &result.WakeCommitted, &result.WakePending,
		&result.ActiveLeases, &result.Takeovers, &result.HeldUnknown, &result.OriginalReceipts, &result.ReceiptConflicts, &result.StoppedScopes)
	return result, err
}

func bindWorker(r *http.Request, grants map[string]WorkerGrant, duty bool) (WorkerGrant, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		return WorkerGrant{}, false
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	g, ok := grants[hex.EncodeToString(sum[:])]
	return g, ok && g.Duty == duty && token.MatchString(g.Worker) && len(g.Tenants) > 0
}

func decodeWorker(w http.ResponseWriter, r *http.Request, value any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func workerReply(w http.ResponseWriter, value any, err error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		status, code := http.StatusServiceUnavailable, "UNAVAILABLE"
		switch {
		case errors.Is(err, ErrInvalid):
			status, code = 400, "INVALID"
		case errors.Is(err, ErrScope):
			status, code = 403, "SCOPE"
		case errors.Is(err, ErrStale):
			status, code = 409, "STALE"
		case errors.Is(err, ErrConflict):
			status, code = 409, "CONFLICT"
		case errors.Is(err, ErrClosed):
			status, code = 409, "CLOSED"
		case errors.Is(err, ErrBackpressure), errors.Is(err, ErrBackoff):
			status, code = 429, "BACKPRESSURE"
		}
		w.WriteHeader(status)
		value = map[string]string{"code": code}
	}
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Store) PersistentWorkerHandler(grants map[string]WorkerGrant) http.Handler {
	mux := http.NewServeMux()
	register := func(path string, run func(http.ResponseWriter, *http.Request, WorkerGrant) (any, error)) {
		mux.HandleFunc("POST /worker/"+path, func(w http.ResponseWriter, r *http.Request) {
			g, ok := bindWorker(r, grants, false)
			if !ok {
				workerReply(w, nil, ErrScope)
				return
			}
			value, err := run(w, r, g)
			workerReply(w, value, err)
		})
	}
	register("pull", func(w http.ResponseWriter, r *http.Request, g WorkerGrant) (any, error) {
		var q struct {
			Limit int `json:"limit"`
		}
		if err := decodeWorker(w, r, &q); err != nil {
			return nil, err
		}
		return s.PullPersistent(r.Context(), g.Worker, g.Tenants, q.Limit)
	})
	register("advance", func(w http.ResponseWriter, r *http.Request, g WorkerGrant) (any, error) {
		var q struct {
			Leases []WorkerLease `json:"leases"`
		}
		if err := decodeWorker(w, r, &q); err != nil {
			return nil, err
		}
		return s.AdvancePersistent(r.Context(), g.Worker, g.Tenants, q.Leases)
	})
	registerLease := func(path string, run func(context.Context, WorkerGrant, WorkerLease) (any, error)) {
		register(path, func(w http.ResponseWriter, r *http.Request, g WorkerGrant) (any, error) {
			var l WorkerLease
			if err := decodeWorker(w, r, &l); err != nil {
				return nil, err
			}
			return run(r.Context(), g, l)
		})
	}
	registerLease("checkpoint", func(c context.Context, g WorkerGrant, l WorkerLease) (any, error) {
		return s.CheckpointPersistent(c, g.Worker, g.Tenants, l)
	})
	registerLease("ack", func(c context.Context, g WorkerGrant, l WorkerLease) (any, error) {
		return s.AckPersistent(c, g.Worker, g.Tenants, l)
	})
	registerLease("readback", func(c context.Context, g WorkerGrant, l WorkerLease) (any, error) {
		return s.ReadPersistent(c, g.Tenants, l)
	})
	registerLease("renew", func(c context.Context, g WorkerGrant, l WorkerLease) (any, error) {
		return struct{}{}, s.RenewPersistent(c, g.Worker, g.Tenants, l)
	})
	return mux
}

// The duty listener uses its own pool and principal. The Worker listener does
// not route control operations, even under a valid worker certificate.
func (s *Store) PersistentDutyHandler(grants map[string]WorkerGrant) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /duty/{tenant}/{action}", func(w http.ResponseWriter, r *http.Request) {
		g, ok := bindWorker(r, grants, true)
		tenant := r.PathValue("tenant")
		if !ok || !slices.Contains(g.Tenants, tenant) {
			workerReply(w, nil, ErrScope)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		switch r.PathValue("action") {
		case "stop":
			var q struct{}
			if err := decodeWorker(w, r, &q); err != nil {
				workerReply(w, nil, err)
				return
			}
			at, err := s.StopPersistent(ctx, tenant)
			workerReply(w, map[string]int64{"firstAt": at}, err)
		case "cancel", "drain":
			var q struct {
				Parent  string `json:"parent"`
				Request string `json:"request"`
			}
			if err := decodeWorker(w, r, &q); err != nil || !token.MatchString(q.Parent) {
				workerReply(w, nil, ErrInvalid)
				return
			}
			if r.PathValue("action") == "cancel" {
				value, err := s.Cancel(ctx, tenant, &t.CancelRequest{Task: &t.TaskRef{ParentId: q.Parent, PlanVersion: 1}, RequestKey: q.Request})
				workerReply(w, value, err)
			} else {
				value, err := s.DrainPersistent(ctx, tenant, q.Parent)
				workerReply(w, map[string]int64{"drained": value}, err)
			}
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("GET /duty/metrics", func(w http.ResponseWriter, r *http.Request) {
		// A tenant-only duty principal cannot read cross-tenant aggregates.
		g, ok := bindWorker(r, grants, true)
		if !ok || !g.Aggregate {
			workerReply(w, nil, ErrScope)
			return
		}
		value, err := s.PersistentMetrics(r.Context())
		workerReply(w, value, err)
	})
	return mux
}
