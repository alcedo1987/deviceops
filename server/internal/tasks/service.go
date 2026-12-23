package tasks

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type Principal struct {
	Tenant, Device string
	Manage, Read   bool
}
type Service struct {
	t.UnimplementedTaskOrchestrationServiceServer
	store       *Store
	grants      map[string]Principal
	afterCommit func(string) error
}

func NewService(store *Store, grants map[string]Principal) *Service {
	s := &Service{store: store, grants: map[string]Principal{}}
	for h, p := range grants {
		raw, e := hex.DecodeString(h)
		if e == nil && len(raw) == 32 && token.MatchString(p.Tenant) &&
			(p.Device == "" || labDevice.MatchString(p.Device) && !p.Manage && !p.Read) {
			s.grants[h] = p
		}
	}
	return s
}
func (s *Service) principal(state tls.ConnectionState) (Principal, bool) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return Principal{}, false
	}
	sum := sha256.Sum256(state.VerifiedChains[0][0].Raw)
	p, ok := s.grants[hex.EncodeToString(sum[:])]
	return p, ok
}
func (s *Service) auth(ctx context.Context) (Principal, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return Principal{}, status.Error(codes.Unauthenticated, "mTLS required")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return Principal{}, status.Error(codes.Unauthenticated, "mTLS required")
	}
	g, ok := s.principal(ti.State)
	if !ok {
		return Principal{}, status.Error(codes.PermissionDenied, "task grant required")
	}
	return g, nil
}
func mapped(e error) error {
	switch {
	case e == nil:
		return nil
	case errors.Is(e, ErrInvalid):
		return status.Error(codes.InvalidArgument, "invalid task contract")
	case errors.Is(e, ErrScope):
		return status.Error(codes.PermissionDenied, "task scope denied")
	case errors.Is(e, ErrConflict):
		return status.Error(codes.AlreadyExists, "idempotency conflict")
	default:
		return status.Error(codes.Unavailable, "task ledger unavailable")
	}
}
func (s *Service) SubmitPlan(ctx context.Context, r *t.SubmitPlanRequest) (*t.TaskView, error) {
	p, e := s.auth(ctx)
	if e != nil {
		return nil, e
	}
	if !p.Manage {
		return nil, mapped(ErrScope)
	}
	v, e := s.store.Submit(ctx, p.Tenant, r)
	return v, mapped(e)
}
func (s *Service) Cancel(ctx context.Context, r *t.CancelRequest) (*t.TaskView, error) {
	p, e := s.auth(ctx)
	if e != nil {
		return nil, e
	}
	if !p.Manage {
		return nil, mapped(ErrScope)
	}
	v, e := s.store.Cancel(ctx, p.Tenant, r)
	return v, mapped(e)
}
func (s *Service) GetTask(ctx context.Context, r *t.TaskRef) (*t.TaskView, error) {
	p, e := s.auth(ctx)
	if e != nil {
		return nil, e
	}
	if !p.Read && !p.Manage {
		return nil, mapped(ErrScope)
	}
	v, e := s.store.View(ctx, p.Tenant, r)
	return v, mapped(e)
}
func (s *Service) PollOperations(r *t.PollRequest, stream grpc.ServerStreamingServer[t.OperationOffer]) error {
	p, e := s.auth(stream.Context())
	if e != nil {
		return e
	}
	if p.Device == "" {
		return mapped(ErrScope)
	}
	if r.SchemaMajor != 1 {
		return mapped(ErrInvalid)
	}
	offers, e := s.store.Poll(stream.Context(), p.Tenant, p.Device, r.MaxOffers)
	if e != nil {
		return mapped(e)
	}
	for _, v := range offers {
		if e = stream.Send(v); e != nil {
			return e
		}
	}
	return nil
}
func (s *Service) ClaimOperation(ctx context.Context, r *t.ClaimRequest) (*t.ClaimReply, error) {
	p, e := s.auth(ctx)
	if e != nil {
		return nil, e
	}
	if p.Device == "" {
		return nil, mapped(ErrScope)
	}
	v, e := s.store.Claim(ctx, p.Tenant, p.Device, r)
	if e == nil && v.Code == t.AckCode_ACK_CODE_COMMITTED && s.afterCommit != nil {
		e = s.afterCommit("claim")
	}
	if e == nil && (v.Code == t.AckCode_ACK_CODE_COMMITTED || v.Code == t.AckCode_ACK_CODE_DUPLICATE) {
		stop, err := s.store.claimStopRequested(ctx, p.Tenant, p.Device, v.OperationId, v.ClaimId)
		if err != nil {
			return nil, mapped(err)
		}
		if stop {
			grpc.SetTrailer(ctx, metadata.Pairs("x-deviceops-task-stop", "true"))
		}
	}
	return v, mapped(e)
}

type rawReport struct{ wire []byte }
type wireCodec struct{}

func (wireCodec) Name() string { return "proto" }
func (wireCodec) Marshal(value any) ([]byte, error) {
	v, ok := value.(proto.Message)
	if !ok {
		return nil, ErrInvalid
	}
	return proto.Marshal(v)
}
func (wireCodec) Unmarshal(wire []byte, value any) error {
	if f, ok := value.(*rawReport); ok {
		if len(wire) == 0 || len(wire) > 32768 {
			return ErrInvalid
		}
		f.wire = append([]byte(nil), wire...)
		return nil
	}
	v, ok := value.(proto.Message)
	if !ok {
		return ErrInvalid
	}
	return (proto.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(wire, v)
}

func (s *Service) GRPC(cfg *tls.Config) (*grpc.Server, error) {
	if cfg == nil || cfg.MinVersion < tls.VersionTLS12 || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || len(cfg.Certificates) == 0 {
		return nil, ErrInvalid
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg.Clone())), grpc.MaxRecvMsgSize(32768), grpc.ForceServerCodec(wireCodec{}))
	desc := t.TaskOrchestrationService_ServiceDesc
	desc.Methods = append([]grpc.MethodDesc(nil), desc.Methods...)
	for i := range desc.Methods {
		if desc.Methods[i].MethodName == "ReportOperation" {
			desc.Methods[i].Handler = func(_ any, ctx context.Context, decode func(any) error, intercept grpc.UnaryServerInterceptor) (any, error) {
				r := &rawReport{}
				if e := decode(r); e != nil {
					return nil, mapped(ErrInvalid)
				}
				handle := func(ctx context.Context, v any) (any, error) {
					p, e := s.auth(ctx)
					if e != nil {
						return nil, e
					}
					if p.Device == "" {
						return nil, mapped(ErrScope)
					}
					ack, e := s.store.Report(ctx, p.Tenant, p.Device, v.(*rawReport).wire)
					if e == nil && ack.Code == t.AckCode_ACK_CODE_COMMITTED && s.afterCommit != nil {
						e = s.afterCommit("report")
					}
					return ack, mapped(e)
				}
				if intercept == nil {
					return handle(ctx, r)
				}
				return intercept(ctx, r, &grpc.UnaryServerInfo{Server: s, FullMethod: t.TaskOrchestrationService_ReportOperation_FullMethodName}, handle)
			}
		}
	}
	g.RegisterService(&desc, s)
	return g, nil
}

// ReadHandler serves authenticated views and exports from the same projection.
// A stream is bound to the authenticated principal for its full lifetime.
func (s *Service) ReadHandler() http.Handler {
	mux := http.NewServeMux()
	serve := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.TLS == nil {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		p, ok := s.principal(*r.TLS)
		if !ok || !p.Manage && !p.Read || p.Tenant != r.PathValue("tenant") {
			http.Error(w, "task scope denied", http.StatusForbidden)
			return
		}
		ref := &t.TaskRef{ParentId: r.PathValue("parent"), PlanVersion: 1}
		v, e := s.store.View(r.Context(), p.Tenant, ref)
		if errors.Is(e, ErrScope) {
			http.Error(w, "task scope denied", http.StatusForbidden)
			return
		}
		if e != nil {
			http.Error(w, "task read unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.PathValue("format") == "events" {
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "stream unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			send := func(view *t.TaskView) bool {
				raw, e := protojson.Marshal(view)
				if e != nil {
					return false
				}
				if _, e = w.Write(append(append([]byte("data: "), raw...), []byte("\n\n")...)); e != nil {
					return false
				}
				flusher.Flush()
				return true
			}
			if !send(v) {
				return
			}
			tick := time.NewTicker(250 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-r.Context().Done():
					return
				case <-tick.C:
					next, e := s.store.View(r.Context(), p.Tenant, ref)
					if e != nil {
						return
					}
					if next.ViewVersion > v.ViewVersion {
						if !send(next) {
							return
						}
						v = next
					}
				}
			}
		}
		if r.PathValue("format") != "view" && r.PathValue("format") != "export" {
			http.NotFound(w, r)
			return
		}
		raw, e := protojson.Marshal(v)
		if e != nil {
			http.Error(w, "task encoding unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}
	mux.HandleFunc("GET /tasks/v1/{tenant}/{parent}/{format}", serve)
	return mux
}
