// Package diagnostics serves opt-in, authenticated read-only diagnostic reports.
// Keep it on its own mTLS listener; legacy device and management services are unchanged.
package diagnostics

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"net/http"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Grant struct {
	Tenant, Device string
	Read, Report   bool
}
type ProfileKey struct{ Tenant, Device, Provider, Profile string }
type Service struct {
	db       *sql.DB
	grants   map[string]Grant
	profiles map[ProfileKey]Profile
	now      func() time.Time
}

func New(db *sql.DB, grants map[string]Grant, profiles map[ProfileKey]Profile) *Service {
	copyGrants := map[string]Grant{}
	for k, g := range grants {
		if opaque.MatchString(g.Tenant) && opaque.MatchString(g.Device) {
			copyGrants[k] = g
		}
	}
	copyProfiles := map[ProfileKey]Profile{}
	for k, p := range profiles {
		targets := map[string]bool{}
		classes := map[string]bool{}
		for t, b := range p.Targets {
			if opaque.MatchString(t) && b {
				targets[t] = true
			}
		}
		for c, b := range p.Classes {
			if opaque.MatchString(c) && b {
				classes[c] = true
			}
		}
		p.Targets, p.Classes = targets, classes
		copyProfiles[k] = p
	}
	return &Service{db: db, grants: copyGrants, profiles: copyProfiles, now: time.Now}
}
func (s *Service) principal(state tls.ConnectionState) (Grant, bool) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return Grant{}, false
	}
	dg := sha256.Sum256(state.VerifiedChains[0][0].Raw)
	p, ok := s.grants[hex.EncodeToString(dg[:])]
	return p, ok
}

type wireFrame struct{ bytes []byte }
type wireCodec struct{}

func (wireCodec) Name() string { return "proto" }
func (wireCodec) Unmarshal(b []byte, dst any) error {
	f, ok := dst.(*wireFrame)
	if !ok || len(b) == 0 || len(b) > MaxFrame {
		return errContract
	}
	f.bytes = append([]byte(nil), b...)
	return nil
}
func (wireCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(*d.DiagnosticAck)
	if !ok {
		return nil, errContract
	}
	return proto.Marshal(m)
}

type reporting interface {
	reportDiagnostic(context.Context, *wireFrame) (*d.DiagnosticAck, error)
}

func (s *Service) reportDiagnostic(ctx context.Context, f *wireFrame) (*d.DiagnosticAck, error) {
	peer, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "diagnostic device authentication required")
	}
	tlsInfo, ok := peer.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "diagnostic mTLS required")
	}
	g, ok := s.principal(tlsInfo.State)
	if !ok || !g.Report {
		return nil, status.Error(codes.PermissionDenied, "diagnostic report not granted")
	}
	m := &d.DiagnosticReport{}
	if e := (proto.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(f.bytes, m); e != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed diagnostic report")
	}
	if m.Provider == diagmodel.FixtureProvider || m.ProfileId == diagmodel.FixtureProfile {
		return nil, status.Error(codes.PermissionDenied, "diagnostic fixture profile reserved")
	}
	p, ok := s.profiles[ProfileKey{g.Tenant, g.Device, m.Provider, m.ProfileId}]
	if !ok {
		return nil, status.Error(codes.PermissionDenied, "diagnostic profile not granted")
	}
	if validate(m, p) != nil {
		return &d.DiagnosticAck{Code: d.AckCode_ACK_CODE_REJECTED, OperationId: m.OperationId, Seq: m.Seq}, nil
	}
	ack, e := record(ctx, s.db, g, m, f.bytes, s.now().UnixMilli(), "")
	if e != nil {
		return nil, status.Error(codes.Unavailable, "diagnostic persistence unavailable")
	}
	return ack, nil
}
func (s *Service) GRPC(cfg *tls.Config) (*grpc.Server, error) {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || len(cfg.Certificates) == 0 || cfg.MinVersion < tls.VersionTLS12 {
		return nil, errors.New("diagnostics requires a dedicated verified mTLS listener")
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg.Clone())), grpc.MaxRecvMsgSize(MaxFrame), grpc.ForceServerCodec(wireCodec{}))
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: d.DiagnosticService_ServiceDesc.ServiceName,
		HandlerType: (*reporting)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "ReportDiagnostic", Handler: func(v any, ctx context.Context, decode func(any) error, i grpc.UnaryServerInterceptor) (any, error) {
			raw := &wireFrame{}
			if e := decode(raw); e != nil {
				return nil, status.Error(codes.InvalidArgument, "malformed diagnostic frame")
			}
			next := func(ctx context.Context, r any) (any, error) {
				return v.(reporting).reportDiagnostic(ctx, r.(*wireFrame))
			}
			if i == nil {
				return next(ctx, raw)
			}
			return i(ctx, raw, &grpc.UnaryServerInfo{Server: v, FullMethod: d.DiagnosticService_ReportDiagnostic_FullMethodName}, next)
		}}},
	}, s)
	return server, nil
}
func (s *Service) HTTP() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/diagnostics/{tenant}/{device}/{provider}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		g, ok := s.principal(*r.TLS)
		tenant, device, provider := r.PathValue("tenant"), r.PathValue("device"), r.PathValue("provider")
		if !ok || !g.Read || g.Tenant != tenant || g.Device != device || !opaque.MatchString(provider) {
			http.Error(w, "not granted", http.StatusForbidden)
			return
		}
		v, e := read(r.Context(), s.db, tenant, device, provider, s.now().UnixMilli())
		if errors.Is(e, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if e != nil {
			http.Error(w, "diagnostic storage unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	return mux
}
