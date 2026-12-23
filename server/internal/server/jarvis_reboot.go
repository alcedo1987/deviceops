package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const jarvisRebootStreamHeader = "x-deviceops-recovery"
const jarvisRebootStreamVersion = "reboot-v1"

// NewJarvisRecoveryGRPC is the only listener that can reserve reboot work.
// It never registers the normal device API, legacy command queue or lab server.
func (srv *Server) NewJarvisRecoveryGRPC(cert tls.Certificate, clientCAs *x509.CertPool) (*grpc.Server, error) {
	pg := srv.businessJarvis().pg
	if pg == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientCAs == nil {
		return nil, errors.New("Jarvis reboot requires a normal PostgreSQL SPA gateway and device mutual TLS")
	}
	rpc := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs})),
		grpc.MaxRecvMsgSize(16<<10))
	carrier := &jarvisRecoveryCarrier{srv: srv, pg: pg}
	v1.RegisterDeviceServiceServer(rpc, carrier)
	v1.RegisterCommandServiceServer(rpc, carrier)
	srv.jarvisRebootEnabled = true
	return rpc, nil
}

type jarvisRecoveryCarrier struct {
	v1.UnimplementedDeviceServiceServer
	v1.UnimplementedCommandServiceServer
	srv *Server
	pg  *store.PGStore
}

func jarvisDeviceCredential(ctx context.Context, id string) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "TLS recovery endpoint required")
	}
	secure, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || !secure.State.HandshakeComplete || len(secure.State.VerifiedChains) == 0 {
		return "", status.Error(codes.Unauthenticated, "device mutual TLS required")
	}
	identity := secure.State.VerifiedChains[0][0].URIs
	if len(identity) != 1 || identity[0].String() != "urn:deviceops:jarvis-device:"+id {
		return "", status.Error(codes.PermissionDenied, "device certificate does not match the recovery target")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	ids, tokens, versions := md.Get("x-device-id"), md.Get("x-device-token"), md.Get(jarvisRebootStreamHeader)
	if !validManagementDeviceID(id) || device.IsTaskLabDevice(id) || len(ids) != 1 || ids[0] != id ||
		len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > 64 ||
		len(versions) != 1 || versions[0] != jarvisRebootStreamVersion {
		return "", status.Error(codes.Unauthenticated, "active device enrollment and recovery protocol required")
	}
	return tokens[0], nil
}

func (a *jarvisRecoveryCarrier) CommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	ctx := stream.Context()
	if req.OtaVersion != nil || req.TerminalFilePullVersion != nil || req.TerminalConfigVersion != nil ||
		terminalFileUnknownFields(req.ProtoReflect()) {
		return status.Error(codes.PermissionDenied, "invalid recovery protocol")
	}
	id := req.GetDeviceId()
	token, err := jarvisDeviceCredential(ctx, id)
	if err != nil {
		return err
	}
	generation := uuid.NewString()
	leased, err := a.pg.OpenJarvisRebootStream(ctx, id, token, generation)
	if err != nil {
		return jarvisRPCError(err)
	}
	if leased {
		defer func(leaseGeneration string) {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			// The generation match prevents an old stream from removing a takeover lease.
			_ = a.pg.ReleaseJarvisRebootStream(cleanup, id, leaseGeneration)
		}(generation)
	} else {
		generation = ""
	}
	if err = stream.SendHeader(metadata.Pairs(jarvisRebootStreamHeader, jarvisRebootStreamVersion)); err != nil {
		return err
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		reserved, err := a.reserve(ctx, id, token, generation)
		if err != nil {
			return jarvisRPCError(err)
		}
		if reserved != nil {
			// Once reserved, a transport interruption stays EFFECT_UNKNOWN.
			// The command ID won't reappear in the stream.
			if err = ctx.Err(); err != nil {
				return err
			}
			sentAt := time.Now()
			seconds := int64(reserved.ExpiresAt.Sub(sentAt) / time.Second)
			if seconds > 30 {
				seconds = 30
			}
			if seconds > 0 {
				err = stream.Send(&v1.Command{CommandId: reserved.CommandID, DeviceId: id, CommandType: device.CommandTypeReboot,
					PayloadJson: store.JarvisRebootPayload, IssuedAt: sentAt.UnixMilli(), TimeoutSeconds: seconds})
				if err != nil {
					return err
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			current, err := a.pg.RenewJarvisRebootStream(ctx, id, token, generation)
			if err != nil {
				return jarvisRPCError(err)
			}
			if !current {
				// A superseded stream keeps its native Recovery behavior. The
				// empty generation permanently disables Draft claims for it.
				generation = ""
			}
		}
	}
}

func (a *jarvisRecoveryCarrier) reserve(ctx context.Context, id, token, generation string) (*store.JarvisReboot, error) {
	return a.pg.ClaimJarvisReboot(ctx, id, token, generation, store.JarvisDraftHandoffOptions{Preflight: draftOrdinaryPreflight})
}

func (a *jarvisRecoveryCarrier) ReportCommandResult(ctx context.Context, req *v1.CommandResult) (*v1.CommandResultResponse, error) {
	if req.GetOta() != nil || terminalFileUnknownFields(req.ProtoReflect()) {
		return nil, status.Error(codes.PermissionDenied, otaCarrierRequired)
	}
	if req.GetTerminalConfig() != nil {
		return nil, status.Error(codes.PermissionDenied, terminalConfigCarrierRequired)
	}
	if req.GetTerminalFile() != nil {
		return nil, status.Error(codes.PermissionDenied, terminalFileCarrierRequired)
	}
	token, err := jarvisDeviceCredential(ctx, req.GetDeviceId())
	if err != nil {
		return nil, err
	}
	if !jarvisUUID(req.GetCommandId()) {
		return nil, status.Error(codes.InvalidArgument, "valid recovery command ID required")
	}
	if err = a.pg.RecordJarvisRebootReceipt(ctx, req.GetDeviceId(), token, req.GetCommandId(), req.GetStatus()); err != nil {
		return nil, jarvisRPCError(err)
	}
	return &v1.CommandResultResponse{Accepted: true, Message: "ok"}, nil
}

func jarvisRPCError(err error) error {
	switch {
	case errors.Is(err, store.ErrStrictEnrollmentInactive):
		return status.Error(codes.Unauthenticated, "active device enrollment required")
	case errors.Is(err, sql.ErrNoRows):
		return status.Error(codes.PermissionDenied, "recovery command does not belong to this enrollment")
	case errors.Is(err, store.ErrJarvisConflict):
		return status.Error(codes.FailedPrecondition, "recovery command already settled or unavailable")
	case errors.Is(err, store.ErrJarvisInput):
		return status.Error(codes.InvalidArgument, "invalid recovery receipt")
	default:
		return status.Error(codes.Unavailable, "recovery store is unavailable")
	}
}

func (a businessJarvis) dispatchReboot(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.server.operationBrowserActor(w, r)
	if !ok {
		return
	}
	if !a.server.jarvisRebootEnabled {
		writeError(w, http.StatusServiceUnavailable, "DISPATCH_DISABLED", "TLS recovery transport is disabled")
		return
	}
	id := jarvisID(w, r)
	if id == "" {
		return
	}
	var body struct {
		SHA string `json:"proposal_sha256"`
	}
	if !readOperationJSON(w, r, &body) {
		return
	}
	input, err := json.Marshal(body)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	key, ok := operationIdempotencyKey(w, r, true)
	if !ok {
		return
	}
	operation := store.OperationInput{Verb: store.OperationRebootRecovery, ObjectID: id, Input: input}
	preview, err := a.pg.PreviewOperation(r.Context(), actor, operation)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	receipt, err := a.pg.SubmitOperation(r.Context(), actor, preview.Proof.Input, preview.Proof, key)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	if receipt.State != "queued" {
		writeOperationReceipt(w, receipt)
		return
	}
	// Keep the 4C Recovery detail response shape for jobs that actually
	// queued. Pending review still returns only the operation receipt.
	attempt, err := a.pg.GetJarvisReboot(r.Context(), id)
	if err != nil {
		writeOperationError(w, err)
		return
	}
	// The POST response is the enqueue receipt even if a device claims
	// immediately. Current execution details remain on the GET endpoint.
	attempt.State = "QUEUED"
	attempt.ReservedAt, attempt.ReceiptAt, attempt.HealthAt = nil, nil, nil
	attempt.ReceiptStatus, attempt.HealthActor, attempt.HealthKeyID = "", "", ""
	w.Header().Set("Location", operationRequestPath+"/"+receipt.ID)
	writeJSON(w, http.StatusAccepted, struct {
		store.JarvisReboot
		RequestID string `json:"request_id"`
	}{attempt, receipt.ID})
}

func (a businessJarvis) rebootExecution(w http.ResponseWriter, r *http.Request) {
	job, ok := a.recoveryFor(w, r)
	if !ok {
		return
	}
	attempt, err := a.pg.GetJarvisReboot(r.Context(), job.ID)
	jarvisReply(w, http.StatusOK, attempt, err)
}

func (a businessJarvis) verifyRebootHealth(w http.ResponseWriter, r *http.Request) {
	id := jarvisID(w, r)
	if id == "" {
		return
	}
	var body jarvisSigningBody
	if !jarvisDecode(w, r, &body) {
		return
	}
	attempt, err := a.pg.VerifyHumanJarvisRebootHealth(r.Context(), id, body.Original, body.Signature,
		UserFromContext(r).ID, credentialDigest(r))
	if errors.Is(err, store.ErrJarvisAgentForbidden) {
		err = sql.ErrNoRows
	}
	jarvisReply(w, http.StatusOK, attempt, err)
}
