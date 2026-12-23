package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type setupHandoffView struct {
	store.SetupHandoff
	GRPCAddress   string `json:"grpc_address"`
	TLSServerName string `json:"tls_server_name"`
	CAPEM         string `json:"ca_pem,omitempty"`
	UseTLS        bool   `json:"use_tls"`
	ArtifactURL   string `json:"artifact_url"`
	ReportURL     string `json:"report_url"`
}

func (s *setupHTTP) handoffView(handoff store.SetupHandoff) setupHandoffView {
	return setupHandoffView{SetupHandoff: handoff, GRPCAddress: s.config.GRPCAddress,
		TLSServerName: s.config.GRPCServerName, CAPEM: s.config.GRPCCAPEM, UseTLS: true,
		ArtifactURL: s.config.Origin + "/setup/api/artifact",
		ReportURL:   s.config.Origin + "/setup/api/report/" + handoff.SessionID,
	}
}

func (s *setupHTTP) publicAction(w http.ResponseWriter, r *http.Request) {
	const api = "/setup/api/"
	tail, ok := strings.CutPrefix(r.URL.Path, api)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(tail, "/")
	action := parts[0]
	method := http.MethodPost
	var id string
	var queryFields []string
	switch {
	case tail == "redeem", tail == "handoff", tail == "artifact", tail == "android/pair":
	case len(parts) == 2 && action == "status" && setupUUID(parts[1]):
		id, method, queryFields = parts[1], http.MethodGet, []string{"after"}
	case len(parts) == 2 && action == "report" && setupUUID(parts[1]):
		id = parts[1]
	default:
		http.NotFound(w, r)
		return
	}
	if !setupMethod(w, r, method) {
		return
	}
	query, queryOK := setupQuery(r, queryFields...)
	if !queryOK || !sameDashboardFetchSite(r) ||
		(tail == "redeem" || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		setupError(w, store.ErrSetupUnavailable, true)
		return
	}
	if (tail == "redeem" || tail == "android/pair") && !s.attempt.allow(time.Now()) {
		setupError(w, &store.SetupLimitError{RetryAfter: time.Second}, true)
		return
	}
	switch tail {
	case "redeem":
		s.redeem(w, r)
	case "android/pair":
		s.androidPair(w, r)
	case "handoff":
		id, token, ok := setupClaim(w, r, false)
		if !ok {
			return
		}
		handoff, err := s.store.Handoff(r.Context(), id, token)
		if err == nil {
			w.Header().Set("Content-Disposition", `attachment; filename="deviceops-setup.json"`)
		}
		setupResponse(w, http.StatusOK, s.handoffView(handoff), err, true)
	case "artifact":
		s.artifact(w, r)
	default:
		token := setupBearer(r)
		if token == "" {
			setupError(w, store.ErrSetupUnavailable, true)
			return
		}
		if action == "status" {
			after, valid := setupAfter(query)
			if !valid {
				setupError(w, store.ErrSetupUnavailable, true)
				return
			}
			row, err := s.store.Status(r.Context(), id, token, after)
			setupResponse(w, http.StatusOK, map[string]any{
				"session": setupSessionProjection(row, false), "events": setupEventProjection(row.Events),
			}, err, true)
			return
		}
		var report store.SetupReport
		if !setupJSON(w, r, &report) {
			return
		}
		row, err := s.store.Report(r.Context(), id, token, report)
		setupResponse(w, http.StatusOK, setupSessionProjection(row, false), err, true)
	}
}

func (s *setupHTTP) redeem(w http.ResponseWriter, r *http.Request) {
	var in store.SetupRedeem
	if len(r.Header.Values("Authorization")) != 0 {
		setupError(w, store.ErrSetupUnavailable, true)
		return
	}
	if !setupJSON(w, r, &in) {
		return
	}
	ip, valid := s.peerIP(r)
	if !valid {
		setupError(w, errors.New("setup peer IP unavailable"), true)
		return
	}
	in.PeerIP = ip
	row, err := s.store.Redeem(r.Context(), in)
	if errors.Is(err, store.ErrSetupProcessed) {
		writeJSON(w, http.StatusOK, map[string]bool{"processed": true})
		return
	}
	setupResponse(w, http.StatusCreated, struct {
		setupSessionView
		ReadToken     string `json:"read_token,omitempty"`
		HandoffToken  string `json:"handoff_token,omitempty"`
		ArtifactToken string `json:"artifact_token,omitempty"`
		PairingTicket string `json:"pairing_ticket,omitempty"`
	}{
		setupSessionView: setupSessionView{
			SessionID: row.SessionID, Platform: row.Platform, Stage: row.Stage, Version: row.Version,
			UpdatedAt: row.UpdatedAt, ExpiresAt: row.ExpiresAt,
			Kit: setupKitProjection(row.Kit),
		},
		ReadToken: row.ReadToken, HandoffToken: row.HandoffToken,
		ArtifactToken: row.APKToken, PairingTicket: row.PairingTicket,
	}, err, true)
}

func setupClaim(w http.ResponseWriter, r *http.Request, allowForm bool) (string, string, bool) {
	var claim struct {
		SessionID string `json:"install_session_id"`
	}
	token := setupBearer(r)
	if allowForm && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" &&
		len(r.Header.Values("Content-Type")) == 1 && len(r.Header.Values("Authorization")) == 0 && sameOriginDashboardWrite(r) {
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(time.Now().Add(5*time.Second)) == nil {
			defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		q, parseErr := url.ParseQuery(string(body))
		if err == nil && parseErr == nil && len(q) == 2 && len(q["install_session_id"]) == 1 && len(q["token"]) == 1 {
			claim.SessionID, token = q.Get("install_session_id"), q.Get("token")
		}
	} else if token != "" {
		if !setupJSON(w, r, &claim) {
			return "", "", false
		}
	}
	if !setupUUID(claim.SessionID) || !setupValidToken(token) {
		setupError(w, store.ErrSetupUnavailable, true)
		return "", "", false
	}
	return claim.SessionID, token, true
}

func (s *setupHTTP) artifact(w http.ResponseWriter, r *http.Request) {
	id, token, ok := setupClaim(w, r, true)
	if !ok {
		return
	}
	kit, err := s.store.ClaimArtifact(r.Context(), id, token)
	if err != nil {
		setupError(w, err, true)
		return
	}
	success := false
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 4*time.Second)
		defer cancel()
		_ = s.store.RecordArtifactTransfer(ctx, id, success)
	}()
	file, err := openVerifiedSetupArtifact(r.Context(), s.config.ArtifactRoot, kit)
	if err != nil {
		setupError(w, err, true)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(time.Now().Add(2*time.Minute)) == nil {
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(kit.Size, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(kit.Name)}))
	w.Header().Set("Accept-Ranges", "none")
	n, err := io.Copy(w, file)
	success = err == nil && n == kit.Size && r.Context().Err() == nil
}

func openVerifiedSetupArtifact(ctx context.Context, storage string, kit store.SetupArtifact) (*os.File, error) {
	if kit.Size <= 0 || kit.Size > 100<<20 || !setupValidSHA(kit.SHA256) {
		return nil, store.ErrSetupUnavailable
	}
	relative, err := filepath.Rel(storage, kit.StoragePath)
	if err != nil || !filepath.IsLocal(relative) || relative != filepath.Base(relative) ||
		!strings.HasPrefix(relative, kit.FileID+".") || !setupUUID(kit.FileID) {
		return nil, store.ErrSetupUnavailable
	}
	root, err := os.OpenRoot(storage)
	if err != nil {
		return nil, store.ErrSetupUnavailable
	}
	defer root.Close()
	info, err := root.Lstat(relative)
	if err != nil || !info.Mode().IsRegular() {
		return nil, store.ErrSetupUnavailable
	}
	in, err := root.Open(relative)
	if err != nil {
		return nil, store.ErrSetupUnavailable
	}
	defer in.Close()
	actual, err := in.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Size() != kit.Size {
		return nil, store.ErrSetupUnavailable
	}
	out, err := os.CreateTemp("", "deviceops-setup-transfer-*")
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			_ = out.Close()
			_ = os.Remove(out.Name())
		}
	}()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(setupContextReader{ctx, in}, kit.Size+1))
	if err != nil || n != kit.Size || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum.Sum(nil))), []byte(kit.SHA256)) != 1 {
		return nil, store.ErrSetupUnavailable
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	good = true
	return out, nil
}

type setupContextReader struct {
	ctx context.Context
	io.Reader
}

func (r setupContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
