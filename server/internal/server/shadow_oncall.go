package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"
)

const shadowOncallPrefix = "/api/v1/ops/shadow-oncall"

type shadowOncallReader interface {
	Read(context.Context, shadowoncall.Query, func(any, time.Time) error) error
	ReadUnderScope(context.Context, shadowoncall.Query, func(any, time.Time) error) error
}

func isShadowOncallPath(raw string) bool {
	p := path.Clean(raw)
	return p == shadowOncallPrefix || strings.HasPrefix(p, shadowOncallPrefix+"/")
}

func (srv *Server) EnableLabShadowOncall(s shadowOncallReader) {
	srv.shadowOncall = nil
	if s != nil {
		srv.shadowOncall = s
	}
}

func (srv *Server) shadowRequestAllowed(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	return srv.recovery != nil && srv.recoveryPreview && srv.shadowOncall != nil && shadowoncall.FlagOn() &&
		r.Method == http.MethodGet && r.URL.RawPath == "" && r.URL.Path == path.Clean(r.URL.Path) &&
		(len(sites) == 0 || len(sites) == 1 && sites[0] == "same-origin") &&
		(len(r.Header.Values("Origin")) == 0 || sameOriginDashboardWrite(r))
}

func (srv *Server) registerShadowOncall(mux *http.ServeMux) {
	mux.HandleFunc(shadowOncallPrefix, srv.handleShadowOncall)
	mux.HandleFunc(shadowOncallPrefix+"/{id}", srv.handleShadowOncall)
}

func (srv *Server) handleShadowOncall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Referrer-Policy", "no-referrer")
	p := principalFromRequest(r)
	if !srv.shadowRequestAllowed(r) || !p.human || p.share || !p.hasScope() || len(r.Header.Values("Authorization")) != 0 {
		http.NotFound(w, r)
		return
	}
	q := shadowoncall.Query{Credential: credentialDigest(r), ID: r.PathValue("id")}
	if q.ID == "" {
		if r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
	} else {
		args, err := url.ParseQuery(r.URL.RawQuery)
		rev, e := strconv.Atoi(args.Get("revision"))
		q.Scope, q.Revision = args.Get("scope"), rev
		if err != nil || e != nil || strconv.Itoa(rev) != args.Get("revision") || len(args) != 2 || len(args["scope"]) != 1 || len(args["revision"]) != 1 ||
			!shadowoncall.ValidScope(q.Scope) || !shadowoncall.ValidID(q.ID) || rev < 1 {
			http.NotFound(w, r)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	started := false
	err := srv.shadowOncall.Read(ctx, q, func(data any, until time.Time) error {
		body, err := json.Marshal(data)
		if err != nil {
			return err
		}
		if len(body) > 1<<20 {
			return errors.New("shadow response over budget")
		}
		deadline := time.Now().Add(750 * time.Millisecond)
		if until.Before(deadline) {
			deadline = until
		}
		if limit, _ := ctx.Deadline(); limit.Before(deadline) {
			deadline = limit
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			return shadowoncall.ErrHidden
		}
		ctrl := http.NewResponseController(w)
		if err = ctrl.SetWriteDeadline(deadline); err != nil {
			return err
		}
		defer ctrl.SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		started = true
		if _, err = w.Write(body); err != nil {
			return err
		}
		return ctrl.Flush()
	})
	if err == nil || started {
		return
	}
	if errors.Is(err, shadowoncall.ErrHidden) {
		http.NotFound(w, r)
		return
	}
	writeError(w, http.StatusServiceUnavailable, "SHADOW_AUTHORITY_UNAVAILABLE", "影子值守暂不可用")
}
