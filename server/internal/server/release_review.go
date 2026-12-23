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

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
)

const releaseReviewPrefix = "/api/v1/ops/release-review"

type releaseReviewReader interface {
	Read(context.Context, releasereview.Query, func(any, time.Time) error) error
}

func isReleaseReviewPath(raw string) bool {
	p := path.Clean(raw)
	return p == releaseReviewPrefix || strings.HasPrefix(p, releaseReviewPrefix+"/")
}

func (srv *Server) EnableLabReleaseReview(views releaseReviewReader) {
	srv.releaseReview = nil
	if views != nil {
		srv.releaseReview = views
	}
}

func (srv *Server) releaseReviewEnabled() bool {
	return srv.recovery != nil && srv.recoveryPreview && srv.releaseReview != nil
}

func (srv *Server) registerReleaseReview(mux *http.ServeMux) {
	if !srv.releaseReviewEnabled() {
		return
	}
	for _, route := range []struct {
		suffix, kind string
		original     bool
	}{
		{"/catalog", "index", false},
		{"/catalog/{id}", "catalog", false},
		{"/catalog/{id}/original", "catalog", true},
		{"/plans/{id}", "plan", false},
		{"/plans/{id}/original", "plan", true},
	} {
		mux.HandleFunc("GET "+releaseReviewPrefix+route.suffix, func(w http.ResponseWriter, r *http.Request) {
			srv.handleReleaseReview(w, r, route.kind, route.original)
		})
	}
}

func (srv *Server) handleReleaseReview(w http.ResponseWriter, r *http.Request, kind string, original bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	p := principalFromRequest(r)
	if !srv.releaseReviewEnabled() || r.Method != http.MethodGet || r.URL.RawPath != "" ||
		!p.human || p.share || !p.hasScope() || bearerToken(r) != "" {
		http.NotFound(w, r)
		return
	}
	q := releasereview.Query{Credential: credentialDigest(r), Kind: kind, Original: original}
	if kind == "index" {
		if r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
	} else {
		args, err := url.ParseQuery(r.URL.RawQuery)
		rev, revErr := strconv.ParseInt(args.Get("revision"), 10, 64)
		q.Reference = releasereview.Reference{ID: r.PathValue("id"), Revision: rev, SHA: args.Get("sha256")}
		if err != nil || revErr != nil || rev <= 0 || len(args) != 2 || len(args["revision"]) != 1 || len(args["sha256"]) != 1 ||
			strconv.FormatInt(rev, 10) != args.Get("revision") || !releasereview.ValidID(q.ID) || !releasereview.ValidSHA(q.SHA) {
			http.NotFound(w, r)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	started := false
	err := srv.releaseReview.Read(ctx, q, func(v any, expiry time.Time) error {
		body, ok := v.([]byte)
		mime := "text/plain; charset=utf-8"
		if !ok {
			var err error
			body, err = json.Marshal(v)
			if err != nil {
				return err
			}
			mime = "application/json; charset=utf-8"
		}
		if len(body) > 1<<20 {
			return errors.New("release review response too large")
		}
		deadline := time.Now().Add(750 * time.Millisecond)
		if expiry.Before(deadline) {
			deadline = expiry
		}
		if limit, _ := ctx.Deadline(); limit.Before(deadline) {
			deadline = limit
		}
		if !deadline.After(time.Now()) || ctx.Err() != nil {
			return releasereview.ErrHidden
		}
		c := http.NewResponseController(w)
		if err := c.SetWriteDeadline(deadline); err != nil {
			return err
		}
		defer c.SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", mime)
		started = true
		if _, err := w.Write(body); err != nil {
			return err
		}
		return c.Flush()
	})
	if err == nil || started {
		return
	}
	if errors.Is(err, releasereview.ErrHidden) {
		http.NotFound(w, r)
		return
	}
	writeError(w, http.StatusServiceUnavailable, "REVIEW_AUTHORITY_UNAVAILABLE", "发布评审权威暂不可用")
}
