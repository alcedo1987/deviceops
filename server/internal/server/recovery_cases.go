package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/contracts/scopedcases"
)

const browserCasesPrefix = "/api/v1/ops/recovery/"
const intelligenceCasesPrefix = "/api/v1/ops/intelligence/recovery/"

func casePath(p string) bool {
	return (strings.HasPrefix(p, browserCasesPrefix) || strings.HasPrefix(p, intelligenceCasesPrefix)) &&
		(strings.HasSuffix(p, "/cases") || strings.Contains(p, "/cases/"))
}
func eventCasePath(p, prefix string) bool {
	part, ok := strings.CutPrefix(p, prefix)
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(part, "/cases")
	return ok && labrecovery.ValidEvent(id)
}

type recoveryCaseReader interface {
	ReadEvent(context.Context, scopedcases.Reading, func(scopedcases.View, time.Time) error) error
}

func (srv *Server) EnableLabScopedCases(c recoveryCaseReader) {
	if c == nil {
		srv.cases = nil
		return
	}
	srv.cases = c
}

func (srv *Server) handleRecoveryCases(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if srv.cases == nil || r.Method != http.MethodGet || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	intelligence := eventCasePath(r.URL.Path, intelligenceCasesPrefix)
	purpose := scopedcases.Browser
	p := principalFromRequest(r)
	if intelligence {
		purpose = scopedcases.Service
		if _, ok := srv.intelligenceTarget(w, r); !ok {
			return
		}
	} else {
		if !p.human || p.share || bearerToken(r) != "" || !p.hasScope() {
			writeError(w, http.StatusForbidden, "CASE_SCOPE", "案例不可用")
			return
		}
		if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) != 0 && (len(sites) != 1 || sites[0] != "same-origin") {
			writeError(w, http.StatusForbidden, "CASE_ORIGIN", "案例读取需要同源")
			return
		}
		if len(r.Header.Values("Origin")) != 0 && !sameOriginDashboardWrite(r) {
			writeError(w, http.StatusForbidden, "CASE_ORIGIN", "案例读取需要同源")
			return
		}
	}
	args, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(args) != 1 || len(args["version"]) != 1 || !labrecovery.ValidDigest(args.Get("version")) {
		writeError(w, http.StatusBadRequest, "BAD_CASE_VERSION", "请指定当前事件版本")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	started := false
	err = srv.cases.ReadEvent(ctx, scopedcases.Reading{Credential: credentialDigest(r), Purpose: purpose,
		EventID: r.PathValue("event_id"), Version: args.Get("version")}, func(view scopedcases.View, deadline time.Time) error {
		var payload any = view
		if intelligence {
			type brief struct {
				Rank     int    `json:"rank"`
				Status   string `json:"status"`
				Evidence string `json:"evidence"`
			}
			cards := make([]brief, 0, len(view.Cards))
			for _, c := range view.Cards {
				cards = append(cards, brief{c.Rank, c.Status, c.Evidence})
			}
			payload = struct {
				EventID string  `json:"eventId"`
				Version string  `json:"version"`
				Cards   []brief `json:"cards"`
			}{view.EventID, view.Version, cards}
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if len(body) > 16384 {
			return errors.New("case view exceeds its response bound")
		}
		deadline = deadline.Add(-5 * time.Millisecond)
		if limit := time.Now().Add(750 * time.Millisecond); limit.Before(deadline) {
			deadline = limit
		}
		if limit, _ := ctx.Deadline(); limit.Before(deadline) {
			deadline = limit
		}
		if !deadline.After(time.Now()) || ctx.Err() != nil {
			return context.DeadlineExceeded
		}
		controller := http.NewResponseController(w)
		if err = controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
		defer controller.SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		started = true
		if _, err = w.Write(body); err != nil {
			return err
		}
		// Return only after handing bytes to the HTTP transport, while the
		// read gate is still held. Already-sent bytes cannot be recalled.
		return controller.Flush()
	})
	if err == nil || started {
		return
	}
	switch {
	case errors.Is(err, scopedcases.ErrVersion):
		writeError(w, http.StatusConflict, "CASE_VERSION_CHANGED", "引用已失效")
	case errors.Is(err, scopedcases.ErrMissing), errors.Is(err, scopedcases.ErrDenied):
		writeError(w, http.StatusNotFound, "CASE_NOT_VISIBLE", "案例不可用")
	default:
		writeError(w, http.StatusServiceUnavailable, "CASE_AUTHORITY_UNAVAILABLE", "案例权威暂不可用")
	}
}
