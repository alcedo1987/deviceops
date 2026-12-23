package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const jarvisConsoleFeedbackEnv = "JARVIS_CONSOLE_FEEDBACK"

func jarvisConsoleFeedbackEnabled() bool { return os.Getenv(jarvisConsoleFeedbackEnv) == "1" }

func parseJarvisConsoleStatsWindow(raw string, force bool) (store.JarvisConsoleStatsWindow, int, error) {
	if raw == "" && !force {
		return store.JarvisConsoleStatsWeek, 0, nil
	}
	if len(raw) > 48 {
		return "", 0, store.ErrJarvisAgentInvalid
	}
	query, err := url.ParseQuery(raw)
	if err != nil || len(query["window"]) != 1 {
		return "", 0, store.ErrJarvisAgentInvalid
	}
	window := store.JarvisConsoleStatsWindow(query["window"][0])
	if window != store.JarvisConsoleStatsDay && window != store.JarvisConsoleStatsWeek {
		return "", 0, store.ErrJarvisAgentInvalid
	}
	if len(query) == 1 {
		return window, 0, nil
	}
	if len(query) != 2 || len(query["offset"]) != 1 {
		return "", 0, store.ErrJarvisAgentInvalid
	}
	rawOffset := query["offset"][0]
	offset, err := strconv.Atoi(rawOffset)
	if err != nil || strconv.Itoa(offset) != rawOffset || offset < 0 || offset > 29 {
		return "", 0, store.ErrJarvisAgentInvalid
	}
	return window, offset, nil
}

func (srv *Server) handleJarvisConsoleStats(w http.ResponseWriter, r *http.Request) {
	if accountCookieDigest(r) == "" || len(r.Header.Values("Authorization")) != 0 {
		writeJarvisAgentError(w, errJarvisAgentLogin)
		return
	}
	window, offset, err := parseJarvisConsoleStatsWindow(r.URL.RawQuery, r.URL.ForceQuery)
	if err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var operationErr error
	err = withRequestScope(ctx, srv.store, false, func(held context.Context) {
		_, actor, err := jarvisAgentBrowserIdentity(r.WithContext(held), srv.store)
		if err != nil {
			operationErr = err
			return
		}
		value, err := srv.store.(*store.PGStore).ReadJarvisConsoleStats(held, actor, window, offset)
		if err != nil {
			operationErr = err
			return
		}
		writeJSON(w, http.StatusOK, value)
	})
	if err == nil {
		err = operationErr
	}
	if errors.Is(err, store.ErrJarvisConsoleStatsUnavailable) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "UNAVAILABLE", "message": "Agent service is unavailable", "reason": "stats_budget",
		})
	} else if err != nil {
		writeJarvisAgentError(w, err)
	}
}

func (srv *Server) handleJarvisConsoleFeedback(ctx context.Context, w http.ResponseWriter, r *http.Request, route jarvisAgentRoute) {
	var in struct {
		Value string `json:"value"`
	}
	if err := decodeJarvisAgentBrowser(ctx, w, r, 128, &in); err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	if in.Value != "helpful" && in.Value != "not_helpful" {
		writeJarvisAgentError(w, store.ErrJarvisAgentInvalid)
		return
	}
	err := srv.withJarvisConsoleAccess(ctx, r, route.thread, true, func(c context.Context, a jarvisConsoleAccess) error {
		vote, err := srv.store.(*store.PGStore).PutJarvisConsoleFeedback(c, a.actor, route.thread, route.turnOrdinal, in.Value)
		if errors.Is(err, store.ErrJarvisAgentConflict) && vote.Value != "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "CONFLICT", "value": vote.Value})
			return nil
		}
		if err == nil {
			writeJSON(w, http.StatusOK, vote)
		}
		return err
	})
	if err != nil {
		writeJarvisAgentError(w, err)
	}
}
