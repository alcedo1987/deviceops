package server

import (
	"bytes"
	"context"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

const (
	recoveryPreviewPath           = "/dashboard/recovery-preview"
	recoveryPreviewOriginalHeader = "X-DeviceOps-Proposal-Original"
)

// EnableLabRecoveryPreview opts in to the recovery console preview before routing.
func (srv *Server) EnableLabRecoveryPreview() { srv.recoveryPreview = true }

func isRecoveryPreviewPath(raw string) bool {
	clean := path.Clean(raw)
	return clean == recoveryPreviewPath || strings.HasPrefix(clean, recoveryPreviewPath+"/")
}

func (srv *Server) recoveryPreviewEnabled() bool {
	return srv.recoveryPreview && srv.recovery != nil
}

func oneOfConsoleTabs(tab string, allowed ...string) bool {
	return slices.Contains(allowed, tab)
}

// The document handler validates URL syntax before checking the capabilities.
func isDashboardShellResource(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch r.URL.Path {
	case boardRequest:
		return r.URL.RawPath == ""
	case recoveryPreviewPath:
		return true
	case recoveryPreviewPath + "/app.js", recoveryPreviewPath + "/app.css":
		return r.URL.RawPath == "" && r.URL.RawQuery == ""
	default:
		return false
	}
}

func recoveryPreviewBrowserSession(r *http.Request) bool {
	p := principalFromRequest(r)
	return p.human && !p.share && bearerToken(r) == ""
}

func (srv *Server) accountSecurityEnabled(r *http.Request) bool {
	if !srv.unifiedDashboard || !recoveryPreviewBrowserSession(r) || len(r.Header.Values("Authorization")) != 0 {
		return false
	}
	c, err := r.Cookie(dashboardAuthCookieName)
	return err == nil && c.Value != "" && credentialDigest(r) == hashDashboardAuthToken(c.Value)
}

type recoveryPreviewModules struct {
	reports          []string
	releaseReview    bool
	shadowOncall     bool
	multiEntry       bool
	management       bool
	recovery         bool
	administration   bool
	global           bool
	admin            bool
	businessJarvis   bool
	agentChat        bool
	agentChatWrite   bool
	aiSettings       bool
	profileOnly      bool
	accountSecurity  bool
	terminalPolicy   bool
	terminalFilePull bool
	terminalConfig   bool
	ota              bool
	setup            bool
	standalone       bool
}

func (m recoveryPreviewModules) allowsLegacyView(view string) bool {
	switch view {
	case "canary", "catalog":
		return m.releaseReview
	case "shadow":
		return m.shadowOncall
	case "tasks", "devices":
		return m.management
	default:
		return false
	}
}

// The menu discloses booleans only. The module readers retain authority over
// sessions and scopes. The page is already inside the auth scope read lock.
func (srv *Server) recoveryPreviewModulesFor(r *http.Request, view store.RBACAuthorityView, multiEntryVisible bool) recoveryPreviewModules {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	has := func(action string) bool { return slices.Contains(view.Capabilities, action) }
	profileOnly := !slices.ContainsFunc(view.Capabilities, func(action string) bool {
		return !strings.HasPrefix(action, "account.")
	})
	if _, pg := srv.store.(*store.PGStore); !pg && profileOnly && srv.unifiedDashboard {
		return recoveryPreviewModules{administration: true, profileOnly: true, accountSecurity: srv.accountSecurityEnabled(r)}
	}
	_, hasTerminalPolicy := srv.store.(store.TerminalPolicyStore)
	// This marker represents the formal PG Agent module for both views.
	// The chat and statistics grants are checked independently by each route.
	agentAvailable := srv.jarvisAgentStore() != nil
	m := recoveryPreviewModules{
		reports:          srv.visibleReports(r, view),
		multiEntry:       multiEntryVisible,
		management:       srv.consoleEnabled(),
		recovery:         srv.recovery != nil,
		administration:   srv.unifiedDashboard,
		profileOnly:      profileOnly,
		global:           srv.unifiedDashboard && view.Scopes["device.read"].Global,
		admin:            srv.unifiedDashboard && view.Scopes["role.manage"].Global && view.Scopes["membership.manage"].Global,
		businessJarvis:   srv.businessJarvis().pg != nil,
		accountSecurity:  srv.accountSecurityEnabled(r),
		terminalPolicy:   hasTerminalPolicy && srv.accountSecurityEnabled(r),
		terminalFilePull: srv.terminalFiles != nil && srv.accountSecurityEnabled(r),
		terminalConfig:   srv.terminalConfig != nil && srv.unifiedDashboard,
		ota:              srv.ota != nil && srv.ota.read,
		setup:            srv.setup != nil && srv.accountSecurityEnabled(r),
		agentChat:        agentAvailable,
		agentChatWrite:   agentAvailable && has("agent.thread.write"),
		aiSettings:       srv.jarvisLLMManager() != nil && srv.unifiedDashboard && view.Scopes["role.manage"].Global && view.Scopes["membership.manage"].Global,
	}
	credential := credentialDigest(r)
	if srv.releaseReviewEnabled() {
		visible := false
		err := srv.releaseReview.Read(ctx, releasereview.Query{Credential: credential, Kind: "index"}, func(_ any, until time.Time) error {
			visible = time.Now().Before(until)
			return nil
		})
		m.releaseReview = err == nil && visible && ctx.Err() == nil
	}
	if srv.shadowOncall != nil && shadowoncall.FlagOn() {
		visible := false
		err := srv.shadowOncall.ReadUnderScope(ctx, shadowoncall.Query{Credential: credential}, func(_ any, until time.Time) error {
			visible = time.Now().Before(until)
			return nil
		})
		m.shadowOncall = err == nil && visible && ctx.Err() == nil
	}
	return m
}

func (m recoveryPreviewModules) page(body []byte) []byte {
	var meta strings.Builder
	for _, module := range []struct {
		name    string
		visible bool
	}{
		{"deviceops-release-review", m.releaseReview},
		{"deviceops-shadow-oncall", m.shadowOncall},
		{"deviceops-multi-entry", m.multiEntry},
		{"deviceops-management", m.management},
		{"deviceops-recovery", m.recovery},
		{"deviceops-unified", m.administration},
		{"deviceops-global", m.global},
		{"deviceops-admin", m.admin},
		{"deviceops-jarvis-business", m.businessJarvis},
		{"deviceops-agent-chat", m.agentChat},
		{"deviceops-agent-chat-write", m.agentChatWrite},
		{"deviceops-ai-settings", m.aiSettings},
		{"deviceops-profile-only", m.profileOnly},
		{"deviceops-account-security", m.accountSecurity},
		{"deviceops-terminal-policy", m.terminalPolicy},
		{"deviceops-terminal-file-pull", m.terminalFilePull},
		{"deviceops-terminal-config", m.terminalConfig},
		{"deviceops-ota", m.ota},
		{"deviceops-setup", m.setup},
		{"deviceops-recovery-standalone", m.standalone},
	} {
		if module.visible {
			meta.WriteString(`<meta name="` + module.name + `" content="1">`)
		}
	}
	for _, id := range m.reports {
		meta.WriteString(`<meta name="deviceops-` + id + `" content="1">`)
	}
	meta.WriteString("</head>")
	return bytes.Replace(body, []byte("</head>"), []byte(meta.String()), 1)
}

func setRecoveryPreviewHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

func (srv *Server) registerRecoveryPreview(mux *http.ServeMux) {
	mux.HandleFunc("GET "+recoveryPreviewPath+"/", http.NotFound)
	if !srv.consoleEnabled() {
		mux.HandleFunc("GET "+recoveryPreviewPath, http.NotFound)
		return
	}
	for _, asset := range []struct{ suffix, filename, mime string }{
		{"", "index.html", "text/html; charset=utf-8"},
		{"/app.js", "app.js", "text/javascript; charset=utf-8"},
		{"/app.css", "app.css", "text/css; charset=utf-8"},
	} {
		body, err := webui.ReadFile("recovery_preview/" + asset.filename)
		if err != nil {
			panic(err) // All three files are embedded explicitly in webui.
		}
		mux.HandleFunc("GET "+recoveryPreviewPath+asset.suffix, func(w http.ResponseWriter, r *http.Request) {
			setRecoveryPreviewHeaders(w)
			if r.URL.RawPath != "" {
				http.NotFound(w, r)
				return
			}
			// Compatibility IP/Basic, API-only clients and page-bound
			// share grants are not dashboard login sessions.
			if !recoveryPreviewBrowserSession(r) {
				if asset.suffix == "" {
					writeDashboardLoginRequired(w, r)
				} else {
					http.NotFound(w, r)
				}
				return
			}
			page := body
			if asset.suffix == "" {
				var ok bool
				page, ok = srv.consolePage(w, r, body)
				if !ok {
					return
				}
			}
			w.Header().Set("Content-Type", asset.mime)
			if r.Method == http.MethodGet {
				_, _ = w.Write(page)
			}
		})
	}
}

func (srv *Server) consolePage(w http.ResponseWriter, r *http.Request, body []byte) ([]byte, bool) {
	route, valid := parseConsolePageRoute(r.URL.RawQuery)
	if !valid {
		http.NotFound(w, r)
		return nil, false
	}
	view, err := srv.readConsoleAuthority(r)
	if err != nil {
		pg, live := srv.store.(*store.PGStore)
		if live && route.view == "profile" && srv.accountSecurityEnabled(r) {
			id, sessionErr := pg.ReadRBACManagementSession(r.Context(), credentialDigest(r))
			if sessionErr == nil && id == UserFromContext(r).ID {
				profile := recoveryPreviewModules{administration: true, profileOnly: true, accountSecurity: true}
				return profile.page(body), true
			}
		}
		writeRBACManagementError(w, err)
		return nil, false
	}
	modules := srv.recoveryPreviewModulesFor(r, view, srv.multiEntryPageVisible(r))
	var installed *recoveryPreviewModules
	if _, live := srv.store.(*store.PGStore); live && srv.unifiedDashboard {
		installed = &modules
	}
	if reports[route.view].ID != "" {
		installed = &modules
	}
	if !route.allowedFor(view, installed) {
		if srv.unifiedDashboard {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号无权访问该控制台入口")
		} else {
			http.NotFound(w, r)
		}
		return nil, false
	}
	if _, live := srv.store.(*store.PGStore); !live && modules.profileOnly && route.view == "" {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号无权访问该控制台入口")
		return nil, false
	}
	if route.legacyReviewLink {
		if !modules.releaseReview {
			http.NotFound(w, r)
			return nil, false
		}
		modules.standalone = true
	} else if route.standalone || !srv.unifiedDashboard && r.URL.RawQuery == "" {
		if !modules.recovery || !slices.Contains(view.Capabilities, "governance.read") {
			http.NotFound(w, r)
			return nil, false
		}
		modules.standalone = true
	} else if !srv.unifiedDashboard && !modules.allowsLegacyView(r.URL.Query().Get("view")) {
		http.NotFound(w, r)
		return nil, false
	}
	return modules.page(body), true
}
