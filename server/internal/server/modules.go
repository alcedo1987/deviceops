package server

import (
	"github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/features"
	"net/http"
)

type module struct {
	name     string
	enabled  bool
	register func(*http.ServeMux)
}

func (srv *Server) modules() []module {
	return []module{
		{"recovery", features.Full && srv.recovery != nil, srv.registerRecovery},
		{"release-review", features.Full && srv.releaseReviewEnabled(), srv.registerReleaseReview},
		{"shadow-oncall", features.Full && srv.shadowOncall != nil && shadowoncall.FlagOn(), srv.registerShadowOncall},
		{"multi-entry", features.Full && (srv.multiEntryEnabled() || srv.businessJarvis().pg != nil), srv.registerMultiEntry},
		{"jarvis-agent", features.Full && srv.jarvisAgentEnabled.Load(), srv.registerJarvisAgent},
		{"remote-desktop", features.Full, srv.registerRemoteDesktop},
	}
}
func (srv *Server) registerModules(mux *http.ServeMux) {
	for _, m := range srv.modules() {
		if m.enabled {
			m.register(mux)
		} else if m.name == "recovery" {
			mux.HandleFunc("GET /dashboard/recovery", http.NotFound)
		}
	}
	mux.HandleFunc("GET /dashboard/recovery/", http.NotFound)
}
func (srv *Server) registerRecovery(mux *http.ServeMux) {
	mux.HandleFunc("GET "+intelligenceSummaryPath, srv.handleIntelligenceSummary)
	mux.HandleFunc("GET "+intelligenceTimelinePath, srv.handleIntelligenceTimeline)
	mux.HandleFunc("GET /api/v1/ops/recovery/{event_id}/proposal", srv.handleRecoveryOriginal)
	mux.HandleFunc("GET /dashboard/recovery", srv.dashboardEntry(srv.handleRecoveryDashboard))
	mux.HandleFunc("GET /api/v1/ops/recovery", srv.handleRecoveryList)
	mux.HandleFunc("GET /api/v1/ops/recovery/{event_id}", srv.handleRecoveryDetail)
	mux.HandleFunc("POST "+recoveryApprovalPath, srv.handleRecoveryApproval)
	if srv.cases != nil {
		mux.HandleFunc("GET "+browserCasesPrefix+"{event_id}/cases", srv.handleRecoveryCases)
		mux.HandleFunc("GET "+intelligenceCasesPrefix+"{event_id}/cases", srv.handleRecoveryCases)
	}
}

// Remote sessions keep their original per-operation authorization and handoff checks.
func (srv *Server) registerRemoteDesktop(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/remote-desktop/sessions", srv.handleRemoteDesktopInitiate)
	mux.HandleFunc("POST /api/v1/remote-desktop/sessions/{session_id}/confirm", srv.handleRemoteDesktopConfirm)
	mux.HandleFunc("POST /api/v1/remote-desktop/sessions/{session_id}/end", srv.handleRemoteDesktopEnd)
	mux.HandleFunc("POST /api/v1/remote-desktop/sessions/{session_id}/extend", srv.handleRemoteDesktopExtend)
	// cookie 交接 / 连接校验在 /remote-desktop/ 下（非 /api，nonce/cookie 自校验，不强制 Bearer）。
	mux.HandleFunc("GET /remote-desktop/connect", srv.handleRemoteDesktopConnect)
	mux.HandleFunc("GET /remote-desktop/sessions/{session_id}/bridge", srv.handleRemoteDesktopBridge)
	mux.HandleFunc("GET /remote-desktop/sessions/{session_id}/connection", srv.handleRemoteDesktopConnection)
}
