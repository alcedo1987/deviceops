package server

import (
	"net/http"
	"net/url"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type remoteDesktopAuditSession struct {
	ID          string     `json:"id"`
	Entry       string     `json:"entry"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
	EndedAt     *time.Time `json:"ended_at"`
	DurationMs  *int64     `json:"duration_ms"`
	EndReason   string     `json:"end_reason"`
}

func (srv *Server) handleManagementRemoteDesktopAudit(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "远程审计分页参数无效")
		return
	}
	for key, values := range query {
		if (key != "page" && key != "page_size") || len(values) != 1 {
			writeError(w, http.StatusBadRequest, "INVALID_TARGET", "远程审计分页参数无效")
			return
		}
	}
	page, pageSize, ok := organizationPagination(query)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "远程审计分页参数无效")
		return
	}
	rows, total, err := srv.store.ListRemoteDesktopAudit(r.Context(), r.PathValue("device_id"), page, pageSize)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "远程桌面审计暂不可用")
		return
	}
	sessions := make([]remoteDesktopAuditSession, 0, len(rows))
	for _, row := range rows {
		entry, status := row.Entry, row.Status
		if entry != "dashboard" && entry != "chat" {
			entry = "unknown"
		}
		switch status {
		case store.RemoteDesktopStatusPending, store.RemoteDesktopStatusActive, store.RemoteDesktopStatusEnded,
			store.RemoteDesktopStatusExpired, store.RemoteDesktopStatusDenied:
		default:
			status = "unknown"
		}
		sessions = append(sessions, remoteDesktopAuditSession{
			ID: row.ID, Entry: entry, Status: status, StartedAt: row.StartedAt, ConfirmedAt: row.ConfirmedAt,
			EndedAt: row.EndedAt, DurationMs: row.DurationMs, EndReason: publicRemoteDesktopEndReason(row.EndReason),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": sessions, "page": page, "page_size": pageSize, "total": total,
	})
}

func publicRemoteDesktopEndReason(reason string) string {
	switch reason {
	case "", store.RemoteDesktopReasonConfirm, store.RemoteDesktopReasonManual, store.RemoteDesktopReasonDisconnect,
		store.RemoteDesktopReasonNoClient, store.RemoteDesktopReasonExpire, store.RemoteDesktopReasonTakeover,
		store.RemoteDesktopReasonDenyViewer, store.RemoteDesktopReasonDenyScope, store.RemoteDesktopReasonDenyBusy,
		store.RemoteDesktopReasonDenyOffline, store.RemoteDesktopReasonDenyNotFound, remoteDesktopProtocolInvalidReason,
		capability.ReasonPlatformUnknown, capability.ReasonManifestTimestampMissing, capability.ReasonManifestStale,
		capability.ReasonFeatureMissing, capability.ReasonLegacyUnsupported:
		return reason
	default:
		return "unknown"
	}
}
