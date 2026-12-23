package server

import (
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

const boardMedia = "application/vnd.deviceops.board+json"
const boardRequest = "/dashboard/share-request"

func isBoardRead(r *http.Request) bool {
	return r.Header.Get("Accept") == boardMedia
}

func handleBoardRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !recoveryPreviewBrowserSession(r) || accountCookieDigest(r) == "" {
		writeDashboardLoginRequired(w, r)
		return
	}
	q := r.URL.Query()
	if _, ok := dashboardSharePages[q.Get("page")]; !ok || len(q) != 1 || len(q["page"]) != 1 {
		http.NotFound(w, r)
		return
	}
	webui.Page(w, r, http.StatusOK, "share")
}

// Stay on the original path: every refresh must acquire the same scope lease
// and pass the same grant check as the document, including after revocation.
func serveBoard(w http.ResponseWriter, r *http.Request, title, page string, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept")
	if !isBoardRead(r) {
		webui.Page(w, r, http.StatusOK, "board")
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"title": title, "page": page, "shared": isShare(r), "data": data})
}

// Device and enrollment rows also contain private transport and provisioning
// fields. Always project them explicitly, including for privileged callers.
func boardDevice(d device.Device) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "region": d.Region, "type": d.Type,
		"firmware": d.Firmware, "status": d.Status, "heartbeat_at": d.LastHeartbeat}
}
func boardDevices(devices []device.Device) []map[string]any {
	rows := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		rows = append(rows, boardDevice(d))
	}
	return rows
}
func boardEnrollments(d dashboardEnrollmentsData) map[string]any {
	rows := make([]map[string]any, 0, len(d.Records))
	for _, r := range d.Records {
		rows = append(rows, map[string]any{"device_id": r.DeviceID, "hostname": r.Hostname,
			"short_code": r.ShortCode, "platform": r.Platform, "arch": r.OSArch, "status": r.Status,
			"batch_label": r.BatchLabel, "installer_key_id": r.InstallerKeyID, "label_key": r.LabelKey, "label_value": r.LabelValue,
			"first_seen_at": r.FirstSeenAt, "updated_at": r.UpdatedAt, "can_link_device": r.CanLinkDevice})
	}
	return map[string]any{"Records": rows, "Status": d.Status, "Total": d.Total, "PendingCount": d.PendingCount,
		"ActiveCount": d.ActiveCount, "RejectedCount": d.RejectedCount, "RevokedCount": d.RevokedCount,
		"CanWrite": d.CanWrite, "RequireShortCode": d.RequireShortCode}
}
func boardTasks(d dashboardTasksData) map[string]any {
	rows := make([]map[string]any, 0, len(d.Tasks))
	for _, t := range d.Tasks {
		rows = append(rows, map[string]any{"task_id": t.TaskID, "name": t.Name, "status": t.Status,
			"succeeded_devices": t.SucceededDevices, "total_devices": t.TotalDevices,
			"failed_devices": t.FailedDevices, "needs_attended_devices": t.NeedsAttendedDevices})
	}
	return map[string]any{"Tasks": rows, "Total": d.Total, "CanWrite": d.CanWrite, "Files": d.Files, "FilesUnavailable": d.FilesUnavailable}
}

// Replace only the error document on a browser navigation. Preserve the
// original status and headers, and leave all API and fetch bodies alone.
type dashboardDocument struct {
	http.ResponseWriter
	request        *http.Request
	sent, replaced bool
}

func (d *dashboardDocument) WriteHeader(code int) {
	if d.sent {
		return
	}
	d.sent = true
	switch code {
	case http.StatusForbidden, http.StatusUnauthorized:
		d.replaced = true
		d.Header().Del("Content-Length")
		name := "denied"
		if code == http.StatusUnauthorized {
			name = "expired"
		}
		webui.Page(d.ResponseWriter, d.request, code, name)
	default:
		d.ResponseWriter.WriteHeader(code)
	}
}
func (d *dashboardDocument) Write(p []byte) (int, error) {
	if d.replaced {
		return len(p), nil
	}
	d.sent = true
	return d.ResponseWriter.Write(p)
}
