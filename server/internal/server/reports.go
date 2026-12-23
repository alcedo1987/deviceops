package server

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// A trusted, statically linked report receives only scoped status values.
// Registration runs at program initialization, before any HTTP workers.
type DeviceReport struct {
	ID, Permission string
	Summarize      func([]string) map[string]int
}

var reports = map[string]DeviceReport{}
var reportID = regexp.MustCompile("^x-[a-z][a-z0-9-]{0,38}$")

func RegisterDeviceReport(report DeviceReport) {
	if !reportID.MatchString(report.ID) || report.Permission != report.ID+".read" || report.Summarize == nil || reports[report.ID].ID != "" || consoleViewTabs[report.ID] != nil {
		panic("invalid or duplicate device report")
	}
	reports[report.ID] = report
	consoleViewTabs[report.ID] = nil
}

func (report DeviceReport) enabled() bool {
	return report.ID != "" && slices.Contains(strings.Split(os.Getenv("DEVICEOPS_REPORTS"), ","), report.ID)
}
func (srv *Server) reportAllowed(r *http.Request, view store.RBACAuthorityView, report DeviceReport) bool {
	if !report.enabled() || !srv.accountSecurityEnabled(r) || !slices.Contains(view.Capabilities, "device.read") {
		return false
	}
	user := principalFromRequest(r).id
	if user == "" || strings.ContainsAny(user, ",=") {
		return false
	}
	grants := strings.Split(os.Getenv("DEVICEOPS_REPORT_GRANTS"), ",")
	return slices.Contains(grants, report.Permission+"="+user)
}
func (srv *Server) visibleReports(r *http.Request, view store.RBACAuthorityView) []string {
	var ids []string
	for id, report := range reports {
		if srv.reportAllowed(r, view, report) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (srv *Server) registerReports(mux *http.ServeMux) {
	for _, report := range reports {
		if report.enabled() && srv.unifiedDashboard {
			mux.HandleFunc("GET /dashboard/extensions/{extension}", srv.serveReport)
			return
		}
	}
}
func (srv *Server) serveReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	report := reports[r.PathValue("extension")]
	if !report.enabled() || r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.RawQuery != "" || !multiEntrySameOrigin(r) {
		http.NotFound(w, r)
		return
	}
	view, err := srv.readConsoleAuthority(r)
	if err != nil || !srv.reportAllowed(r, view, report) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	rows, err := srv.scopedDevices(r, device.DeviceFilters{})
	if err != nil {
		http.Error(w, "Unavailable", http.StatusServiceUnavailable)
		return
	}
	values := make([]string, len(rows))
	for i, row := range rows {
		values[i] = row.Status
	}
	writeJSON(w, http.StatusOK, report.Summarize(values))
}
