package server

import (
	"net/http"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const dashboardOpsCookiePath = "/api/v1/ops"
const dashboardWhoamiPath = dashboardOpsCookiePath + "/auth/whoami"
const dashboardReleaseCreatePath = dashboardOpsCookiePath + "/releases"
const dashboardDevicesPath = dashboardOpsCookiePath + "/devices"
const dashboardRemoteDesktopAuditResource = "remote-desktop-audit"
const dashboardRemoteSessionsPath = dashboardOpsCookiePath + "/remote-desktop/sessions"
const dashboardGroupingDevicesPath = dashboardOpsCookiePath + "/grouping/devices"
const dashboardGroupingBatchLabelPath = dashboardOpsCookiePath + "/grouping/batch-label"

func isDashboardWhoami(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == dashboardWhoamiPath && r.URL.RawPath == ""
}

type managementRoute uint8

const (
	managementNone managementRoute = iota
	managementRead
	managementDeviceRead // Also has an existing CLI Bearer contract.
	managementMole
	managementGroupingRead
	managementGroupingWrite
	managementReleaseLifecycle
	managementAttend
	managementRemoteInitiate
	managementRemoteConfirm
)

func (route managementRoute) usesLegacyAuth() bool {
	return route == managementDeviceRead || route == managementGroupingRead || route == managementGroupingWrite
}

// The route table deliberately admits only the concrete operations exposed by
// the browser management views. Additional device APIs keep their old auth.
func dashboardManagementRoute(r *http.Request) managementRoute {
	if _, ok := r.Context().Value(moleAuthorizedRequestKey{}).(moleHTTPRequest); ok {
		return managementMole
	}
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	if r.URL.RawPath != "" {
		return managementNone
	}
	switch {
	case method == http.MethodGet && (r.URL.Path == dashboardReleaseCreatePath || r.URL.Path == dashboardReleaseCreatePath+"/draft-files"):
		return managementRead
	case method == http.MethodGet && r.URL.Path == dashboardDevicesPath:
		return managementDeviceRead
	case r.Method == http.MethodPost && r.URL.Path == dashboardGroupingBatchLabelPath:
		return managementGroupingWrite
	case r.Method == http.MethodPost && r.URL.Path == dashboardRemoteSessionsPath:
		return managementRemoteInitiate
	}
	switch {
	case strings.HasPrefix(r.URL.Path, dashboardReleaseCreatePath+"/"):
		s := strings.Split(strings.TrimPrefix(r.URL.Path, dashboardReleaseCreatePath+"/"), "/")
		if !validManagementID(s[0]) {
			return managementNone
		}
		if method == http.MethodGet && (len(s) == 1 ||
			len(s) == 3 && s[1] == "batches" && validManagementID(s[2]) ||
			len(s) == 4 && s[1] == "batches" && validManagementID(s[2]) && s[3] == "attendance") {
			return managementRead
		}
		if r.Method == http.MethodPost {
			if len(s) == 2 && (s[1] == "start" || s[1] == "pause" || s[1] == "resume") {
				return managementReleaseLifecycle
			}
			if len(s) == 4 && s[1] == "batches" && validManagementID(s[2]) &&
				(s[3] == "push" || s[3] == "complete-batch") {
				return managementReleaseLifecycle
			}
			if len(s) == 6 && s[1] == "batches" && validManagementID(s[2]) &&
				s[3] == "devices" && validManagementDeviceID(s[4]) && s[5] == "attend-install" {
				return managementAttend
			}
		}
	case strings.HasPrefix(r.URL.Path, dashboardDevicesPath+"/") && method == http.MethodGet:
		s := strings.Split(strings.TrimPrefix(r.URL.Path, dashboardDevicesPath+"/"), "/")
		if validManagementDeviceID(s[0]) {
			if len(s) == 1 {
				return managementDeviceRead
			}
			if len(s) == 2 && (s[1] == "release-batches" || s[1] == dashboardRemoteDesktopAuditResource || s[1] == terminalPolicyProjection) {
				return managementRead
			}
			if len(s) == 2 && (s[1] == "stats" || s[1] == "terminal") ||
				len(s) == 3 && s[1] == "terminal" && s[2] == "network" {
				return managementDeviceRead
			}
		}
	case strings.HasPrefix(r.URL.Path, dashboardGroupingDevicesPath+"/"):
		s := strings.Split(strings.TrimPrefix(r.URL.Path, dashboardGroupingDevicesPath+"/"), "/")
		if validManagementDeviceID(s[0]) {
			if method == http.MethodGet && len(s) == 1 {
				return managementGroupingRead
			}
			if r.Method == http.MethodPost && len(s) == 2 && s[1] == "labels" {
				return managementGroupingWrite
			}
		}
	case strings.HasPrefix(r.URL.Path, dashboardRemoteSessionsPath+"/") && r.Method == http.MethodPost:
		s := strings.Split(strings.TrimPrefix(r.URL.Path, dashboardRemoteSessionsPath+"/"), "/")
		if len(s) == 2 && validManagementID(s[0]) && s[1] == "confirm" {
			return managementRemoteConfirm
		}
	}
	return managementNone
}

func validManagementID(id string) bool {
	return len(id) <= 256 && isPlainFileID(id)
}

func validManagementDeviceID(id string) bool {
	if id == "" || id == "." || id == ".." || len(id) > 256 || !utf8.ValidString(id) {
		return false
	}
	for _, c := range id {
		if !unicode.IsLetter(c) && !unicode.IsMark(c) && !unicode.IsNumber(c) && !strings.ContainsRune("._-:", c) {
			return false
		}
	}
	return true
}

func isManagementNamespace(rawPath string) bool {
	clean := path.Clean(rawPath)
	return clean == dashboardReleaseCreatePath || strings.HasPrefix(clean, dashboardReleaseCreatePath+"/") ||
		clean == dashboardRemoteSessionsPath || strings.HasPrefix(clean, dashboardRemoteSessionsPath+"/") ||
		strings.HasPrefix(clean, dashboardDevicesPath+"/") &&
			(strings.HasSuffix(clean, "/release-batches") || strings.HasSuffix(clean, "/"+dashboardRemoteDesktopAuditResource) ||
				strings.HasSuffix(clean, "/"+terminalPolicyProjection))
}

type managementCookieKey struct{}

func hashDashboardAuthToken(raw string) string {
	// Only /login can issue a dashboard session. Renaming a share cookie
	// cannot turn its token into a dashboard session, even after a restart.
	return hashToken("dashboard-auth-v1\x00" + raw)
}

func dashboardAuthCookieUser(r *http.Request, st store.Store) *store.User {
	if st == nil {
		return nil
	}
	c, err := r.Cookie(dashboardAuthCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	lookup := st.GetUserByToken
	if pg, ok := st.(*store.PGStore); ok {
		lookup = func(hash string) (*store.User, error) { return pg.GetUserByTokenContext(r.Context(), hash) }
	}
	u, err := lookup(hashDashboardAuthToken(c.Value))
	if err != nil || u == nil || u.PrincipalKind != store.PrincipalHuman {
		return nil
	}
	return u
}

func isDashboardReleaseCreate(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == dashboardReleaseCreatePath && r.URL.RawPath == ""
}

func hasDashboardShareCookie(r *http.Request, st store.Store) bool {
	if st == nil {
		return false
	}
	c, err := r.Cookie(dashboardCookieName)
	if err != nil || !strings.HasPrefix(c.Value, dashboardShareTokenPrefix) {
		return false
	}
	u, err := st.GetUserByToken(hashDashboardShareToken(c.Value))
	return err == nil && u != nil && u.ShareScope != nil
}

// Limit browser session authentication to the write endpoints used by
// postJSON. Each of these endpoint families enforces operator/admin RBAC.
func isDashboardOpsWrite(r *http.Request) bool {
	if isRecoveryApproval(r) || isDashboardReleaseCreate(r) {
		return true
	}
	return r.Method == http.MethodPost && isDashboardAdministrationRoute(r)
}

// The catalog is a console-only namespace. Enrollment, bootstrap and
// reporting URLs are also used by existing non-console clients.
func isDashboardAdministrationNamespace(raw string) bool {
	clean := path.Clean(raw)
	return clean == strings.TrimSuffix(consoleCatalogPrefix, "/") || strings.HasPrefix(clean, consoleCatalogPrefix)
}

func isSharedDashboardAdministrationNamespace(raw string) bool {
	p, ok := strings.CutPrefix(path.Clean(raw), dashboardOpsCookiePath+"/")
	if !ok {
		return false
	}
	family, _, _ := strings.Cut(p, "/")
	switch family {
	case "enrollments", "enrollment-keys", "bootstrap-links", "reports":
		return true
	}
	return false
}

func isDashboardAdministrationRoute(r *http.Request) bool {
	p, ok := strings.CutPrefix(r.URL.Path, dashboardOpsCookiePath+"/")
	if !ok || r.URL.RawPath != "" {
		return false
	}
	if name, ok := strings.CutPrefix(p, "catalog/"); ok {
		return consoleCatalogMethod(r.Method, name)
	}
	parts := strings.Split(p, "/")
	switch r.Method {
	case http.MethodGet:
		switch p {
		case "enrollments", "enrollment-keys", "bootstrap-links", "reports/bandwidth", "reports/p2p":
			return true
		}
		return len(parts) == 3 && (parts[0] == "enrollment-keys" || parts[0] == "bootstrap-links") &&
			validManagementID(parts[1]) && parts[2] == "events"
	case http.MethodPost:
		switch p {
		case "enrollments/approve", "enrollments/reject", "enrollment-keys", "bootstrap-links", "bootstrap-links/package-upload":
			return true
		}
		if len(parts) != 3 {
			return false
		}
		switch parts[0] {
		case "enrollments":
			return validManagementDeviceID(parts[1]) && parts[2] == "revoke"
		case "enrollment-keys":
			return validManagementID(parts[1]) && (parts[2] == "rotate" || parts[2] == "revoke")
		case "bootstrap-links":
			return validManagementID(parts[1]) && parts[2] == "revoke"
		}
	}
	return false
}

func sameOriginDashboardWrite(r *http.Request) bool {
	if !sameDashboardFetchSite(r) {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || r.Host == "" {
		return false
	}
	scheme := "http://"
	if dashboardRequestSecure(r) {
		scheme = "https://"
	}
	// The TLS proxy listener validates Host before setting the secure context.
	// Public listeners never use forwarded headers to infer origin.
	return strings.EqualFold(origins[0], scheme+r.Host)
}

func sameDashboardFetchSite(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	return len(sites) == 0 || len(sites) == 1 && sites[0] == "same-origin"
}

// Claim the C-4 namespace before ServeMux normalizes a URL. The W1b
// policy projection retains its separate Cookie and scope checks.
func isTerminalFilePullNamespace(raw string) bool {
	for _, p := range []string{raw, path.Clean(raw)} {
		if p == terminalFilePullManagementPath || strings.HasPrefix(p, terminalFilePullManagementPath+"/") {
			return true
		}
		if rest, ok := strings.CutPrefix(p, dashboardDevicesPath+"/"); ok {
			for _, part := range strings.Split(rest, "/")[1:] {
				if part == terminalFileListingsResource || part == terminalFilePullsResource {
					return true
				}
			}
		}
	}
	return false
}

func terminalFileManagementOperation(r *http.Request) (terminalFileOperation, string) {
	p := r.URL.Path
	if r.URL.RawPath != "" || path.Clean(p) != p {
		return filePullNoOperation, ""
	}
	if idTail, ok := strings.CutPrefix(p, dashboardDevicesPath+"/"); ok {
		parts := strings.Split(idTail, "/")
		if len(parts) < 2 || !validManagementDeviceID(parts[0]) {
			return filePullNoOperation, ""
		}
		switch {
		case len(parts) == 2 && parts[1] == terminalFileListingsResource:
			return filePullCreateListing, "POST"
		case len(parts) == 3 && parts[1] == terminalFileListingsResource && validTerminalFileUUID(parts[2]):
			return filePullReadListing, "GET"
		case len(parts) == 2 && parts[1] == terminalFilePullsResource:
			return filePullCreate, "POST"
		}
		return filePullNoOperation, ""
	}
	if p == terminalFilePullManagementPath {
		return filePullList, "GET"
	}
	rest, ok := strings.CutPrefix(p, terminalFilePullManagementPath+"/")
	parts := strings.Split(rest, "/")
	if !ok || !validTerminalFileUUID(parts[0]) {
		return filePullNoOperation, ""
	}
	if len(parts) == 1 {
		if r.Method == http.MethodDelete {
			return filePullDelete, "GET, DELETE"
		}
		return filePullDetail, "GET, DELETE"
	}
	if len(parts) == 2 {
		switch parts[1] {
		case "audit":
			return filePullAudit, "GET"
		case "preview":
			return filePullPreview, "GET"
		case "download":
			return filePullDownload, "GET"
		}
	}
	return filePullNoOperation, ""
}

func isRBACManagementNamespace(p string) bool {
	for _, candidate := range []string{p, path.Clean(p)} {
		if candidate == rbacManagementPath || strings.HasPrefix(candidate, rbacManagementPath+"/") {
			return true
		}
	}
	return false
}

func dashboardRBACManagementRoute(r *http.Request) (rbacManagementRoute, string, bool) {
	if r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) ||
		strings.Contains(r.URL.EscapedPath(), "%") {
		return rbacManagementRoute{}, "", false
	}
	tail, ok := strings.CutPrefix(r.URL.Path, rbacManagementPath+"/")
	if !ok {
		return rbacManagementRoute{}, "", false
	}
	parts := strings.Split(tail, "/")
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for _, route := range rbacManagementRoutes {
		if route.method != method {
			continue
		}
		memberID, matched := rbacManagementPathMatches(route.pattern, parts)
		if matched {
			return route, memberID, true
		}
	}
	return rbacManagementRoute{}, "", false
}
