package server

import (
	"mime"
	"net/http"
	"os"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const consoleCatalogPrefix = dashboardOpsCookiePath + "/catalog/"

func consoleCatalogMethod(method, name string) bool {
	if terminalPolicyCatalogMethod(method, name) {
		return true
	}
	switch method {
	case http.MethodGet:
		switch name {
		case "files", "file-download", "label-keys", "label-values", "p2p-policies", "users", "projects", "status", "alerts", "logs", "organization-tree":
			return true
		}
	case http.MethodPost:
		switch name {
		case "files", "label-keys", "label-values", "p2p-policies", "policy-import", "users", "projects", "organization-tree":
			return true
		}
	case http.MethodPatch:
		return name == "files"
	case http.MethodPut:
		return name == "p2p-policies"
	case http.MethodDelete:
		return name == "label-keys" || name == "label-values" || name == "p2p-policies" || name == "projects"
	}
	return false
}

func dashboardAdministrationCanWrite(r *http.Request, st store.Store) bool {
	if _, ok := st.(*store.PGStore); ok {
		if name, catalog := strings.CutPrefix(r.URL.Path, consoleCatalogPrefix); catalog {
			switch name {
			case "files":
				return managementWriteCapability(r, st, false, "file.upload", "file.metadata.write")
			case "users":
				return managementWriteCapability(r, st, false, "membership.manage")
			case "label-keys", "label-values", "p2p-policies", "policy-import", "projects", "organization-tree":
				return managementWriteCapability(r, st, false, "catalog.write")
			}
			return false
		}
		relative := strings.TrimPrefix(r.URL.Path, dashboardOpsCookiePath+"/")
		family, _, _ := strings.Cut(relative, "/")
		switch family {
		case "enrollments":
			return managementWriteCapability(r, st, false, "enrollment.approve", "enrollment.manage")
		case "enrollment-keys", "bootstrap-links":
			return managementWriteCapability(r, st, false, "enrollment.manage")
		}
		return false
	}
	p := principalFromRequest(r)
	if !p.canWrite() {
		return false
	}
	if r.Method == http.MethodGet && r.URL.Path == dashboardOpsCookiePath+"/enrollments" ||
		r.Method == http.MethodPost && r.URL.Path == dashboardOpsCookiePath+"/enrollments/approve" {
		return true
	}
	if name, ok := strings.CutPrefix(r.URL.Path, consoleCatalogPrefix); ok {
		if terminalPolicyCatalogMethod(r.Method, name) {
			return p.global && p.role == "admin"
		}
		switch name {
		case "files":
			return true
		case "label-keys", "p2p-policies", "users", "projects", "organization-tree":
			return p.global && p.role == "admin"
		default:
			return false
		}
	}
	return p.global
}

func (srv *Server) registerConsoleCatalog(mux *http.ServeMux) {
	register := func(method, name string, handler http.HandlerFunc) {
		mux.HandleFunc(method+" "+consoleCatalogPrefix+name, srv.administrationPreview(handler))
	}
	register("GET", "files", srv.handleConsoleFileList)
	register("POST", "files", srv.handleFileUpload)
	register("PATCH", "files", srv.handleConsoleFileMetadataPatch)
	register("GET", "file-download", srv.handleConsoleFileDownload)
	register("GET", "label-keys", srv.globalHumanRead(srv.handleListLabelKeys))
	register("POST", "label-keys", srv.realAdmin(srv.handleUpsertLabelKey))
	register("DELETE", "label-keys", srv.realAdmin(catalogTarget(srv.handleDeleteLabelKey, "key")))
	register("GET", "label-values", srv.globalHumanRead(catalogTarget(srv.handleListLabelValues, "key")))
	register("POST", "label-values", srv.realAdmin(catalogTarget(srv.handleUpsertLabelValue, "key")))
	register("DELETE", "label-values", srv.realAdmin(catalogTarget(srv.handleDeleteLabelValue, "key", "value")))
	register("GET", "p2p-policies", srv.globalHumanRead(srv.handleListP2PPolicies))
	register("POST", "p2p-policies", srv.realAdmin(srv.handleCreateP2PPolicy))
	register("PUT", "p2p-policies", srv.realAdmin(catalogTarget(srv.handleUpdateP2PPolicy, "policy_id")))
	register("DELETE", "p2p-policies", srv.realAdmin(catalogTarget(srv.handleDeleteP2PPolicy, "policy_id")))
	register("POST", "policy-import", srv.realAdmin(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		srv.handleImportP2PPolicies(w, r)
	}))
	register("GET", "users", srv.handleListUsersAPI)
	register("POST", "users", srv.handleCreateUserAPI)
	register("GET", "organization-tree", srv.handleOrganizationTree)
	register("POST", "organization-tree", srv.realAdmin(srv.handleRegisterOrganizationPath))
	register("GET", "projects", srv.globalHumanRead(srv.handleListProjects))
	register("POST", "projects", srv.realAdmin(srv.handleUpsertProject))
	register("DELETE", "projects", srv.realAdmin(catalogTarget(srv.handleDeleteProject, "project_id")))
	register("GET", "status", srv.handleMonitorStatusAPI)
	register("GET", "alerts", srv.handleMonitorAlertsAPI)
	register("GET", "logs", srv.handleListLogsAPI)
	for _, resource := range terminalPolicyResources {
		handler := srv.handleTerminalPolicy(resource.module, resource.fields)
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
			mux.HandleFunc(method+" "+consoleCatalogPrefix+resource.name, handler)
		}
	}
	mux.HandleFunc("GET "+consoleCatalogPrefix+terminalPolicyAudit, srv.handleTerminalPolicyAudit)
}

// IDs and label values are query fields so encoded slashes stay data, never
// route separators. The original handlers still validate and act on the target.
func catalogTarget(next http.HandlerFunc, keys ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		for _, key := range keys {
			values := query[key]
			if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
				writeError(w, http.StatusBadRequest, "INVALID_TARGET", "操作目标无效")
				return
			}
			r.SetPathValue(key, values[0])
		}
		next(w, r)
	}
}

func (srv *Server) handleConsoleFileDownload(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireFileReader(w, p) {
		return
	}
	id := r.URL.Query().Get("file_id")
	if !validManagementID(id) {
		fileNotFound(w)
		return
	}
	f, err := srv.store.GetFileByID(id)
	if err != nil {
		fileNotFound(w)
		return
	}
	allowed, err := srv.fileAllowed(r.Context(), p, f)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件范围暂不可验证")
		return
	}
	if !allowed || privateConfigArtifact(f) || f.Purpose == store.FilePurposeOTAFirmware {
		fileNotFound(w)
		return
	}
	file, err := os.Open(f.StoragePath)
	if err != nil {
		fileNotFound(w)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		fileNotFound(w)
		return
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.FileName}))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, f.FileName, info.ModTime(), file)
}
