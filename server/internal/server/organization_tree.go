package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func validOrganizationNodeID(id string) bool {
	return store.IsOrganizationNodeID(id)
}

func validOrganizationProjectID(id string) bool {
	return strings.TrimSpace(id) != "" && utf8.RuneCountInString(id) <= 64 && validOrganizationSearch(id)
}

func validOrganizationSearch(q string) bool {
	return len(q) <= 256 && utf8.ValidString(q) && strings.IndexFunc(q, unicode.IsControl) == -1
}

func organizationPagination(query url.Values) (page, size int, ok bool) {
	page, size = 1, 10
	var err error
	if query.Has("page") {
		page, err = strconv.Atoi(query.Get("page"))
		if err != nil || page < 1 {
			return 0, 0, false
		}
	}
	if query.Has("page_size") {
		size, err = strconv.Atoi(query.Get("page_size"))
		if err != nil || size != 10 && size != 20 && size != 50 {
			return 0, 0, false
		}
	}
	return page, size, true
}

func organizationScope(r *http.Request) store.OrganizationScope {
	p := principalFromRequest(r)
	if p.explicit != nil {
		return store.OrganizationScope{Global: p.global, Nodes: p.explicit.scope.Nodes}
	}
	return store.OrganizationScope{Global: p.global, Grants: p.labelGrants}
}

func (srv *Server) handleOrganizationTree(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !p.human || p.share || !p.hasScope() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "需要当前设备组织授权")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "设备组织查询参数无效")
		return
	}
	for key, values := range query {
		switch key {
		case "project_id", "parent_id", "q", "page", "page_size":
			if len(values) == 1 {
				continue
			}
		}
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "设备组织查询参数无效")
		return
	}
	project, parent, search := query.Get("project_id"), query.Get("parent_id"), query.Get("q")
	page, size, ok := organizationPagination(query)
	if !ok || project != "" && !validOrganizationProjectID(project) ||
		parent != "" && !validOrganizationNodeID(parent) || !validOrganizationSearch(search) {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "设备组织查询参数无效")
		return
	}
	result, err := srv.store.ListOrganizationTree(r.Context(), organizationScope(r), store.OrganizationTreeQuery{
		ProjectID: project, ParentID: parent, Search: strings.TrimSpace(search), Page: page, PageSize: size,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备组织范围暂不可验证")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (srv *Server) handleRegisterOrganizationPath(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProjectID       string             `json:"project_id"`
		Path            []store.LabelValue `json:"path"`
		CreateLeafValue bool               `json:"create_leaf_value"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF ||
		!validOrganizationProjectID(body.ProjectID) || len(body.Path) == 0 {
		writeError(w, http.StatusBadRequest, "INVALID_ORG_PATH", "设备组织路径无效")
		return
	}
	register := srv.store.RegisterOrganizationPath
	if body.CreateLeafValue {
		leafValues, ok := srv.store.(store.OrganizationLeafValueRegistrar)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备组织路径暂不可登记")
			return
		}
		register = leafValues.RegisterOrganizationPathWithLeafValue
	}
	node, created, err := register(r.Context(), body.ProjectID, body.Path)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "PROJECT_NOT_FOUND", "项目不存在")
	case errors.Is(err, store.ErrInvalidOrganizationPath):
		writeError(w, http.StatusBadRequest, "INVALID_ORG_PATH", "设备组织路径必须按项目维度顺序填写")
	case errors.Is(err, store.ErrControlledLabelValue):
		message := "组织值须已在受控字典登记"
		if body.CreateLeafValue {
			message = "组织路径须使用受控维度，上级节点的值须已登记"
		}
		writeError(w, http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED", message)
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备组织路径暂不可登记")
	default:
		writeJSON(w, http.StatusOK, map[string]any{"node": node, "created": created})
	}
}

var organizationDeviceFilterKeys = []string{"org_node_id", "project_id", "platform", "remote_platforms", "device_id_eq", "name_eq", "name_contains", "page", "page_size"}

func hasOrganizationDeviceQuery(query url.Values, rawQuery string, malformed bool) bool {
	for _, key := range organizationDeviceFilterKeys {
		if query.Has(key) {
			return true
		}
	}
	if malformed {
		// ParseQuery can omit an invalid value. Do not interpret a malformed
		// organization filter as an unfiltered legacy request.
		for _, field := range strings.Split(rawQuery, "&") {
			key, _, _ := strings.Cut(field, "=")
			key, _ = url.QueryUnescape(key)
			for _, filter := range organizationDeviceFilterKeys {
				if key == filter {
					return true
				}
			}
		}
	}
	return false
}

func (srv *Server) listOrganizationDevicePage(w http.ResponseWriter, r *http.Request, filters device.DeviceFilters) bool {
	if r.Context().Value(managementCookieKey{}) != true {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if !hasOrganizationDeviceQuery(query, r.URL.RawQuery, err != nil) {
		return false
	}
	invalid := err != nil
	for _, key := range organizationDeviceFilterKeys {
		invalid = invalid || len(query[key]) > 1
	}
	node, project, platform := query.Get("org_node_id"), query.Get("project_id"), query.Get("platform")
	knownPlatforms := query.Get("remote_platforms") == "1"
	invalid = invalid || query.Has("remote_platforms") && (!knownPlatforms || platform == string(capability.PlatformUnknown))
	if platform != "" && platform != string(capability.PlatformUnknown) {
		platform = string(capability.NormalizePlatform(platform))
		invalid = invalid || platform == string(capability.PlatformUnknown)
	}
	id, name, contains := query.Get("device_id_eq"), query.Get("name_eq"), query.Get("name_contains")
	for _, value := range []string{id, name, contains} {
		invalid = invalid || !validOrganizationSearch(value) || strings.TrimSpace(value) != value
	}
	page, size, ok := organizationPagination(query)
	if invalid || !ok || node != "" && !validOrganizationNodeID(node) ||
		project != "" && !validOrganizationProjectID(project) || name != "" && contains != "" {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "设备查询参数无效")
		return true
	}
	result, err := srv.store.ListOrganizationDevices(r.Context(), organizationScope(r), store.OrganizationDeviceQuery{
		OrgNodeID: node, ProjectID: project, Platform: platform, KnownRemotePlatforms: knownPlatforms,
		DeviceIDExact: id, NameExact: name, NameContains: contains,
		Filters: filters, Page: page, PageSize: size,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备范围暂不可验证")
		return true
	}
	ids := make([]string, 0, len(result.Devices))
	for _, row := range result.Devices {
		ids = append(ids, row.Device.ID)
	}
	actions, err := srv.consoleDeviceActions(r, ids, deviceListActionNames)
	if err != nil {
		writeRBACManagementError(w, err)
		return true
	}
	rows := make([]map[string]any, 0, len(result.Devices))
	for _, row := range result.Devices {
		summary := deviceSummary(row.Device)
		summary["allowed_actions"] = consoleDeviceActionsFor(actions, row.Device.ID)
		summary["organization_path"] = append([]store.LabelValue{}, row.OrganizationPath...)
		summary["organization_project_id"] = row.OrganizationProjectID
		if len(row.OrganizationCandidates) > 0 {
			summary["organization_candidates"] = row.OrganizationCandidates
		}
		rows = append(rows, summary)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": rows, "total": result.Total, "page": result.Page, "page_size": result.PageSize,
		"organization_project_names": result.ProjectNames,
	})
	return true
}
