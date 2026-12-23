package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (srv *Server) handleListEnrollments(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	records, err := srv.store.ListEnrollments(r.Context(), store.EnrollmentFilter{
		ManualOnly:     true,
		Status:         r.URL.Query().Get("status"),
		DeviceID:       r.URL.Query().Get("device_id"),
		InstallerKeyID: r.URL.Query().Get("installer_key_id"),
		BatchLabel:     r.URL.Query().Get("batch_label"),
		LabelKey:       r.URL.Query().Get("label_key"),
		LabelValue:     r.URL.Query().Get("label_value"),
		Limit:          limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询注册队列失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"enrollments": records, "total": len(records)})
}

func (srv *Server) handleApproveEnrollments(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body struct {
		enrollmentTransitionBody
		OverrideProjectID json.RawMessage `json:"override_project_id"`
		OverrideLabels    json.RawMessage `json:"override_labels"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.OverrideProjectID != nil || body.OverrideLabels != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ORG_OVERRIDE", "修改目标组织需要同源 Dashboard 会话")
		return
	}
	selector := body.selector()
	// The isolated Android approval is a single-target short-code check.
	if srv.labEnrollment != nil {
		selector.ShortCode = strings.TrimSpace(body.ShortCode)
		if len(body.DeviceIDs) != 1 || selector.ShortCode == "" {
			writeError(w, http.StatusBadRequest, "SHORT_CODE_REQUIRED", "请核对目标设备并输入端侧短码")
			return
		}
	}
	n, err := srv.store.ApproveEnrollments(r.Context(), selector, enrollmentActor(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("审批失败: %v", err))
		return
	}
	if srv.labEnrollment != nil && n != 1 {
		writeError(w, http.StatusConflict, "ENROLLMENT_CODE_OR_STATE_MISMATCH", "短码不符或设备已不在待审状态")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"approved": n})
}

func enrollmentCookieOrLegacy(cookie, legacy http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isShare(r) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "分享会话不能访问注册管理")
			return
		}
		if _, explicit := requestRBACScope(r); explicit || r.Context().Value(managementCookieKey{}) == true {
			cookie(w, r)
			return
		}
		legacy(w, r)
	}
}

// Retain the browser's existing field names while keeping registration
// credentials and other internal store fields out of the browser projection.
type enrollmentBrowserRow struct {
	ID                      int64
	DeviceID                string
	HardwareFingerprintHash string `json:",omitempty"`
	InstallerKeyID          string
	Status                  string
	ShortCode               string `json:",omitempty"`
	Hostname                string
	Platform                string
	OSArch                  string
	AgentVersion            string
	BatchLabel              string
	LabelKey                string
	LabelValue              string
	DecisionMode            string
	FirstSeenAt             time.Time
	UpdatedAt               time.Time
	ApprovedAt              *time.Time
	ApprovedBy              string
	RejectedAt              *time.Time
	RejectedBy              string
	RevokedAt               *time.Time
	RevokedBy               string
	Reason                  string
	TargetOrg               *store.EnrollmentOrganization `json:"target_org"`
	CanLinkDevice           bool                          `json:"can_link_device"`
}

func (srv *Server) handleScopedEnrollmentList(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !p.human || p.share || !p.hasScope() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号没有注册管理范围授权")
		return
	}
	filter, valid := browserEnrollmentFilter(r)
	if !valid {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "注册筛选参数无效")
		return
	}
	page, err := srv.store.ListScopedEnrollments(r.Context(), UserFromContext(r).ID, filter)
	if err != nil {
		writeScopedEnrollmentError(w, err, false)
		return
	}
	requireCode := srv.labEnrollment != nil
	rows := make([]enrollmentBrowserRow, 0, len(page.Records))
	for _, row := range page.Records {
		projected := enrollmentBrowserRow{
			ID: row.ID, DeviceID: row.DeviceID, InstallerKeyID: row.InstallerKeyID, Status: row.Status,
			Hostname: row.Hostname, Platform: row.Platform, OSArch: row.OSArch, AgentVersion: row.AgentVersion,
			BatchLabel: row.BatchLabel, LabelKey: row.LabelKey, LabelValue: row.LabelValue, DecisionMode: row.DecisionMode,
			FirstSeenAt: row.FirstSeenAt, UpdatedAt: row.UpdatedAt, ApprovedAt: row.ApprovedAt, ApprovedBy: row.ApprovedBy,
			RejectedAt: row.RejectedAt, RejectedBy: row.RejectedBy, RevokedAt: row.RevokedAt, RevokedBy: row.RevokedBy,
			Reason: row.Reason, TargetOrg: row.TargetOrg, CanLinkDevice: row.DeviceVisible && validManagementDeviceID(row.DeviceID),
		}
		if p.global {
			projected.HardwareFingerprintHash = row.HardwareFingerprintHash
		}
		if !requireCode {
			projected.ShortCode = row.ShortCode
		}
		rows = append(rows, projected)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enrollments": rows, "total": page.Total, "status": filter.Status, "require_short_code": requireCode,
		"counts": page.Counts, "page": filter.Page, "page_size": filter.PageSize,
	})
}

func browserEnrollmentFilter(r *http.Request) (store.ScopedEnrollmentFilter, bool) {
	var filter store.ScopedEnrollmentFilter
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return filter, false
	}
	for key, values := range q {
		if len(values) != 1 || len(values[0]) > 256 || strings.ContainsRune(values[0], '\x00') {
			return filter, false
		}
		switch key {
		case "status", "device_id", "installer_key_id", "batch_label", "label_key", "label_value",
			"org_node_id", "q", "page", "page_size":
		default:
			return filter, false
		}
	}
	filter = store.ScopedEnrollmentFilter{
		EnrollmentFilter: store.EnrollmentFilter{
			Status: q.Get("status"), DeviceID: q.Get("device_id"), InstallerKeyID: q.Get("installer_key_id"),
			BatchLabel: q.Get("batch_label"), LabelKey: q.Get("label_key"), LabelValue: q.Get("label_value"),
		},
		OrgNodeID: q.Get("org_node_id"), Query: strings.TrimSpace(q.Get("q")), Page: 1, PageSize: 10,
	}
	switch filter.Status {
	case "":
		filter.Status = store.EnrollmentStatusPending
	case store.EnrollmentStatusPending, store.EnrollmentStatusActive, store.EnrollmentStatusRejected, store.EnrollmentStatusRevoked:
	default:
		return filter, false
	}
	if filter.DeviceID != "" && !validManagementDeviceID(filter.DeviceID) {
		return filter, false
	}
	if filter.OrgNodeID != "" && !store.IsOrganizationNodeID(filter.OrgNodeID) {
		return filter, false
	}
	if q.Has("page") {
		filter.Page, err = strconv.Atoi(q.Get("page"))
		if err != nil || filter.Page < 1 || filter.Page > 100_000 {
			return filter, false
		}
	}
	if q.Has("page_size") {
		filter.PageSize, err = strconv.Atoi(q.Get("page_size"))
		if err != nil || (filter.PageSize != 10 && filter.PageSize != 20 && filter.PageSize != 50) {
			return filter, false
		}
	}
	return filter, true
}

func (srv *Server) handleScopedEnrollmentApproval(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	selector, override, shortCode, errCode := decodeBrowserEnrollmentApproval(w, r)
	if errCode != "" {
		writeError(w, http.StatusBadRequest, errCode, "注册审批参数或目标组织无效")
		return
	}
	requireCode := srv.labEnrollment != nil
	if requireCode {
		selector.ShortCode = strings.TrimSpace(shortCode)
		if len(selector.DeviceIDs) != 1 || selector.ShortCode == "" {
			writeError(w, http.StatusBadRequest, "SHORT_CODE_REQUIRED", "请核对目标设备并输入端侧短码")
			return
		}
	}
	if !p.global && (len(selector.DeviceIDs) == 0 || selector.InstallerKeyID != "" ||
		selector.BatchLabel != "" || selector.LabelKey != "" || selector.LabelValue != "") {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "受限账号须明确指定待审批设备")
		return
	}
	n, err := srv.store.ApproveEnrollmentsScoped(r.Context(), UserFromContext(r).ID, selector, override)
	if err != nil {
		writeScopedEnrollmentError(w, err, requireCode)
		return
	}
	if n == 0 || (requireCode && n != 1) {
		writeScopedEnrollmentError(w, store.ErrEnrollmentStateChanged, requireCode)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"approved": n})
}

func decodeBrowserEnrollmentApproval(w http.ResponseWriter, r *http.Request) (selector store.EnrollmentSelector, override *store.EnrollmentOrganization, shortCode, errCode string) {
	// An object decoder preserves the difference between omitted and null fields
	// and rejects duplicate keys before any approval runs.
	var input io.Reader
	if r.Body != nil {
		input = http.MaxBytesReader(w, r.Body, 64<<10)
	}
	fields, err := enrollmentJSONObject(input)
	if err != nil {
		if errors.Is(err, errDuplicateEnrollmentJSONField) {
			return selector, nil, "", "INVALID_ORG_OVERRIDE"
		}
		return selector, nil, "", "BAD_REQUEST"
	}
	project, hasProject := fields["override_project_id"]
	labels, hasLabels := fields["override_labels"]
	for key, value := range fields {
		var dst any
		switch key {
		case "device_ids":
			dst = &selector.DeviceIDs
		case "installer_key_id":
			dst = &selector.InstallerKeyID
		case "batch_label":
			dst = &selector.BatchLabel
		case "label_key":
			dst = &selector.LabelKey
		case "label_value":
			dst = &selector.LabelValue
		case "short_code":
			dst = &shortCode
		case "reason":
			var reason string
			dst = &reason // Kept for compatibility with existing approval clients.
		case "override_project_id", "override_labels":
			continue
		default:
			return selector, nil, "", "INVALID_ORG_OVERRIDE"
		}
		if err := json.Unmarshal(value, dst); err != nil {
			return selector, nil, "", "BAD_REQUEST"
		}
	}
	seen := make(map[string]bool, len(selector.DeviceIDs))
	for _, id := range selector.DeviceIDs {
		if !validManagementDeviceID(id) || seen[id] {
			return selector, nil, "", "INVALID_TARGET"
		}
		seen[id] = true
	}
	if !hasProject && !hasLabels {
		return selector, nil, shortCode, ""
	}
	if !hasProject || !hasLabels || len(selector.DeviceIDs) != 1 ||
		fields["installer_key_id"] != nil || fields["batch_label"] != nil || fields["label_key"] != nil || fields["label_value"] != nil {
		return selector, nil, "", "INVALID_ORG_OVERRIDE"
	}
	var elements []json.RawMessage
	override = &store.EnrollmentOrganization{}
	if json.Unmarshal(project, &override.ProjectID) != nil || !validEnrollmentOrgPart(override.ProjectID, 64) ||
		json.Unmarshal(labels, &elements) != nil || len(elements) == 0 || len(elements) > 64 {
		return selector, nil, "", "INVALID_ORG_OVERRIDE"
	}
	seen = make(map[string]bool, len(elements))
	for _, element := range elements {
		pair, err := enrollmentJSONObject(bytes.NewReader(element))
		var label store.LabelValue
		if err != nil || len(pair) != 2 || json.Unmarshal(pair["key"], &label.Key) != nil ||
			json.Unmarshal(pair["value"], &label.Value) != nil || !validEnrollmentOrgPart(label.Key, 64) ||
			!validEnrollmentOrgPart(label.Value, 128) || seen[label.Key] {
			return selector, nil, "", "INVALID_ORG_OVERRIDE"
		}
		seen[label.Key] = true
		override.Path = append(override.Path, label)
	}
	return selector, override, shortCode, ""
}

func validEnrollmentOrgPart(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && !strings.ContainsRune(s, '\x00')
}

var errDuplicateEnrollmentJSONField = errors.New("duplicate enrollment JSON field")

func enrollmentJSONObject(body io.Reader) (map[string]json.RawMessage, error) {
	if body == nil {
		return nil, nil
	}
	dec := json.NewDecoder(body)
	first, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil, nil // The historical global selector accepts an empty body.
	}
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("expected JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok || fields[name] != nil {
			return nil, errDuplicateEnrollmentJSONField
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		fields[name] = value
	}
	last, err := dec.Token()
	if err != nil || last != json.Delim('}') {
		return nil, errors.New("invalid JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON")
	}
	return fields, nil
}

func writeScopedEnrollmentError(w http.ResponseWriter, err error, requireCode bool) {
	switch {
	case errors.Is(err, store.ErrEnrollmentForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无审批权限或目标不在当前授权范围")
	case errors.Is(err, store.ErrEnrollmentOrgInvalid):
		writeError(w, http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED", "目标组织未登记或受控值无效")
	case errors.Is(err, store.ErrEnrollmentStateChanged):
		if requireCode {
			writeError(w, http.StatusConflict, "ENROLLMENT_CODE_OR_STATE_MISMATCH", "短码不符或设备已不在待审状态")
			return
		}
		writeError(w, http.StatusConflict, "ENROLLMENT_STATE_CHANGED", "注册状态已变化，请刷新核对")
	case errors.Is(err, store.ErrEnrollmentAuthorityUnavailable):
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "注册授权暂不可验证")
	default:
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "注册数据处理失败")
	}
}

func (srv *Server) handleRejectEnrollments(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body enrollmentTransitionBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	n, err := srv.store.RejectEnrollments(r.Context(), body.selector(), enrollmentActor(r), body.Reason)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("拒绝失败: %v", err))
		return
	}
	if r.Context().Value(managementCookieKey{}) == true && n == 0 {
		writeError(w, http.StatusConflict, "ENROLLMENT_STATE_CHANGED", "注册状态已变化，请刷新核对")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"rejected": n})
}

func (srv *Server) handleRevokeEnrollment(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	deviceID := r.PathValue("device_id")
	var err error
	if srv.labEnrollment != nil {
		err = srv.labEnrollment.revoke(r.Context(), deviceID, enrollmentActor(r), body.Reason)
	} else {
		err = srv.store.RevokeEnrollment(r.Context(), deviceID, enrollmentActor(r), body.Reason)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if r.Context().Value(managementCookieKey{}) == true {
				writeError(w, http.StatusConflict, "ENROLLMENT_STATE_CHANGED", "注册状态已变化，请刷新核对")
				return
			}
			writeError(w, http.StatusNotFound, "NOT_FOUND", "设备注册记录不存在或不是 active")
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("吊销失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"revoked": true, "device_id": deviceID})
}

type enrollmentTransitionBody struct {
	ShortCode      string   `json:"short_code"`
	DeviceIDs      []string `json:"device_ids"`
	InstallerKeyID string   `json:"installer_key_id"`
	BatchLabel     string   `json:"batch_label"`
	LabelKey       string   `json:"label_key"`
	LabelValue     string   `json:"label_value"`
	Reason         string   `json:"reason"`
}

func (b enrollmentTransitionBody) selector() store.EnrollmentSelector {
	return store.EnrollmentSelector{
		DeviceIDs:      b.DeviceIDs,
		InstallerKeyID: b.InstallerKeyID,
		BatchLabel:     b.BatchLabel,
		LabelKey:       b.LabelKey,
		LabelValue:     b.LabelValue,
	}
}

func enrollmentActor(r *http.Request) string {
	if u := UserFromContext(r); u != nil {
		return u.Username
	}
	return "trusted-channel"
}
