// ============================================================
// device_handler.go - 运维设备只读 HTTP API（Slice 1）
// ============================================================
// ADR-20260603-01：把 Go server HTTP API 立为唯一正源，chat 等客户端直连。
// 本文件 = Slice 1 的 8 个只读端点，全部复用 srv.store —— 因此自动继承
// RV-21/22 的判活派生 + TIMESTAMPTZ（返回的 status 即正确 online/offline）。
// 仅查询，不改状态；操作类（reboot/firmware/config）见 Slice 2。
// ============================================================

package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const observabilityStaleAfter = 10 * time.Minute

// ─── 投影：把 Device 映射成 API 响应（snake_case，与 files/releases 风格一致）───

func deviceSummary(d device.Device) map[string]interface{} {
	return map[string]interface{}{
		"id":             d.ID,
		"name":           d.Name,
		"type":           d.Type,
		"region":         d.Region,
		"address":        d.Address,
		"status":         d.Status, // 已是派生后的有效状态
		"firmware":       firmwareForAPI(d.Firmware),
		"platform":       nullableAPIString(d.Platform),
		"os_arch":        nullableAPIString(d.OSArch),
		"agent_version":  nullableAPIString(d.AgentVersion),
		"last_heartbeat": d.LastHeartbeat,
	}
}

func nullableAPIString(v string) interface{} {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func firmwareForAPI(v string) interface{} {
	if strings.TrimSpace(v) == "" || strings.EqualFold(strings.TrimSpace(v), "device-agent") {
		return nil
	}
	return v
}

func deviceDetail(d device.Device) map[string]interface{} {
	out := deviceSummary(d)
	out["installed_at"] = d.InstalledAt
	out["config"] = map[string]interface{}{
		"screen_brightness":   d.Config.ScreenBrightness,
		"volume_level":        d.Config.VolumeLevel,
		"auto_reboot_enabled": d.Config.AutoRebootEnabled,
		"auto_reboot_time":    d.Config.AutoRebootTime,
		"custom_config_json":  d.Config.CustomConfigJSON,
	}
	out["stats"] = deviceStatsPayload(d.Stats)
	out["capabilities"] = map[string]interface{}{
		"firmware_version":   d.Capabilities.FirmwareVersion,
		"proto_version":      d.Capabilities.ProtoVersion,
		"supported_features": d.Capabilities.SupportedFeatures,
	}
	return out
}

func deviceStatsPayload(s device.DeviceStats) map[string]interface{} {
	return map[string]interface{}{
		"uptime":            s.Uptime,
		"fault_count":       s.FaultCount,
		"custom_stats_json": s.CustomStatsJSON,
	}
}

func faultLogPayload(l device.FaultLog) map[string]interface{} {
	out := map[string]interface{}{
		"id":        l.ID,
		"device_id": l.DeviceID,
		"timestamp": l.Timestamp,
		"type":      l.Type,
		"severity":  l.Severity,
		"message":   l.Message,
		"resolved":  l.Resolved,
	}
	if l.ResolvedAt != nil {
		out["resolved_at"] = l.ResolvedAt
	}
	return out
}

// ─── 1. GET /api/v1/devices ───────────────────────────────
func (srv *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	f := device.DeviceFilters{
		Region:  r.URL.Query().Get("region"),
		Status:  r.URL.Query().Get("status"),
		Type:    r.URL.Query().Get("type"),
		Keyword: r.URL.Query().Get("keyword"),
	}
	f.LabelFilters = parseDeviceLabelQuery(r)
	f.Tags = parseDeviceTagQuery(r)
	if srv.listOrganizationDevicePage(w, r, f) {
		return
	}
	devices, err := srv.scopedDevices(r, f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}
	var actions map[string][]string
	dashboard := r.Context().Value(managementCookieKey{}) == true
	if dashboard {
		ids := make([]string, 0, len(devices))
		for _, d := range devices {
			ids = append(ids, d.ID)
		}
		actions, err = srv.consoleDeviceActions(r, ids, deviceListActionNames)
		if err != nil {
			writeRBACManagementError(w, err)
			return
		}
	}
	list := make([]map[string]interface{}, 0, len(devices))
	for _, d := range devices {
		row := deviceSummary(d)
		if dashboard {
			row["allowed_actions"] = consoleDeviceActionsFor(actions, d.ID)
		}
		list = append(list, row)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"devices": list,
		"total":   len(list),
	})
}

func parseDeviceLabelQuery(r *http.Request) map[string]string {
	labels := map[string]string{}
	for key, values := range r.URL.Query() {
		if !strings.HasPrefix(key, "label.") {
			continue
		}
		labelKey := strings.TrimSpace(strings.TrimPrefix(key, "label."))
		if labelKey == "" || len(values) == 0 {
			continue
		}
		value := strings.TrimSpace(values[len(values)-1])
		if value != "" {
			labels[labelKey] = value
		}
	}
	for _, raw := range r.URL.Query()["label"] {
		key, value, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if ok && key != "" && value != "" {
			labels[key] = value
		}
	}
	if len(labels) == 0 {
		return nil
	}
	return labels
}

func parseDeviceTagQuery(r *http.Request) []string {
	var tags []string
	for _, raw := range r.URL.Query()["tag"] {
		tags = append(tags, splitCSV(raw)...)
	}
	for _, raw := range r.URL.Query()["tags"] {
		tags = append(tags, splitCSV(raw)...)
	}
	return tags
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ─── 2. GET /api/v1/devices/{device_id} ───────────────────
func (srv *Server) handleGetDeviceAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	dev, err := srv.store.GetDevice(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", id))
		return
	}
	out := deviceDetail(*dev)
	if r.Context().Value(managementCookieKey{}) == true {
		actions, err := srv.deviceDetailActions(r, id)
		if err != nil {
			writeRBACManagementError(w, err)
			return
		}
		out["allowed_actions"] = actions
		for _, action := range actions {
			switch action {
			case "device.reboot", "remote_desktop.session.manage", "terminal_file.create":
				w.Header().Set(managementWriteHeader, "1")
			}
		}
	}
	monitor, err := srv.monitorDevice(r, id)
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	inv, invErr := srv.store.GetDeviceInventory(r.Context(), id)
	if err := unexpectedObservabilityError(invErr); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备清单失败: %v", err))
		return
	}
	observability := map[string]interface{}{"inventory": inventoryPayload(inv, time.Now())}
	out["observability"] = observability
	delete(out, "stats")
	if monitor {
		latest, err := srv.store.GetLatestDeviceTelemetry(r.Context(), id)
		if err := unexpectedObservabilityError(err); err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备遥测失败: %v", err))
			return
		}
		telemetry := telemetryEnvelope(latest, time.Now())
		observability["telemetry"] = telemetry
		out["stats"] = telemetry
	}
	writeJSON(w, http.StatusOK, out)
}

// ─── 3. GET /api/v1/devices/{device_id}/stats?days= ───────
func (srv *Server) handleDeviceStatsAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	if _, err := srv.store.GetDevice(id); err != nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", id))
		return
	}
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	days, daysErr := strconv.Atoi(query.Get("days"))
	if r.Context().Value(managementCookieKey{}) == true &&
		(queryErr != nil || query.Has("days") && (len(query["days"]) != 1 || daysErr != nil || days < 1 || days > 30)) {
		writeError(w, http.StatusBadRequest, "INVALID_DAYS", "days 必须是 1 到 30 之间的整数")
		return
	}
	if days <= 0 {
		days = 7
	}
	now := time.Now()
	samples, err := srv.store.ListDeviceTelemetrySince(r.Context(), id, now.Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询统计失败: %v", err))
		return
	}
	payloads := make([]map[string]interface{}, 0, len(samples))
	for i := range samples {
		payloads = append(payloads, telemetryPayload(&samples[i]))
	}
	var latest *store.DeviceTelemetrySample
	if len(samples) > 0 {
		latest = &samples[len(samples)-1]
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"device_id":    id,
		"days":         days,
		"availability": telemetryAvailability(latest, now),
		"source":       observationSource(latest != nil),
		"reported_at":  telemetryReportedAt(latest),
		"received_at":  telemetryReceivedAt(latest),
		"samples":      payloads,
	})
}

// ─── 4. GET /api/v1/devices/{device_id}/terminal ──────────
// 与 CLI `terminal info` 一致：仅返回 agent 上报的真实硬件/OS 信息。
func (srv *Server) handleTerminalInfoAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	dev, err := srv.store.GetDevice(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", id))
		return
	}
	hardware := map[string]interface{}{
		"platform": nullableAPIString(dev.Platform), "os_arch": nullableAPIString(dev.OSArch),
		"agent_version": nullableAPIString(dev.AgentVersion),
	}
	out := map[string]interface{}{"device_id": dev.ID, "name": dev.Name, "hardware": hardware}
	monitor, err := srv.monitorDevice(r, id)
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	now := time.Now()
	inv, err := srv.store.GetDeviceInventory(r.Context(), id)
	if err := unexpectedObservabilityError(err); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	hardware["inventory"] = inventoryPayload(inv, now)
	out["availability"] = inventoryAvailability(inv, now)
	out["source"] = observationSource(inv != nil)
	if monitor {
		latest, err := srv.store.GetLatestDeviceTelemetry(r.Context(), id)
		if err := unexpectedObservabilityError(err); err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
			return
		}
		out["availability"] = combineAvailability(inventoryAvailability(inv, now), telemetryAvailability(latest, now))
		out["source"] = observationSource(inv != nil || latest != nil)
		hardware["telemetry"] = telemetryEnvelope(latest, now)
	}
	writeJSON(w, http.StatusOK, out)
}

// ─── 5. GET /api/v1/devices/{device_id}/terminal/network ──
func (srv *Server) handleTerminalNetworkAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("device_id")
	dev, err := srv.store.GetDevice(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", id))
		return
	}
	info, infoErr := srv.store.GetDeviceNetworkInfo(r.Context(), id)
	if err := unexpectedObservabilityError(infoErr); err != nil {
		writeError(w, 500, "DB_ERROR", err.Error())
		return
	}
	now := time.Now()
	availability := "unavailable"
	if info != nil {
		if info.ReceivedAt == nil {
			availability = "unavailable"
		} else if now.Sub(*info.ReceivedAt) > observabilityStaleAfter {
			availability = "stale"
		} else if info.NetType == "NET_UNKNOWN" || (info.LANIP == "" && info.PublicIP == "") {
			availability = "partial"
		} else {
			availability = "available"
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"device_id": dev.ID,
		"name":      dev.Name,
		"network": map[string]interface{}{
			"availability": availability, "source": observationSource(info != nil && info.ReceivedAt != nil),
			"reported_at": networkReportedAt(info), "received_at": networkReceivedAt(info),
			"connection":  networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.NetType }),
			"lan_ip":      networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.LANIP }),
			"public_ip":   networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.PublicIP }),
			"gateway_mac": networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.GatewayMAC }),
			"bssid":       networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.BSSID }),
			"lan_cidr":    networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.LANCIDR }),
			"is_metered":  networkBool(info, func(v *store.DeviceNetworkInfo) bool { return v.IsMetered }),
			"is_roaming":  networkBool(info, func(v *store.DeviceNetworkInfo) bool { return v.IsRoaming }),
		},
	})
}

func unexpectedObservabilityError(err error) error {
	if err == nil || err == sql.ErrNoRows {
		return nil
	}
	return err
}

func observationSource(present bool) interface{} {
	if !present {
		return nil
	}
	return store.ObservabilitySourceAgentReport
}
func inventoryAvailability(v *store.DeviceInventory, now time.Time) string {
	if v == nil {
		return "unavailable"
	}
	if now.Sub(v.ReceivedAt) > observabilityStaleAfter {
		return "stale"
	}
	if v.Hostname == nil || v.OSName == nil || v.OSVersion == nil || v.CPUModel == nil ||
		v.CPULogicalCount == nil || v.MemoryTotalBytes == nil || v.SystemDiskTotalBytes == nil {
		return "partial"
	}
	return "available"
}
func telemetryAvailability(v *store.DeviceTelemetrySample, now time.Time) string {
	if v == nil || (v.CPUPercent == nil && v.MemoryPercent == nil && v.DiskPercent == nil && v.NetworkRxBytes == nil && v.NetworkTxBytes == nil && v.UptimeSeconds == nil) {
		return "unavailable"
	}
	if now.Sub(v.ReceivedAt) > observabilityStaleAfter {
		return "stale"
	}
	if v.CPUPercent == nil || v.MemoryPercent == nil || v.DiskPercent == nil || v.NetworkRxBytes == nil || v.NetworkTxBytes == nil || v.UptimeSeconds == nil {
		return "partial"
	}
	return "available"
}
func combineAvailability(a, b string) string {
	if a == "stale" || b == "stale" {
		return "stale"
	}
	if a == "available" && b == "available" {
		return "available"
	}
	if a == "unavailable" && b == "unavailable" {
		return "unavailable"
	}
	return "partial"
}
func inventoryPayload(v *store.DeviceInventory, now time.Time) map[string]interface{} {
	if v == nil {
		return map[string]interface{}{"availability": "unavailable", "source": nil, "reported_at": nil, "received_at": nil}
	}
	return map[string]interface{}{"availability": inventoryAvailability(v, now), "source": v.Source,
		"reported_at": v.ReportedAt, "received_at": v.ReceivedAt, "hostname": v.Hostname,
		"os_name": v.OSName, "os_version": v.OSVersion, "cpu_model": v.CPUModel,
		"cpu_logical_count": v.CPULogicalCount, "memory_total_bytes": v.MemoryTotalBytes,
		"system_disk_total_bytes": v.SystemDiskTotalBytes}
}
func telemetryPayload(v *store.DeviceTelemetrySample) map[string]interface{} {
	return map[string]interface{}{"cpu_percent": v.CPUPercent, "memory_percent": v.MemoryPercent,
		"disk_percent": v.DiskPercent, "network_rx_bytes": v.NetworkRxBytes,
		"network_tx_bytes": v.NetworkTxBytes, "uptime_seconds": v.UptimeSeconds,
		"source": v.Source, "reported_at": v.ReportedAt, "received_at": v.ReceivedAt}
}
func telemetryEnvelope(v *store.DeviceTelemetrySample, now time.Time) map[string]interface{} {
	out := map[string]interface{}{"availability": telemetryAvailability(v, now), "source": observationSource(v != nil),
		"reported_at": telemetryReportedAt(v), "received_at": telemetryReceivedAt(v)}
	if v != nil {
		out["metrics"] = telemetryPayload(v)
	} else {
		out["metrics"] = nil
	}
	return out
}
func telemetryReportedAt(v *store.DeviceTelemetrySample) interface{} {
	if v == nil {
		return nil
	}
	return v.ReportedAt
}
func telemetryReceivedAt(v *store.DeviceTelemetrySample) interface{} {
	if v == nil {
		return nil
	}
	return v.ReceivedAt
}
func networkReceivedAt(v *store.DeviceNetworkInfo) interface{} {
	if v == nil || v.ReceivedAt == nil {
		return nil
	}
	return v.ReceivedAt
}
func networkReportedAt(v *store.DeviceNetworkInfo) interface{} {
	if v == nil || v.ReceivedAt == nil {
		return nil
	}
	return v.ReportedAt
}
func networkValue(v *store.DeviceNetworkInfo, get func(*store.DeviceNetworkInfo) string) interface{} {
	if v == nil || v.ReceivedAt == nil {
		return nil
	}
	return nullableAPIString(get(v))
}
func networkBool(v *store.DeviceNetworkInfo, get func(*store.DeviceNetworkInfo) bool) interface{} {
	if v == nil || v.ReceivedAt == nil {
		return nil
	}
	return get(v)
}

// ─── 6. GET /api/v1/logs ──────────────────────────────────
func (srv *Server) handleListLogsAPI(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	f := device.LogFilters{
		DeviceID: r.URL.Query().Get("device_id"),
		Severity: r.URL.Query().Get("severity"),
		Type:     r.URL.Query().Get("type"),
		Days:     days,
		Limit:    limit,
	}
	logs, ok := srv.scopedLogs(w, r, f)
	if !ok {
		return
	}
	list := make([]map[string]interface{}, 0, len(logs))
	for _, l := range logs {
		list = append(list, faultLogPayload(l))
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logs":  list,
		"total": len(list),
	})
}

// ─── 7. GET /api/v1/monitor/status ────────────────────────
func (srv *Server) handleMonitorStatusAPI(w http.ResponseWriter, r *http.Request) {
	devices, err := srv.scopedDevices(r, device.DeviceFilters{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}
	counts := map[string]int{}
	for _, d := range devices {
		counts[d.Status]++
	}
	response := map[string]interface{}{
		"total":       len(devices),
		"online":      counts[device.StatusOnline],
		"offline":     counts[device.StatusOffline],
		"error":       counts[device.StatusError],
		"maintenance": counts[device.StatusMaintenance],
	}
	if r.URL.Path == consoleCatalogPrefix+"status" && r.URL.Query().Get("group_by") == "platform" {
		byPlatform := map[capability.Platform]int{
			capability.PlatformWindows: 0,
			capability.PlatformAndroid: 0,
			capability.PlatformLinux:   0,
			capability.PlatformMacOS:   0,
			capability.PlatformUnknown: 0,
		}
		for _, d := range devices {
			if d.Status == device.StatusOnline {
				byPlatform[capability.NormalizePlatform(d.Platform)]++
			}
		}
		response["online_by_platform"] = byPlatform
	}
	writeJSON(w, http.StatusOK, response)
}

// ─── 8. GET /api/v1/monitor/alerts ────────────────────────
// 与 CLI `monitor alerts` 一致：只返回 high / critical 级别。
func (srv *Server) handleMonitorAlertsAPI(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	f := device.LogFilters{
		DeviceID: r.URL.Query().Get("device_id"),
		Severity: r.URL.Query().Get("severity"),
		Limit:    limit,
	}
	logs, ok := srv.scopedLogs(w, r, f)
	if !ok {
		return
	}
	alerts := make([]map[string]interface{}, 0)
	for _, l := range logs {
		if l.Severity == device.SeverityHigh || l.Severity == device.SeverityCritical {
			alerts = append(alerts, faultLogPayload(l))
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"alerts": alerts,
		"total":  len(alerts),
	})
}

func (srv *Server) monitorDevice(r *http.Request, id string) (bool, error) {
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return true, nil // Non-PostgreSQL handler fixtures have no live RBAC data.
	}
	u := UserFromContext(r)
	if u == nil || isShare(r) {
		return false, nil
	}
	access, err := pg.ReadScopedRBACAction(r.Context(), u.ID, "device.monitor.read", []string{id})
	return access.Allowed, err
}
