package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

const ObservabilitySourceAgentReport = "agent_report"

type DeviceInventory struct {
	DeviceID             string     `json:"device_id"`
	Hostname             *string    `json:"hostname"`
	OSName               *string    `json:"os_name"`
	OSVersion            *string    `json:"os_version"`
	CPUModel             *string    `json:"cpu_model"`
	CPULogicalCount      *int32     `json:"cpu_logical_count"`
	MemoryTotalBytes     *int64     `json:"memory_total_bytes"`
	SystemDiskTotalBytes *int64     `json:"system_disk_total_bytes"`
	Source               string     `json:"source"`
	ReportedAt           *time.Time `json:"reported_at"`
	ReceivedAt           time.Time  `json:"received_at"`
}

type DeviceTelemetrySample struct {
	DeviceID       string     `json:"device_id"`
	CPUPercent     *float32   `json:"cpu_percent"`
	MemoryPercent  *float32   `json:"memory_percent"`
	DiskPercent    *float32   `json:"disk_percent"`
	NetworkRxBytes *int64     `json:"network_rx_bytes"`
	NetworkTxBytes *int64     `json:"network_tx_bytes"`
	UptimeSeconds  *int32     `json:"uptime_seconds"`
	Source         string     `json:"source"`
	ReportedAt     *time.Time `json:"reported_at"`
	ReceivedAt     time.Time  `json:"received_at"`
}

// DeviceObservabilityReport 是一次 StatusReport 的原子持久化输入。
// Metrics 非 nil 且字段全 nil 时仍写样本，以保留“已收到但不可用”的事实。
type DeviceObservabilityReport struct {
	DeviceID     string
	Platform     string
	OSArch       string
	AgentVersion string
	Inventory    *DeviceInventory
	Metrics      *DeviceTelemetrySample
	Network      *DeviceNetworkInfo
	// P2PCountersPresent 区分“本次未上报 metrics”和“合法上报 0 值”。
	P2PCountersPresent bool
	P2PUpload          int64
	P2PCellular        int64
	ReportedAt         *time.Time
	ReceivedAt         time.Time
}

func (s *PGStore) PersistDeviceObservability(ctx context.Context, report DeviceObservabilityReport) (int64, error) {
	if report.DeviceID == "" {
		return 0, fmt.Errorf("device_id is required")
	}
	if report.ReceivedAt.IsZero() {
		report.ReceivedAt = time.Now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	if report.Inventory != nil {
		if _, err = tx.ExecContext(ctx, `
			UPDATE fleet.devices SET
				platform = COALESCE($2, platform),
				os_arch = COALESCE($3, os_arch),
				agent_version = COALESCE($4, agent_version)
			WHERE id = $1`, report.DeviceID, nullString(report.Platform), nullString(report.OSArch), nullString(report.AgentVersion)); err != nil {
			return 0, err
		}
		inv := report.Inventory
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO fleet.device_inventory (
				device_id, hostname, os_name, os_version, cpu_model, cpu_logical_count,
				memory_total_bytes, system_disk_total_bytes, source, reported_at, received_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (device_id) DO UPDATE SET
				hostname=EXCLUDED.hostname, os_name=EXCLUDED.os_name, os_version=EXCLUDED.os_version,
				cpu_model=EXCLUDED.cpu_model, cpu_logical_count=EXCLUDED.cpu_logical_count,
				memory_total_bytes=EXCLUDED.memory_total_bytes,
				system_disk_total_bytes=EXCLUDED.system_disk_total_bytes,
				source=EXCLUDED.source, reported_at=EXCLUDED.reported_at, received_at=EXCLUDED.received_at`,
			report.DeviceID, inv.Hostname, inv.OSName, inv.OSVersion, inv.CPUModel, inv.CPULogicalCount,
			inv.MemoryTotalBytes, inv.SystemDiskTotalBytes, ObservabilitySourceAgentReport,
			report.ReportedAt, report.ReceivedAt); err != nil {
			return 0, err
		}
	}

	if report.Metrics != nil {
		m := report.Metrics
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO telemetry.device_telemetry_samples (
				device_id, cpu_percent, memory_percent, disk_percent, network_rx_bytes,
				network_tx_bytes, uptime_seconds, source, reported_at, received_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, report.DeviceID, m.CPUPercent,
			m.MemoryPercent, m.DiskPercent, m.NetworkRxBytes, m.NetworkTxBytes, m.UptimeSeconds,
			ObservabilitySourceAgentReport, report.ReportedAt, report.ReceivedAt); err != nil {
			return 0, err
		}
	}

	if report.Network != nil {
		n := report.Network
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO fleet.device_network (device_id, gateway_mac, bssid, lan_ip, lan_cidr, public_ip,
				net_type, is_metered, is_roaming, reported_at, received_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)
			ON CONFLICT (device_id) DO UPDATE SET gateway_mac=EXCLUDED.gateway_mac,
				bssid=EXCLUDED.bssid, lan_ip=EXCLUDED.lan_ip, lan_cidr=EXCLUDED.lan_cidr,
				public_ip=EXCLUDED.public_ip, net_type=EXCLUDED.net_type,
				is_metered=EXCLUDED.is_metered, is_roaming=EXCLUDED.is_roaming,
				reported_at=EXCLUDED.reported_at, received_at=EXCLUDED.received_at,
				updated_at=EXCLUDED.updated_at`, report.DeviceID, nullString(n.GatewayMAC), nullString(n.BSSID),
			nullString(n.LANIP), nullString(n.LANCIDR), nullString(n.PublicIP), normalizeNetType(n.NetType),
			n.IsMetered, n.IsRoaming, report.ReportedAt, report.ReceivedAt); err != nil {
			return 0, err
		}
	}

	var cellDelta int64
	if report.P2PCountersPresent {
		cellDelta, err = accumulateDeviceP2PUploadTx(ctx, tx, report.DeviceID, report.P2PUpload, report.P2PCellular, report.ReceivedAt)
		if err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return cellDelta, nil
}

func accumulateDeviceP2PUploadTx(ctx context.Context, tx *sql.Tx, deviceID string, total, cellular int64, receivedAt time.Time) (int64, error) {
	var lastTotal, lastCell int64
	err := tx.QueryRowContext(ctx, `SELECT last_p2p_upload_bytes, last_p2p_upload_bytes_cellular
		FROM fleet.device_network WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&lastTotal, &lastCell)
	if err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, `INSERT INTO fleet.device_network (device_id, updated_at) VALUES ($1,$2)
			ON CONFLICT (device_id) DO NOTHING`, deviceID, receivedAt)
		if err != nil {
			return 0, err
		}
		lastTotal, lastCell = 0, 0
	} else if err != nil {
		return 0, err
	}
	deltaTotal := p2pUploadDelta(total, lastTotal)
	deltaCell := p2pUploadDelta(cellular, lastCell)
	_, err = tx.ExecContext(ctx, `UPDATE fleet.device_network SET
		p2p_upload_bytes=p2p_upload_bytes+$2, p2p_upload_bytes_cellular=p2p_upload_bytes_cellular+$3,
		last_p2p_upload_bytes=$4, last_p2p_upload_bytes_cellular=$5, updated_at=$6 WHERE device_id=$1`,
		deviceID, deltaTotal, deltaCell, total, cellular, receivedAt)
	return deltaCell, err
}

func (s *PGStore) GetDeviceInventory(ctx context.Context, deviceID string) (*DeviceInventory, error) {
	row := s.db.QueryRowContext(ctx, `SELECT device_id, hostname, os_name, os_version, cpu_model,
		cpu_logical_count, memory_total_bytes, system_disk_total_bytes, source, reported_at, received_at
		FROM fleet.device_inventory WHERE device_id=$1`, deviceID)
	var v DeviceInventory
	if err := row.Scan(&v.DeviceID, &v.Hostname, &v.OSName, &v.OSVersion, &v.CPUModel,
		&v.CPULogicalCount, &v.MemoryTotalBytes, &v.SystemDiskTotalBytes, &v.Source,
		&v.ReportedAt, &v.ReceivedAt); err != nil {
		return nil, err
	}
	return &v, nil
}

func scanTelemetry(scanner interface{ Scan(...interface{}) error }) (DeviceTelemetrySample, error) {
	var v DeviceTelemetrySample
	err := scanner.Scan(&v.DeviceID, &v.CPUPercent, &v.MemoryPercent, &v.DiskPercent,
		&v.NetworkRxBytes, &v.NetworkTxBytes, &v.UptimeSeconds, &v.Source, &v.ReportedAt, &v.ReceivedAt)
	return v, err
}

func (s *PGStore) GetLatestDeviceTelemetry(ctx context.Context, deviceID string) (*DeviceTelemetrySample, error) {
	v, err := scanTelemetry(s.db.QueryRowContext(ctx, `SELECT device_id, cpu_percent, memory_percent,
		disk_percent, network_rx_bytes, network_tx_bytes, uptime_seconds, source, reported_at, received_at
		FROM telemetry.device_telemetry_samples WHERE device_id=$1 ORDER BY received_at DESC, id DESC LIMIT 1`, deviceID))
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *PGStore) ListDeviceTelemetrySince(ctx context.Context, deviceID string, since time.Time) ([]DeviceTelemetrySample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, cpu_percent, memory_percent, disk_percent,
		network_rx_bytes, network_tx_bytes, uptime_seconds, source, reported_at, received_at
		FROM telemetry.device_telemetry_samples WHERE device_id=$1 AND received_at >= $2
		ORDER BY received_at ASC, id ASC`, deviceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceTelemetrySample
	for rows.Next() {
		v, err := scanTelemetry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *MockStore) PersistDeviceObservability(ctx context.Context, report DeviceObservabilityReport) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(report.DeviceID)
	if err != nil {
		return 0, err
	}
	if report.ReceivedAt.IsZero() {
		report.ReceivedAt = time.Now()
	}
	if s.inventory == nil {
		s.inventory = map[string]DeviceInventory{}
	}
	if s.telemetry == nil {
		s.telemetry = map[string][]DeviceTelemetrySample{}
	}
	if s.networkInfo == nil {
		s.networkInfo = map[string]DeviceNetworkInfo{}
	}
	if s.p2pUpload == nil {
		s.p2pUpload = map[string]*mockP2PUpload{}
	}
	if report.Inventory != nil {
		d.Platform, d.OSArch, d.AgentVersion = report.Platform, report.OSArch, report.AgentVersion
		inv := *report.Inventory
		inv.DeviceID, inv.Source, inv.ReportedAt, inv.ReceivedAt = report.DeviceID,
			ObservabilitySourceAgentReport, report.ReportedAt, report.ReceivedAt
		s.inventory[report.DeviceID] = inv
	}
	if report.Metrics != nil {
		m := *report.Metrics
		m.DeviceID, m.Source, m.ReportedAt, m.ReceivedAt = report.DeviceID,
			ObservabilitySourceAgentReport, report.ReportedAt, report.ReceivedAt
		s.telemetry[report.DeviceID] = append(s.telemetry[report.DeviceID], m)
	}
	if report.Network != nil {
		n := *report.Network
		n.DeviceID, n.NetType, n.UpdatedAt = report.DeviceID, normalizeNetType(n.NetType), report.ReceivedAt
		n.ReportedAt, n.ReceivedAt = report.ReportedAt, &report.ReceivedAt
		s.networkInfo[report.DeviceID] = n
	}
	var deltaCell int64
	if report.P2PCountersPresent {
		p := s.p2pUpload[report.DeviceID]
		if p == nil {
			p = &mockP2PUpload{}
			s.p2pUpload[report.DeviceID] = p
		}
		deltaTotal := p2pUploadDelta(report.P2PUpload, p.lastTotal)
		deltaCell = p2pUploadDelta(report.P2PCellular, p.lastCell)
		p.accTotal += deltaTotal
		p.accCell += deltaCell
		p.lastTotal, p.lastCell, p.updatedAt = report.P2PUpload, report.P2PCellular, report.ReceivedAt
	}
	return deltaCell, nil
}

func (s *MockStore) GetDeviceInventory(ctx context.Context, deviceID string) (*DeviceInventory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.inventory[deviceID]
	if !ok {
		return nil, sql.ErrNoRows
	}
	return &v, nil
}

func (s *MockStore) GetLatestDeviceTelemetry(ctx context.Context, deviceID string) (*DeviceTelemetrySample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.telemetry[deviceID]
	if len(v) == 0 {
		return nil, sql.ErrNoRows
	}
	out := v[len(v)-1]
	return &out, nil
}

func (s *MockStore) ListDeviceTelemetrySince(ctx context.Context, deviceID string, since time.Time) ([]DeviceTelemetrySample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []DeviceTelemetrySample
	for _, v := range s.telemetry[deviceID] {
		if !v.ReceivedAt.Before(since) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ReceivedAt.Before(out[j].ReceivedAt) })
	return out, nil
}
