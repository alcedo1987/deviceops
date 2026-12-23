package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func normalizeNetType(netType string) string {
	if netType == "" {
		return "NET_UNKNOWN"
	}
	return netType
}

func validateDeviceNetworkInfo(info DeviceNetworkInfo) error {
	if strings.TrimSpace(info.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	return nil
}

func (s *PGStore) UpsertDeviceNetworkInfo(ctx context.Context, info DeviceNetworkInfo) error {
	if err := validateDeviceNetworkInfo(info); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO fleet.device_network (
			device_id, gateway_mac, bssid, lan_ip, lan_cidr, public_ip,
			net_type, is_metered, is_roaming, reported_at, received_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())
		ON CONFLICT (device_id) DO UPDATE SET
			gateway_mac = EXCLUDED.gateway_mac,
			bssid = EXCLUDED.bssid,
			lan_ip = EXCLUDED.lan_ip,
			lan_cidr = EXCLUDED.lan_cidr,
			public_ip = EXCLUDED.public_ip,
			net_type = EXCLUDED.net_type,
			is_metered = EXCLUDED.is_metered,
			is_roaming = EXCLUDED.is_roaming,
			reported_at = EXCLUDED.reported_at,
			received_at = EXCLUDED.received_at,
			updated_at = NOW()
	`, info.DeviceID, nullString(info.GatewayMAC), nullString(info.BSSID), nullString(info.LANIP),
		nullString(info.LANCIDR), nullString(info.PublicIP), normalizeNetType(info.NetType),
		info.IsMetered, info.IsRoaming, info.ReportedAt)
	return err
}

func (s *PGStore) GetDeviceNetworkInfo(ctx context.Context, deviceID string) (*DeviceNetworkInfo, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT device_id, gateway_mac, bssid, lan_ip, lan_cidr, public_ip,
		       net_type, is_metered, is_roaming, reported_at, received_at, updated_at
		FROM fleet.device_network
		WHERE device_id = $1
	`, deviceID)
	var info DeviceNetworkInfo
	var gatewayMAC, bssid, lanIP, lanCIDR, publicIP sql.NullString
	if err := row.Scan(&info.DeviceID, &gatewayMAC, &bssid, &lanIP, &lanCIDR, &publicIP,
		&info.NetType, &info.IsMetered, &info.IsRoaming, &info.ReportedAt, &info.ReceivedAt, &info.UpdatedAt); err != nil {
		return nil, err
	}
	info.GatewayMAC = gatewayMAC.String
	info.BSSID = bssid.String
	info.LANIP = lanIP.String
	info.LANCIDR = lanCIDR.String
	info.PublicIP = publicIP.String
	return &info, nil
}

func (s *MockStore) UpsertDeviceNetworkInfo(ctx context.Context, info DeviceNetworkInfo) error {
	if err := validateDeviceNetworkInfo(info); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.getDeviceLocked(info.DeviceID); err != nil {
		return err
	}
	info.NetType = normalizeNetType(info.NetType)
	info.UpdatedAt = time.Now()
	info.ReceivedAt = &info.UpdatedAt
	s.networkInfo[info.DeviceID] = info
	return nil
}

func (s *MockStore) GetDeviceNetworkInfo(ctx context.Context, deviceID string) (*DeviceNetworkInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, ok := s.networkInfo[deviceID]
	if !ok {
		return nil, sql.ErrNoRows
	}
	return &info, nil
}

// p2pUploadDelta:设备上报的是"本次启动以来"累计值。增量法对重启回卷安全:
// reported >= last → 增量 = reported-last;reported < last(设备重启,计数清零)→ 增量 = reported。
func p2pUploadDelta(reported, last int64) int64 {
	if reported < 0 {
		reported = 0
	}
	if reported >= last {
		return reported - last
	}
	return reported
}

// AccumulateDeviceP2PUpload:按设备累计 P2P 上传分桶(蜂窝守门,ADR-20260612-01 D3)。
// 返回蜂窝桶本次增量(Prometheus 计数用)。设备串行上报,读-改-写无并发风险。
func (s *PGStore) AccumulateDeviceP2PUpload(ctx context.Context, deviceID string, total, cellular int64) (int64, error) {
	var lastTotal, lastCell int64
	err := s.db.QueryRowContext(ctx,
		`SELECT last_p2p_upload_bytes, last_p2p_upload_bytes_cellular FROM fleet.device_network WHERE device_id = $1`,
		deviceID).Scan(&lastTotal, &lastCell)
	rowExists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	deltaTotal := p2pUploadDelta(total, lastTotal)
	deltaCell := p2pUploadDelta(cellular, lastCell)
	if rowExists {
		_, err = s.db.ExecContext(ctx, `
			UPDATE fleet.device_network SET
				p2p_upload_bytes = p2p_upload_bytes + $2,
				p2p_upload_bytes_cellular = p2p_upload_bytes_cellular + $3,
				last_p2p_upload_bytes = $4,
				last_p2p_upload_bytes_cellular = $5,
				updated_at = NOW()
			WHERE device_id = $1`,
			deviceID, deltaTotal, deltaCell, total, cellular)
	} else {
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO fleet.device_network (device_id, p2p_upload_bytes, p2p_upload_bytes_cellular,
				last_p2p_upload_bytes, last_p2p_upload_bytes_cellular, updated_at)
			VALUES ($1, $2, $3, $4, $5, NOW())
			ON CONFLICT (device_id) DO NOTHING`,
			deviceID, deltaTotal, deltaCell, total, cellular)
	}
	if err != nil {
		return 0, err
	}
	return deltaCell, nil
}

// GetCellularUploadOffenders:蜂窝桶 > 0 的设备(守门违例清单,按字节降序,最多 50)。
// A non-nil grants slice bounds devices before the top-50 limit. Omission keeps
// the existing unrestricted internal lookup with optional label filters.
func (s *PGStore) GetCellularUploadOffenders(ctx context.Context, labels map[string]string, grants ...UserLabelGrant) ([]CellularUploadOffender, error) {
	return s.GetScopedCellularUploadOffenders(ctx, P2PStatsQuery{LabelSelector: labels, LabelGrants: grants})
}

func (s *PGStore) GetScopedCellularUploadOffenders(ctx context.Context, query P2PStatsQuery) ([]CellularUploadOffender, error) {
	where, args, err := p2pReportConditions([]string{"dn.p2p_upload_bytes_cellular > 0"}, nil, "dn.device_id", query)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT dn.device_id, dn.p2p_upload_bytes_cellular, dn.updated_at
		FROM fleet.device_network dn
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY dn.p2p_upload_bytes_cellular DESC, dn.device_id ASC
		LIMIT 50`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CellularUploadOffender
	for rows.Next() {
		var o CellularUploadOffender
		if err := rows.Scan(&o.DeviceID, &o.Bytes, &o.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
