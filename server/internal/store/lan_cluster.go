package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const lanLabelKey = "lan"

func lanFingerprint(info DeviceNetworkInfo) (string, bool) {
	if value := normalizeFingerprintPart(info.GatewayMAC); value != "" {
		return "gateway_mac:" + value, true
	}
	if value := normalizeFingerprintPart(info.BSSID); value != "" {
		return "bssid:" + value, true
	}
	publicIP := normalizeFingerprintPart(info.PublicIP)
	lanCIDR := normalizeFingerprintPart(info.LANCIDR)
	if publicIP != "" && lanCIDR != "" {
		return "public_lan:" + publicIP + "|" + lanCIDR, true
	}
	return "", false
}

func normalizeFingerprintPart(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func lanIDFromFingerprint(fingerprint string) string {
	sum := sha256.Sum256([]byte(fingerprint))
	return "lan_" + hex.EncodeToString(sum[:])[:16]
}

func lanIDFromNetworkInfo(info DeviceNetworkInfo) (string, bool) {
	fingerprint, ok := lanFingerprint(info)
	if !ok {
		return "", false
	}
	return lanIDFromFingerprint(fingerprint), true
}

func (s *PGStore) ClusterLANLabels(ctx context.Context) (LANClusterResult, error) {
	var result LANClusterResult
	err := s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := accumulateSQLChange(changed, tx.ExecContext, ctx, `
			INSERT INTO fleet.label_keys (key, kind, controlled, description)
			VALUES ('lan', 'system', false, 'Auto LAN cluster from network fingerprint')
			ON CONFLICT (key) DO UPDATE SET kind = 'system'
			WHERE label_keys.kind IS DISTINCT FROM 'system'
		`); err != nil {
			return err
		}
		infos, err := readLANClusterCandidates(ctx, tx)
		if err != nil {
			return err
		}
		for _, info := range infos {
			lanID, ok := lanIDFromNetworkInfo(info)
			if !ok {
				result.SkippedEmpty++
				continue
			}
			if err := validateControlledLabelValue(ctx, tx, lanLabelKey, lanID); err != nil {
				return err
			}
			result.Matched++
			var locked bool
			err := tx.QueryRowContext(ctx, `
				SELECT locked FROM fleet.device_labels WHERE device_id=$1 AND key='lan' FOR UPDATE
			`, info.DeviceID).Scan(&locked)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if locked {
				result.SkippedLocked++
				continue
			}
			res, err := tx.ExecContext(ctx, `
				INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
				VALUES ($1, 'lan', $2, 'auto', false, NOW())
				ON CONFLICT (device_id, key) DO UPDATE SET
					value = EXCLUDED.value, source = 'auto', locked = false, updated_at = NOW()
				WHERE device_labels.locked = false
				  AND (device_labels.value IS DISTINCT FROM EXCLUDED.value
				       OR device_labels.source IS DISTINCT FROM 'auto')
			`, info.DeviceID, lanID)
			if err != nil {
				return err
			}
			updated, err := res.RowsAffected()
			if err != nil {
				return err
			}
			result.Updated += int(updated)
			*changed = *changed || updated > 0
		}
		return nil
	})
	if err != nil {
		return LANClusterResult{}, err
	}
	return result, nil
}

func readLANClusterCandidates(ctx context.Context, tx *sql.Tx) ([]DeviceNetworkInfo, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT device_id, gateway_mac, bssid, lan_ip, lan_cidr, public_ip,
		       net_type, is_metered, is_roaming, updated_at
		FROM fleet.device_network ORDER BY device_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceNetworkInfo
	for rows.Next() {
		var info DeviceNetworkInfo
		var gatewayMAC, bssid, lanIP, lanCIDR, publicIP sql.NullString
		if err := rows.Scan(&info.DeviceID, &gatewayMAC, &bssid, &lanIP, &lanCIDR, &publicIP,
			&info.NetType, &info.IsMetered, &info.IsRoaming, &info.UpdatedAt); err != nil {
			return nil, err
		}
		info.GatewayMAC, info.BSSID = gatewayMAC.String, bssid.String
		info.LANIP, info.LANCIDR, info.PublicIP = lanIP.String, lanCIDR.String, publicIP.String
		out = append(out, info)
	}
	return out, rows.Err()
}

func (s *MockStore) ClusterLANLabels(ctx context.Context) (LANClusterResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := s.labelKeys[lanLabelKey]
	k.Key = lanLabelKey
	k.Kind = LabelKindSystem
	k.Description = "Auto LAN cluster from network fingerprint"
	s.labelKeys[lanLabelKey] = k

	result := LANClusterResult{}
	now := time.Now()
	for _, info := range s.networkInfo {
		lanID, ok := lanIDFromNetworkInfo(info)
		if !ok {
			result.SkippedEmpty++
			continue
		}
		if err := s.validateControlledLabelValue(lanLabelKey, lanID); err != nil {
			return LANClusterResult{}, err
		}
		result.Matched++
		if s.deviceLabels[info.DeviceID] == nil {
			s.deviceLabels[info.DeviceID] = map[string]DeviceLabel{}
		}
		old, exists := s.deviceLabels[info.DeviceID][lanLabelKey]
		if exists && old.Locked {
			result.SkippedLocked++
			continue
		}
		if !exists || old.Value != lanID || old.Source != LabelSourceAuto {
			result.Updated++
		}
		s.deviceLabels[info.DeviceID][lanLabelKey] = DeviceLabel{
			DeviceID:  info.DeviceID,
			Key:       lanLabelKey,
			Value:     lanID,
			Source:    LabelSourceAuto,
			Locked:    false,
			UpdatedAt: now,
		}
	}
	return result, nil
}

func requireLANID(info DeviceNetworkInfo) string {
	lanID, ok := lanIDFromNetworkInfo(info)
	if !ok {
		panic(fmt.Sprintf("missing LAN fingerprint for %s", info.DeviceID))
	}
	return lanID
}
