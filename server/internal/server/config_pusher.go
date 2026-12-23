package server

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const defaultP2PConfigPushInterval = 30 * time.Second

const p2pConfigCapability = "p2p_config"

type P2PConfigPusher struct {
	store    store.Store
	connMgr  *ConnectionManager
	interval time.Duration

	lastByDevice map[string]store.P2PConfig
}

type p2pConfigPushPayload struct {
	Kind                    string  `json:"kind"`
	SeedingTTLSeconds       int     `json:"seeding_ttl_seconds"`
	MaxShareRatio           float64 `json:"max_share_ratio"`
	CellularSeedingEnabled  bool    `json:"cellular_seeding_enabled"`
	MaxUploadKbps           int     `json:"max_upload_kbps"`
	P2PEnabled              bool    `json:"p2p_enabled"`
	SeedingEnabled          bool    `json:"seeding_enabled"`
	MaxUploadPeers          int     `json:"max_upload_peers"`
	LANUploadEnabled        bool    `json:"lan_upload_enabled"`
	WANUploadEnabled        bool    `json:"wan_upload_enabled"`
	CellularDownloadEnabled bool    `json:"cellular_download_enabled"`
	MinFileSizeMBForP2P     int     `json:"min_file_size_mb_for_p2p"`
}

func NewP2PConfigPusher(s store.Store, connMgr *ConnectionManager, interval time.Duration) *P2PConfigPusher {
	if interval <= 0 {
		interval = defaultP2PConfigPushInterval
	}
	return &P2PConfigPusher{store: s, connMgr: connMgr, interval: interval, lastByDevice: map[string]store.P2PConfig{}}
}

func (p *P2PConfigPusher) Run(ctx context.Context) {
	p.pushIfChanged(ctx)
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pushIfChanged(ctx)
		}
	}
}

func (p *P2PConfigPusher) pushIfChanged(ctx context.Context) {
	devices := p.connMgr.OnlineDevices()
	if len(devices) == 0 {
		return
	}
	gate, err := newLifecycleGate()
	if err != nil {
		log.Printf("[P2PConfigPusher] capability policy 初始化失败，本轮不推送: %v", err)
		return
	}

	pushed := 0
	for _, deviceID := range devices {
		dev, err := p.store.GetDevice(deviceID)
		if err != nil {
			log.Printf("[P2PConfigPusher] 查询设备 %s 能力失败: %v", deviceID, err)
			continue
		}
		// Phase B hard gate: audit mode must never enable P2P on a Windows
		// runtime that did not explicitly publish p2p_config.
		if !supportsP2PConfigPush(dev) {
			continue
		}
		decision, allowed := gate.Allows(capability.ActionP2PConfig, deviceLifecycleFacts(dev), time.Now())
		if !allowed {
			log.Printf("[P2PConfigPusher] capability 拒绝: device=%s reason=%s", deviceID, decision.Reason)
			continue
		}
		cfg, err := p.store.ResolveP2PPolicy(ctx, deviceID)
		if err != nil {
			log.Printf("[P2PConfigPusher] 解析设备 %s P2P 策略失败: %v", deviceID, err)
			continue
		}
		if last, ok := p.lastByDevice[deviceID]; ok && p2pConfigEqual(last, cfg) {
			continue
		}
		payload, err := json.Marshal(p2pConfigPushPayload{
			Kind:                    "p2p_seeding",
			SeedingTTLSeconds:       cfg.SeedingTTLSeconds,
			MaxShareRatio:           cfg.MaxShareRatio,
			CellularSeedingEnabled:  cfg.CellularSeedingEnabled,
			MaxUploadKbps:           cfg.MaxUploadKbps,
			P2PEnabled:              cfg.P2PEnabled,
			SeedingEnabled:          cfg.SeedingEnabled,
			MaxUploadPeers:          cfg.MaxUploadPeers,
			LANUploadEnabled:        cfg.LANUploadEnabled,
			WANUploadEnabled:        cfg.WANUploadEnabled,
			CellularDownloadEnabled: cfg.CellularDownloadEnabled,
			MinFileSizeMBForP2P:     cfg.MinFileSizeMBForP2P,
		})
		if err != nil {
			log.Printf("[P2PConfigPusher] 序列化设备 %s P2P 配置失败: %v", deviceID, err)
			continue
		}
		cmd := &v1.Command{
			DeviceId:       deviceID,
			CommandId:      uuid.New().String(),
			CommandType:    device.CommandTypeUpdateConfig,
			PayloadJson:    string(payload),
			IssuedAt:       time.Now().UnixMilli(),
			TimeoutSeconds: 10,
		}
		if p.connMgr.Send(deviceID, cmd) {
			p.lastByDevice[deviceID] = cfg
			pushed++
		}
	}
	if pushed > 0 {
		log.Printf("[P2PConfigPusher] P2P 配置已推送到 %d/%d 台在线设备", pushed, len(devices))
	}
}

func supportsP2PConfigPush(dev *device.Device) bool {
	if dev == nil {
		return false
	}
	for _, feature := range dev.Capabilities.SupportedFeatures {
		if strings.EqualFold(strings.TrimSpace(feature), p2pConfigCapability) {
			return true
		}
	}

	platform := strings.TrimSpace(dev.Platform)
	if platform == "" {
		platform = dev.Type
	}
	normalized := capability.NormalizePlatform(platform)
	lower := strings.ToLower(strings.TrimSpace(platform))
	isWindows := normalized == capability.PlatformWindows || strings.HasPrefix(lower, "windows")
	return !isWindows
}

func p2pConfigEqual(a, b store.P2PConfig) bool {
	return a.SeedingTTLSeconds == b.SeedingTTLSeconds &&
		a.MaxShareRatio == b.MaxShareRatio &&
		a.CellularSeedingEnabled == b.CellularSeedingEnabled &&
		a.MaxUploadKbps == b.MaxUploadKbps &&
		a.P2PEnabled == b.P2PEnabled &&
		a.SeedingEnabled == b.SeedingEnabled &&
		a.MaxUploadPeers == b.MaxUploadPeers &&
		a.LANUploadEnabled == b.LANUploadEnabled &&
		a.WANUploadEnabled == b.WANUploadEnabled &&
		a.CellularDownloadEnabled == b.CellularDownloadEnabled &&
		a.MinFileSizeMBForP2P == b.MinFileSizeMBForP2P
}
