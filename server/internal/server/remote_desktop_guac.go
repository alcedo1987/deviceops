package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/guac"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/tunnel"
)

const (
	guacProtocolVNC                    = "vnc"
	remoteDesktopProtocolInvalidReason = "REMOTE_DESKTOP_PROTOCOL_INVALID"
	rdGuacConnectTimeout               = 30 * time.Second
	rdReconnectWait                    = 3 * time.Second
)

var errRDSessionInactive = errors.New("remote desktop session is no longer active")

type remoteDesktopTunnel struct {
	*tunnel.Session
	released chan struct{}
}

// serveGuacConnection rechecks VNC readiness before allocating the device tunnel.
func (srv *Server) serveGuacConnection(w http.ResponseWriter, r *http.Request, sessionID, deviceID, protocol string) {
	ctx := r.Context()
	dev, err := srv.store.GetDevice(deviceID)
	if err != nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在: "+deviceID)
		return
	}
	if !validRemoteDesktopProtocol(protocol) {
		writeError(w, http.StatusForbidden, "SESSION_PROTOCOL_INVALID", "远程桌面会话协议身份无效")
		return
	}
	decision, allowed, gateErr := evaluateLifecycleAction(dev, capability.ActionRemoteDesktopVNC)
	if gateErr != nil {
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "评估远程桌面 capability 失败")
		return
	}
	if !allowed {
		now := time.Now()
		remoteDesktopGrants.revokeSession(sessionID)
		srv.teardownRDTunnel(sessionID)
		if err := srv.store.EndRemoteDesktopSession(ctx, sessionID, store.RemoteDesktopStatusDenied, decision.Reason, "", now, 0); err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", "远程桌面 capability 拒绝审计失败")
			return
		}
		writeRDVNCUnavailable(w, deviceID, decision)
		return
	}

	// 1) 取/分配只绑定该设备隧道的本地监听（同会话复用，幂等）。
	sess, err := srv.acquireRDTunnel(ctx, sessionID, deviceID)
	if err != nil {
		if errors.Is(err, errRDSessionInactive) {
			writeError(w, http.StatusUnauthorized, "SESSION_EXPIRED", "远程桌面会话已结束")
			return
		}
		if err == tunnel.ErrDeviceNotConnected {
			writeError(w, http.StatusServiceUnavailable, "DEVICE_TUNNEL_DOWN", "目标终端隧道未在线，无法建立远程桌面")
			return
		}
		writeError(w, http.StatusInternalServerError, "TUNNEL_ERROR", "分配隧道失败")
		return
	}
	host, port, err := net.SplitHostPort(sess.LocalAddr())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TUNNEL_ERROR", "解析隧道地址失败")
		return
	}
	// guacd 与 relay 不同网络命名空间时（如 guacd 在 Docker），用配置的可达主机替代回环
	// （端口不变,仍是该会话独立监听;RV-20260614-RD-05）。
	if srv.guacRelayHost != "" {
		host = srv.guacRelayHost
	}

	// 2) 过期时刻取自会话审计（与会话 TTL 对齐），保证 guac 连接不超过会话生命周期。
	expMs := time.Now().Add(rdSessionTTL).UnixMilli()
	username := "operator"
	if rdsess, _ := srv.store.GetRemoteDesktopSession(ctx, sessionID); rdsess != nil {
		if rdsess.ExpiresAt != nil {
			expMs = rdsess.ExpiresAt.UnixMilli()
		}
		if rdsess.InitiatorUsername != "" {
			username = rdsess.InitiatorUsername
		}
	}

	// 3) 构造一次性 Guacamole 连接（目标 = relay 本地监听，仅通向该设备）。
	connName := "rd-" + sessionID
	params := map[string]string{
		"hostname": host,
		"port":     port,
	}
	message := "Guacamole VNC 连接已签发"
	payload := guac.AuthPayload{
		Username: username,
		Expires:  expMs,
		Connections: map[string]guac.Connection{
			connName: {Protocol: guacProtocolVNC, Parameters: params},
		},
	}
	data, err := srv.guacEncoder.Encode(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "GUAC_ENCODE_ERROR", "生成 Guacamole 连接失败")
		return
	}
	authToken, err := srv.guacIssuer.IssueToken(ctx, data)
	if err != nil {
		writeError(w, http.StatusBadGateway, "GUAC_ISSUE_ERROR", "Guacamole 未就绪或签发失败")
		return
	}

	clientURL := guac.ClientURL(srv.guacBaseURL, connName, authToken)
	if capability.NormalizePlatform(deviceLifecycleFacts(dev).Platform) == capability.PlatformAndroid &&
		hasAndroidRemoteAssistance(dev) {
		clientURL += "&deviceops_android_controls=" + url.QueryEscape(guac.ClientID(connName))
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": sessionID,
		"url":        clientURL,
		"status":     store.RemoteDesktopStatusActive,
		"message":    message,
	})
}

func hasAndroidRemoteAssistance(dev *device.Device) bool {
	for _, feature := range dev.Capabilities.SupportedFeatures {
		if strings.TrimSpace(feature) == string(capability.FeatureAndroidRemoteAssistance) {
			return true
		}
	}
	return false
}

// acquireRDTunnel：取该会话已分配的 relay 监听；无则分配并登记（同会话幂等）。
func (srv *Server) acquireRDTunnel(ctx context.Context, sessionID, deviceID string) (*tunnel.Session, error) {
	srv.rdTunnelsMu.Lock()
	defer srv.rdTunnelsMu.Unlock()
	if s, ok := srv.rdTunnels[sessionID]; ok {
		return s.Session, nil
	}
	audit, err := srv.store.GetRemoteDesktopSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if audit == nil || audit.Status != store.RemoteDesktopStatusActive || audit.DeviceID != deviceID {
		return nil, errRDSessionInactive
	}
	now := time.Now()
	if audit.ConfirmedAt != nil && !now.Before(audit.ConfirmedAt.Add(rdNonceTTL)) {
		if err := srv.endRDWithoutTunnel(ctx, audit, now); err != nil {
			return nil, err
		}
		return nil, errRDSessionInactive
	}
	s, err := srv.tunnelRelay.AllocateSession(sessionID, deviceID)
	if err != nil {
		return nil, err
	}
	srv.rdTunnels[sessionID] = &remoteDesktopTunnel{Session: s, released: make(chan struct{})}
	go srv.endRDOnClientExit(s, audit.ConfirmedAt)
	return s, nil
}

// endRDOnClientExit keeps the audit row and frees the device for a new confirmation.
// The store's conditional update preserves a concurrent manual end, takeover or expiry.
func (srv *Server) endRDOnClientExit(s *tunnel.Session, confirmedAt *time.Time) {
	endedAt, hadClient := s.WaitForClientExit(rdGuacConnectTimeout)
	if endedAt.IsZero() {
		return
	}
	remoteDesktopGrants.revokeSession(s.ID)
	// Stop the listener and clear the device badge before releasing the database slot.
	_ = s.Close()
	defer srv.teardownRDTunnel(s.ID)

	reason := store.RemoteDesktopReasonDisconnect
	if !hadClient {
		reason = store.RemoteDesktopReasonNoClient
	}
	var durationMs int64
	if confirmedAt != nil {
		durationMs = max(0, endedAt.Sub(*confirmedAt).Milliseconds())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	for range 3 {
		err = srv.store.EndRemoteDesktopSession(ctx, s.ID, store.RemoteDesktopStatusEnded, reason, "", endedAt, durationMs)
		if err == nil {
			return
		}
		select {
		case <-time.After(200 * time.Millisecond):
		case <-ctx.Done():
			log.Printf("远程桌面会话 %s 断开审计写入失败: %v", s.ID, err)
			return
		}
	}
	log.Printf("远程桌面会话 %s 断开审计写入失败: %v", s.ID, err)
}

// teardownRDTunnel：拆该会话的 relay 监听（结束/过期/被接管时调；无 relay 或无监听则 no-op）。
func (srv *Server) teardownRDTunnel(sessionID string) {
	srv.rdTunnelsMu.Lock()
	s := srv.rdTunnels[sessionID]
	delete(srv.rdTunnels, sessionID)
	srv.rdTunnelsMu.Unlock()
	if s != nil {
		_ = s.Close()
		close(s.released)
	}
}

// endRDWithoutTunnel runs with rdTunnelsMu held, so an unused grant cannot race
// its retirement by allocating a listener.
func (srv *Server) endRDWithoutTunnel(ctx context.Context, session *store.RemoteDesktopSession, now time.Time) error {
	durationMs := max(0, now.Sub(*session.ConfirmedAt).Milliseconds())
	if err := srv.store.EndRemoteDesktopSession(ctx, session.ID, store.RemoteDesktopStatusEnded,
		store.RemoteDesktopReasonNoClient, "", now, durationMs); err != nil {
		return err
	}
	remoteDesktopGrants.revokeSession(session.ID)
	return nil
}

// Reclaim a confirmation that never allocated a viewer tunnel, or give the
// original operator's previous viewer time to finish disconnecting.
func (srv *Server) activeRDSession(ctx context.Context, deviceID, reconnectUserID string) (*store.RemoteDesktopSession, error) {
	active, err := srv.store.GetActiveRemoteDesktopSessionForDevice(ctx, deviceID)
	if err != nil || active == nil {
		return active, err
	}
	sameOperator := reconnectUserID != "" && active.InitiatorUserID == reconnectUserID
	srv.rdTunnelsMu.Lock()
	s := srv.rdTunnels[active.ID]
	if s == nil && active.ConfirmedAt != nil && srv.remoteDesktopGuacReady() {
		wait := rdNonceTTL
		if sameOperator {
			wait = rdReconnectWait
		}
		now := time.Now()
		if !now.Before(active.ConfirmedAt.Add(wait)) {
			err = srv.endRDWithoutTunnel(ctx, active, now)
			srv.rdTunnelsMu.Unlock()
			if err != nil {
				return nil, err
			}
			return srv.store.GetActiveRemoteDesktopSessionForDevice(ctx, deviceID)
		}
	}
	srv.rdTunnelsMu.Unlock()
	if !sameOperator {
		return active, nil
	}
	if s != nil {
		timer := time.NewTimer(rdReconnectWait)
		defer timer.Stop()
		select {
		case <-s.released:
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return srv.store.GetActiveRemoteDesktopSessionForDevice(ctx, deviceID)
}
