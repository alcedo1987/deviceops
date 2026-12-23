// ============================================================
// remote_desktop_handler.go - 远程桌面会话鉴权/审计骨架（S1 · ADR-20260614-03 D1-D5/D8/D9）
// ============================================================
// 高危能力（远程控制终端）的后端闸门。本片只做【鉴权 + 会话生命周期 + 审计】，
// 隧道(D7)/guacd 部署/终端可见提示(D6)/双入口前端属 S2。
//
// 两步确认（D2，服务端强制，非仅前端弹窗）：
//   step1 发起 POST /api/v1/remote-desktop/sessions
//         → requireWrite(operator+) + requireLabels(标签 scope) 守门，违反 403 且【落 denied 审计】
//         → 通过则写 pending 审计行 + 返回 challenge id，【不签发可用会话】
//   step2 确认 POST /api/v1/remote-desktop/sessions/{id}/confirm （带 challenge id）
//         → 校验 challenge → 激活会话（pending→active）→ 签发会话短 token
//         → 复用 dashboard_share.go 的 token+nonce→HttpOnly cookie 范式，token【不入响应体/URL】
//
// 会话时限（D4）：默认 15min；延长 = 轻量再确认（POST .../extend，confirm=true 即续期，不重走两步）。
// 并发（D9）：同一终端单活跃会话，第二发起者得"忙"(409)；仅 admin 可强制接管，被踢会话置 ended-by-takeover。
// 审计（D5）：发起/confirm/结束/过期/越权-denied 均落 remote_desktop_sessions（append-only，发起者不可改删）。
// ============================================================

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
	"github.com/google/uuid"
)

const (
	// rdSessionCookieName：会话短 token 的 cookie 名（HttpOnly，仅 /remote-desktop 路径）。
	rdSessionCookieName = "rd_session_token"
	// rdSessionTTL：会话默认时限（D4 = 15min）。
	rdSessionTTL = 15 * time.Minute
	// rdChallengeTTL：两步确认 challenge 存活上限（短命，正常立即 confirm）。
	rdChallengeTTL = 2 * time.Minute
	// rdNonceTTL：一次性 nonce→cookie 交接存活上限。
	rdNonceTTL = 2 * time.Minute
)

// ─── 进程内存 grant 状态（复用 dashboard_share.go 的 nonce→cookie 范式）─────────

type rdChallengeEntry struct {
	sessionID string
	deviceID  string
	callerID  string // 绑定发起者：只有发起者本人能 confirm
	protocol  string // 发起时选定的会话身份；后续不得按 manifest 重新解释
	expiresAt time.Time
}

type rdNonceEntry struct {
	rawToken  string
	expiresAt time.Time
}

type rdSessionGrant struct {
	sessionID string
	deviceID  string
	protocol  string
	expiresAt time.Time
}

// remoteDesktopGrantHub：challenge（两步确认）+ nonce（token 交接）+ session（会话短 token）三类内存凭据。
type remoteDesktopGrantHub struct {
	mu         sync.Mutex
	challenges map[string]rdChallengeEntry // challenge_id → 待 confirm
	nonces     map[string]rdNonceEntry     // nonce → token 明文
	sessions   map[string]rdSessionGrant   // token_hash → 会话授权
}

func newRemoteDesktopGrantHub() *remoteDesktopGrantHub {
	return &remoteDesktopGrantHub{
		challenges: make(map[string]rdChallengeEntry),
		nonces:     make(map[string]rdNonceEntry),
		sessions:   make(map[string]rdSessionGrant),
	}
}

// remoteDesktopGrants：包级单例（handler 是 Server 方法、连接校验是自由函数，二者共享此状态）。
var remoteDesktopGrants = newRemoteDesktopGrantHub()

func (h *remoteDesktopGrantHub) issueChallenge(challengeID, sessionID, deviceID, callerID, protocol string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	h.challenges[challengeID] = rdChallengeEntry{sessionID: sessionID, deviceID: deviceID, callerID: callerID, protocol: protocol, expiresAt: now.Add(rdChallengeTTL)}
}

// consumeChallenge：一次性消费 challenge —— 命中且未过期且 session/caller 匹配则作废并放行。
// 不匹配/过期/重放一律失败（D8③：未 confirm 直接索要会话拒）。
func (h *remoteDesktopGrantHub) consumeChallenge(challengeID, sessionID, callerID string, now time.Time) (string, bool) {
	if challengeID == "" {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	e, ok := h.challenges[challengeID]
	if !ok {
		return "", false
	}
	delete(h.challenges, challengeID) // 立即作废，无论后续校验是否通过（防重放）
	if now.After(e.expiresAt) || e.sessionID != sessionID || e.callerID != callerID {
		return "", false
	}
	if !validRemoteDesktopProtocol(e.protocol) {
		return "", false
	}
	return e.protocol, true
}

// issueSessionGrant：登记会话短 token（token_hash → 会话授权）+ 生成一次性 nonce→token 明文映射。
func (h *remoteDesktopGrantHub) issueSessionGrant(nonce, rawToken, tokenHash, sessionID, deviceID, protocol string, now, expiresAt time.Time) bool {
	if !validRemoteDesktopProtocol(protocol) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	h.sessions[tokenHash] = rdSessionGrant{sessionID: sessionID, deviceID: deviceID, protocol: protocol, expiresAt: expiresAt}
	h.nonces[nonce] = rdNonceEntry{rawToken: rawToken, expiresAt: now.Add(rdNonceTTL)}
	return true
}

func validRemoteDesktopProtocol(protocol string) bool {
	return protocol == guacProtocolVNC
}

func (h *remoteDesktopGrantHub) consumeNonce(nonce string, now time.Time) (string, bool) {
	if nonce == "" {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	e, ok := h.nonces[nonce]
	if !ok {
		return "", false
	}
	delete(h.nonces, nonce)
	if _, valid := h.sessions[hashToken(e.rawToken)]; !valid {
		return "", false
	}
	return e.rawToken, true
}

// validateSessionToken：校验会话短 token（hash）→ 命中且未过期返回会话授权。
// 过期 token → ok=false（D8④：过期会话 token 断开）。
func (h *remoteDesktopGrantHub) validateSessionToken(tokenHash string, now time.Time) (rdSessionGrant, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.sessions[tokenHash]
	if !ok {
		return rdSessionGrant{}, false
	}
	if now.After(g.expiresAt) {
		return g, false // 返回 grant 便于调用方据 sessionID 落"过期"审计，但判定为失效
	}
	return g, true
}

// extendSessionGrant：续期会话 token（D4 轻量再确认），按 sessionID 找到对应 token 授权并延后过期。
func (h *remoteDesktopGrantHub) extendSessionGrant(sessionID string, expiresAt time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, g := range h.sessions {
		if g.sessionID == sessionID {
			g.expiresAt = expiresAt
			h.sessions[k] = g
		}
	}
}

// revokeSession：吊销某会话的所有短 token（结束/接管时调用）。
func (h *remoteDesktopGrantHub) revokeSession(sessionID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, g := range h.sessions {
		if g.sessionID == sessionID {
			delete(h.sessions, k)
		}
	}
}

func (h *remoteDesktopGrantHub) sweepLocked(now time.Time) {
	for k, e := range h.challenges {
		if now.After(e.expiresAt) {
			delete(h.challenges, k)
		}
	}
	for k, e := range h.nonces {
		if now.After(e.expiresAt) {
			delete(h.nonces, k)
		}
	}
	for k, g := range h.sessions {
		if now.After(g.expiresAt) {
			delete(h.sessions, k)
		}
	}
}

// ─── 审计辅助 ────────────────────────────────────────────

func rdClientIP(r *http.Request) string {
	if ip := clientIP(r); ip != nil {
		return ip.String()
	}
	return ""
}

func rdLabelScopeJSON(labels []store.DeviceLabel) string {
	b, err := json.Marshal(labels)
	if err != nil || len(b) == 0 {
		return "[]"
	}
	return string(b)
}

// auditDenied：落一条 denied 审计行（发起被拒也留痕，D5）。caller 可能为 nil（受信通道）。
func (srv *Server) auditDenied(r *http.Request, caller *store.User, deviceID, entry, scopeJSON, reason string) {
	id := uuid.New().String()
	uid, uname := "", "(unauthenticated)"
	if caller != nil {
		uid, uname = caller.ID, caller.Username
	}
	sess := store.RemoteDesktopSession{
		ID:                id,
		InitiatorUserID:   uid,
		InitiatorUsername: uname,
		DeviceID:          deviceID,
		LabelScopeJSON:    scopeJSON,
		Entry:             entry,
		ClientIP:          rdClientIP(r),
		Status:            store.RemoteDesktopStatusDenied,
		EndReason:         reason,
	}
	// 审计写失败不阻断响应（此处无 logger，沉默失败与既有 handler 同档）。
	_ = srv.store.CreateRemoteDesktopSession(r.Context(), sess)
}

// normalizeEntry：入口仅 dashboard|chat，缺省 dashboard。
func normalizeEntry(s string) string {
	switch strings.TrimSpace(s) {
	case "chat":
		return "chat"
	case "", "dashboard":
		return "dashboard"
	default:
		return ""
	}
}

func writeRDVNCUnavailable(w http.ResponseWriter, deviceID string, decision capability.Decision) {
	message := "该终端当前无法使用远程桌面，请核对终端配置后重试。"
	switch decision.Reason {
	case capability.ReasonFeatureMissing:
		switch decision.Platform {
		case capability.PlatformLinux:
			message = "Linux 远程协助尚未授权或授权已结束。请在 Linux 本机的远程协助窗口允许屏幕共享和控制，再刷新设备页。"
		case capability.PlatformMacOS, capability.PlatformAndroid:
			message = "远程协助尚未授权或授权已结束。请在终端开启远程协助并确认系统授权，再刷新设备页。"
		default:
			message = "终端的远程桌面尚未就绪。请确认远程桌面服务已开启，再刷新设备页。"
		}
	case capability.ReasonManifestStale:
		message = "远程桌面状态已过期。请等待终端上报后刷新设备页。"
	}
	writeJSON(w, http.StatusConflict, map[string]interface{}{
		"error": "COMMAND_UNSUPPORTED", "reason": decision.Reason,
		"device_id": deviceID, "action": decision.Action, "message": message,
	})
}

type jarvisRemoteSelectionReference struct {
	ThreadID string `json:"thread_id"`
	Ordinal  int64  `json:"ordinal"`
}

func (srv *Server) requireActiveJarvisRemoteSelection(w http.ResponseWriter, r *http.Request, selection jarvisRemoteSelectionReference, deviceID string) string {
	pg, ok := srv.jarvisAgentStore().(*store.PGStore)
	if !ok || pg == nil {
		writeError(w, http.StatusConflict, "SELECTION_STALE", "选台结果已失效，请重新查询后选台。")
		return ""
	}
	if srv.jarvisBuddy == nil {
		writeJarvisAgentError(w, store.ErrRBACPolicyUnavailable)
		return ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var turnID string
	err := srv.withJarvisConsoleAccess(ctx, r, selection.ThreadID, true, func(accessCtx context.Context, access jarvisConsoleAccess) error {
		if access.deviceErr != nil || access.remoteErr != nil {
			return store.ErrRBACPolicyUnavailable
		}
		if !access.device || !access.remote {
			return store.ErrJarvisAgentForbidden
		}
		id, plan, err := pg.JarvisRemoteSelectionPlan(accessCtx, access.actor, selection.ThreadID, selection.Ordinal, deviceID)
		if err != nil {
			return err
		}
		result, err := srv.executeJarvisReporting(accessCtx, access.actor, plan.Query(), plan.Scope(), id)
		if err != nil {
			return err
		}
		if len(result.Rows) != 1 || result.Rows[0]["device_id"] != deviceID {
			return store.ErrJarvisAgentConflict
		}
		turnID = id
		return nil
	})
	if errors.Is(err, store.ErrJarvisAgentConflict) || errors.Is(err, store.ErrJarvisAgentNotFound) {
		writeError(w, http.StatusConflict, "SELECTION_STALE", "选台结果已失效或目标设备不满足当前查询条件，请重新查询后选台。")
		return ""
	}
	if err != nil {
		writeJarvisAgentError(w, err)
		return ""
	}
	return turnID
}

// ─── step1 发起：POST /api/v1/remote-desktop/sessions ─────
func (srv *Server) handleRemoteDesktopInitiate(w http.ResponseWriter, r *http.Request) {
	dashboard := dashboardManagementRoute(r) == managementRemoteInitiate
	var body struct {
		DeviceID  string                          `json:"device_id"`
		Entry     string                          `json:"entry"`
		Selection *jarvisRemoteSelectionReference `json:"selection"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体解析失败")
		return
	}
	deviceID := strings.TrimSpace(body.DeviceID)
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "DEVICE_REQUIRED", "必须指定 device_id")
		return
	}
	entry := normalizeEntry(body.Entry)
	if entry == "" || dashboard && entry != "dashboard" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "entry 仅支持: dashboard / chat")
		return
	}
	pg, live := srv.store.(*store.PGStore)
	var canTakeover bool
	if live {
		var allowed bool
		var err error
		allowed, canTakeover, err = rdTargetAuthority(r, pg, deviceID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "远程桌面授权暂不可验证")
			return
		}
		if !allowed {
			srv.auditDenied(r, UserFromContext(r), deviceID, entry, "{}", store.RemoteDesktopReasonDenyScope)
			writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
			return
		}
	}
	var selectionTurnID string
	if selection := body.Selection; selection != nil {
		if !dashboard || !jarvisUUID(selection.ThreadID) || selection.Ordinal < 1 || selection.Ordinal > jarvisAgentMaxSafeInt {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "选台引用无效")
			return
		}
		selectionTurnID = srv.requireActiveJarvisRemoteSelection(w, r, *selection, deviceID)
		if selectionTurnID == "" {
			return
		}
	}

	dev, err := srv.store.GetDevice(deviceID)
	if err != nil || dev == nil {
		if dashboard {
			writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
			return
		}
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在: "+deviceID)
		return
	}
	labels, err := srv.labelsForDeviceAuth(r.Context(), dev)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询设备标签失败")
		return
	}
	scopeJSON := rdLabelScopeJSON(labels)
	caller := UserFromContext(r)
	p := principalFromRequest(r)
	if !live {
		canTakeover = p.role == "admin"
	}

	if !live && !p.canWrite() {
		srv.auditDenied(r, caller, deviceID, entry, scopeJSON, store.RemoteDesktopReasonDenyViewer)
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无写操作权限（需 operator 或 admin 角色）")
		return
	}
	if !live && !p.canAccessByLabels(labels) {
		srv.auditDenied(r, caller, deviceID, entry, scopeJSON, store.RemoteDesktopReasonDenyScope)
		if dashboard {
			writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
			return
		}
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无匹配标签授权（标签 scope 外）")
		return
	}
	if dev.Status == device.StatusOffline || dashboard && dev.Status != device.StatusOnline {
		// RV-20260614-RD-01:离线虽属运营态(非越权),但发起失败也须留痕,便于审计"为何起不来"。
		srv.auditDenied(r, caller, deviceID, entry, scopeJSON, store.RemoteDesktopReasonDenyOffline)
		writeError(w, http.StatusConflict, "DEVICE_OFFLINE", "设备 "+deviceID+" 不在线，无法发起远程桌面")
		return
	}
	decision, allowed, gateErr := evaluateLifecycleAction(dev, capability.ActionRemoteDesktopVNC)
	if gateErr != nil {
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "评估远程桌面 capability 失败")
		return
	}
	if !allowed {
		srv.auditDenied(r, caller, deviceID, entry, scopeJSON, decision.Reason)
		writeRDVNCUnavailable(w, deviceID, decision)
		return
	}

	uid, uname := "", ""
	if caller != nil {
		uid, uname = caller.ID, caller.Username
	}
	// D9 并发：非 admin 遇到目标终端已有活跃会话 → "忙"。admin 放行（可在 confirm 时接管）。
	active, err := srv.activeRDSession(r.Context(), deviceID, uid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询活跃会话失败")
		return
	}
	if active != nil && !canTakeover {
		srv.auditDenied(r, caller, deviceID, entry, scopeJSON, store.RemoteDesktopReasonDenyBusy)
		writeError(w, http.StatusConflict, "SESSION_BUSY", "目标终端已有活跃远程桌面会话（仅 admin 可强制接管）")
		return
	}

	// 通过：先生成 challenge，成功写入 pending 审计行后再登记。
	challengeID, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 challenge 失败")
		return
	}
	pending := store.RemoteDesktopSession{
		ID:                uuid.NewString(),
		InitiatorUserID:   uid,
		InitiatorUsername: uname,
		DeviceID:          deviceID,
		LabelScopeJSON:    scopeJSON,
		Entry:             entry,
		ClientIP:          rdClientIP(r),
		Status:            store.RemoteDesktopStatusPending,
	}
	sessionID := pending.ID
	if selectionTurnID == "" {
		err = srv.store.CreateRemoteDesktopSession(r.Context(), pending)
	} else {
		// The selection verifier requires a PGStore. The dashboard write
		// lease still covers this insert and excludes newer console turns.
		sessionID, err = srv.store.(*store.PGStore).CreateJarvisRemoteDesktopSession(r.Context(), selectionTurnID, pending)
	}
	if errors.Is(err, store.ErrRemoteDesktopSelectionUsed) {
		writeError(w, http.StatusConflict, "SELECTION_USED", "本轮选台已发起预检，请重新查询后选台。")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "创建会话审计失败")
		return
	}
	challengeCaller := uid
	if dashboard {
		challengeCaller += "\x00" + credentialDigest(r)
	}
	remoteDesktopGrants.issueChallenge(challengeID, sessionID, deviceID, challengeCaller, guacProtocolVNC, time.Now())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":         sessionID,
		"challenge_id":       challengeID,
		"status":             store.RemoteDesktopStatusPending,
		"device":             map[string]string{"id": dev.ID, "name": dev.Name},
		"entry":              entry,
		"takeover_available": active != nil, // admin 可在 confirm 带 takeover=true 强制接管
		"expires_in_seconds": int(rdChallengeTTL.Seconds()),
		"message":            "已发起，待二次确认（confirm）方签发会话",
	})
}

// ─── step2 确认：POST /api/v1/remote-desktop/sessions/{id}/confirm ─────
func (srv *Server) handleRemoteDesktopConfirm(w http.ResponseWriter, r *http.Request) {
	dashboard := dashboardManagementRoute(r) == managementRemoteConfirm
	sessionID := r.PathValue("session_id")
	var body struct {
		ChallengeID string `json:"challenge_id"`
		Takeover    bool   `json:"takeover"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体解析失败")
		return
	}

	sess, err := srv.store.GetRemoteDesktopSession(r.Context(), sessionID)
	if err != nil || sess == nil {
		writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在")
		return
	}
	if dashboard {
		if caller := UserFromContext(r); caller == nil || caller.ID != sess.InitiatorUserID {
			writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在")
			return
		}
	}
	if !dashboard && sess.Status != store.RemoteDesktopStatusPending {
		writeError(w, http.StatusConflict, "SESSION_NOT_PENDING", "会话非待确认状态，无法 confirm")
		return
	}

	dev, ok := srv.scopedDevice(w, r, sess.DeviceID)
	if !ok {
		return
	}
	if dashboard {
		if sess.Status != store.RemoteDesktopStatusPending {
			writeError(w, http.StatusConflict, "SESSION_NOT_PENDING", "会话非待确认状态，无法 confirm")
			return
		}
		if dev.Status == device.StatusOffline {
			writeError(w, http.StatusConflict, "DEVICE_OFFLINE", "设备已离线")
			return
		}
	}
	caller := UserFromContext(r)
	var canTakeover bool
	if pg, ok := srv.store.(*store.PGStore); ok {
		allowed, takeover, err := rdTargetAuthority(r, pg, sess.DeviceID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "远程桌面授权暂不可验证")
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在")
			return
		}
		canTakeover = takeover
	} else {
		p := principalFromRequest(r)
		if !p.canWrite() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "无写操作权限")
			return
		}
		canTakeover = p.role == "admin"
	}
	callerID := ""
	if caller != nil {
		callerID = caller.ID
	}
	if dashboard {
		callerID += "\x00" + credentialDigest(r)
	}
	// D8③：未 confirm（无有效 challenge）直接索要会话 → 拒。challenge 绑定 session + 发起者。
	protocol, challengeOK := remoteDesktopGrants.consumeChallenge(body.ChallengeID, sessionID, callerID, time.Now())
	if !challengeOK {
		writeError(w, http.StatusForbidden, "CHALLENGE_INVALID", "二次确认校验失败（challenge 无效/过期/不匹配）")
		return
	}

	// D9 并发：confirm 时再判活跃会话（权威闸）。
	takeover := body.Takeover && canTakeover
	reconnectUserID := sess.InitiatorUserID
	if takeover {
		reconnectUserID = ""
	}
	active, err := srv.activeRDSession(r.Context(), sess.DeviceID, reconnectUserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询活跃会话失败")
		return
	}
	now := time.Now()
	if active != nil && active.ID != sessionID {
		if !takeover {
			// 非 admin / 未请求接管 → 忙。把本 pending 行收口为 denied:busy。
			_ = srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusDenied,
				store.RemoteDesktopReasonDenyBusy, "", now, 0)
			writeError(w, http.StatusConflict, "SESSION_BUSY", "目标终端已有活跃会话（仅 admin 可带 takeover=true 接管）")
			return
		}
		// admin 强制接管：被踢会话置 ended-by-takeover（接管入审计，记录接管方会话 id）。
		var prevDur int64
		if active.ConfirmedAt != nil {
			prevDur = now.Sub(*active.ConfirmedAt).Milliseconds()
		}
		if err := srv.store.EndRemoteDesktopSession(r.Context(), active.ID, store.RemoteDesktopStatusEnded,
			store.RemoteDesktopReasonTakeover, sessionID, now, prevDur); err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", "接管旧会话失败")
			return
		}
		remoteDesktopGrants.revokeSession(active.ID)
		srv.teardownRDTunnel(active.ID) // 被接管会话的隧道一并拆
	}

	// 激活：pending→active，设置 confirmed_at + expires_at（D4 TTL）。
	expiresAt := now.Add(rdSessionTTL)
	if err := srv.store.ActivateRemoteDesktopSession(r.Context(), sessionID, now, expiresAt); err != nil {
		if err == store.ErrRemoteDesktopBusy {
			_ = srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusDenied,
				store.RemoteDesktopReasonDenyBusy, "", now, 0)
			writeError(w, http.StatusConflict, "SESSION_BUSY", "目标终端已有活跃会话")
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "激活会话失败")
		return
	}

	// 签发会话短 token：复用 token+nonce→HttpOnly cookie 范式，token【不入响应体/URL】。
	raw, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成会话 token 失败")
		return
	}
	nonce, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 nonce 失败")
		return
	}
	if !remoteDesktopGrants.issueSessionGrant(nonce, raw, hashToken(raw), sessionID, sess.DeviceID, protocol, now, expiresAt) {
		_ = srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusDenied,
			remoteDesktopProtocolInvalidReason, "", now, 0)
		writeError(w, http.StatusForbidden, "SESSION_PROTOCOL_INVALID", "远程桌面会话协议身份无效")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":         sessionID,
		"status":             store.RemoteDesktopStatusActive,
		"connect_url":        "/remote-desktop/connect?grant=" + nonce, // 一次性 nonce 深链；token 明文不在此
		"expires_at":         expiresAt,
		"expires_in_seconds": int(rdSessionTTL.Seconds()),
		"message":            "会话已签发（token 经一次性 nonce 换 HttpOnly cookie，不在响应体）",
	})
}

// ─── nonce→cookie 交接：GET /remote-desktop/connect?grant=<nonce> ─────
// 浏览器持深链首访：校验作废 nonce → Set-Cookie(HttpOnly) → 返回连接占位（S2 接隧道）。
func (srv *Server) handleRemoteDesktopConnect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	browser := strings.Contains(r.Header.Get("Accept"), "text/html")
	nonce := r.URL.Query().Get("grant")
	raw, ok := remoteDesktopGrants.consumeNonce(nonce, time.Now())
	if !ok {
		if browser {
			webui.Page(w, r, http.StatusUnauthorized, "remote-expired")
			return
		}
		writeError(w, http.StatusUnauthorized, "GRANT_INVALID", "连接凭据无效或已过期")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     rdSessionCookieName,
		Value:    raw,
		Path:     "/remote-desktop",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(rdSessionTTL.Seconds()),
		Secure:   dashboardRequestSecure(r),
	})
	// 浏览器(Accept: text/html)→ 返回桥接页:用刚下发的 cookie 拉 /connection 拿 Guacamole URL 并跳转(S2b)。
	// 非浏览器/程序化调用 → 保持 S1/S2a 的 JSON 契约(既有测试依赖),token 不回显。
	if browser {
		grant, ok := remoteDesktopGrants.validateSessionToken(hashToken(raw), time.Now())
		if !ok {
			webui.Page(w, r, http.StatusUnauthorized, "remote-expired")
			return
		}
		w.Header().Set("Location", "/remote-desktop/sessions/"+url.PathEscape(grant.sessionID)+"/bridge")
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "connected",
		"message": "会话 cookie 已下发；浏览器请用 text/html 进入桥接页",
	})
}

// The browser drops the spent nonce before loading any scripts. A session
// cookie alone cannot open a bridge for a different device session.
func (srv *Server) handleRemoteDesktopBridge(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(rdSessionCookieName)
	if err == nil && cookie.Value != "" {
		grant, ok := remoteDesktopGrants.validateSessionToken(hashToken(cookie.Value), time.Now())
		if ok && grant.sessionID == r.PathValue("session_id") {
			webui.Page(w, r, http.StatusOK, "remote")
			return
		}
	}
	webui.Page(w, r, http.StatusUnauthorized, "remote-expired")
}

// ─── 连接校验：GET /remote-desktop/sessions/{id}/connection ─────
// 未来 Guacamole 前端据 cookie 取连接 scope。过期会话 token → 401 且落"过期"审计（D8④）。
func (srv *Server) handleRemoteDesktopConnection(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	c, err := r.Cookie(rdSessionCookieName)
	if err != nil || c.Value == "" {
		writeError(w, http.StatusUnauthorized, "NO_SESSION_TOKEN", "缺会话 token")
		return
	}
	now := time.Now()
	grant, ok := remoteDesktopGrants.validateSessionToken(hashToken(c.Value), now)
	if grant.sessionID != "" && grant.sessionID != sessionID {
		writeError(w, http.StatusForbidden, "SESSION_MISMATCH", "会话 token 与目标会话不匹配")
		return
	}
	if !ok {
		// 过期/失效：若是过期，落"过期"审计、拆隧道并断开（D8④）。
		if grant.sessionID == sessionID {
			srv.expireRemoteDesktopSession(r, sessionID, now)
			remoteDesktopGrants.revokeSession(sessionID)
		}
		writeError(w, http.StatusUnauthorized, "SESSION_EXPIRED", "会话 token 已过期，连接断开")
		return
	}
	if !validRemoteDesktopProtocol(grant.protocol) {
		remoteDesktopGrants.revokeSession(sessionID)
		srv.teardownRDTunnel(sessionID)
		if err := srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusDenied,
			remoteDesktopProtocolInvalidReason, "", now, 0); err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", "远程桌面协议拒绝审计失败")
			return
		}
		writeError(w, http.StatusForbidden, "SESSION_PROTOCOL_INVALID", "远程桌面会话协议身份无效")
		return
	}
	if !srv.remoteDesktopGuacReady() {
		// 基础设施未配齐（S2a-1 或开发态）：保持 S1 占位行为，不破坏既有契约。
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"session_id": sessionID,
			"device_id":  grant.deviceID,
			"status":     store.RemoteDesktopStatusActive,
			"message":    "连接凭据有效（隧道/guacd 未配置，占位）",
		})
		return
	}
	// S2a-2：分配隧道并签发一次性 Guacamole VNC 连接。
	srv.serveGuacConnection(w, r, sessionID, grant.deviceID, grant.protocol)
}

// expireRemoteDesktopSession：把 active 会话标记为 expired 并落审计。
func (srv *Server) expireRemoteDesktopSession(r *http.Request, sessionID string, now time.Time) {
	sess, err := srv.store.GetRemoteDesktopSession(r.Context(), sessionID)
	if err != nil || sess == nil || sess.Status != store.RemoteDesktopStatusActive {
		return
	}
	var dur int64
	if sess.ConfirmedAt != nil {
		dur = now.Sub(*sess.ConfirmedAt).Milliseconds()
	}
	_ = srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusExpired,
		store.RemoteDesktopReasonExpire, "", now, dur)
	srv.teardownRDTunnel(sessionID)
}

// ─── 结束：POST /api/v1/remote-desktop/sessions/{id}/end ─────
func (srv *Server) handleRemoteDesktopEnd(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	sess, err := srv.store.GetRemoteDesktopSession(r.Context(), sessionID)
	if err != nil || sess == nil {
		writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在")
		return
	}
	if !srv.rdCallerCanManage(r, sess) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "仅发起者本人或 admin 可结束会话")
		return
	}
	if sess.Status != store.RemoteDesktopStatusActive && sess.Status != store.RemoteDesktopStatusPending {
		writeJSON(w, http.StatusOK, map[string]interface{}{"session_id": sessionID, "status": sess.Status, "message": "会话已是终态"})
		return
	}
	now := time.Now()
	var dur int64
	if sess.ConfirmedAt != nil {
		dur = now.Sub(*sess.ConfirmedAt).Milliseconds()
	}
	if err := srv.store.EndRemoteDesktopSession(r.Context(), sessionID, store.RemoteDesktopStatusEnded,
		store.RemoteDesktopReasonManual, "", now, dur); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "结束会话失败")
		return
	}
	remoteDesktopGrants.revokeSession(sessionID)
	srv.teardownRDTunnel(sessionID)
	writeJSON(w, http.StatusOK, map[string]interface{}{"session_id": sessionID, "status": store.RemoteDesktopStatusEnded, "message": "会话已结束"})
}

// ─── 延长（D4 轻量再确认）：POST /api/v1/remote-desktop/sessions/{id}/extend ─────
func (srv *Server) handleRemoteDesktopExtend(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("session_id")
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体解析失败")
		return
	}
	sess, err := srv.store.GetRemoteDesktopSession(r.Context(), sessionID)
	if err != nil || sess == nil {
		writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在")
		return
	}
	if !srv.rdCallerCanManage(r, sess) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "仅发起者本人或 admin 可续期会话")
		return
	}
	if sess.Status != store.RemoteDesktopStatusActive {
		writeError(w, http.StatusConflict, "SESSION_NOT_ACTIVE", "仅活跃会话可续期")
		return
	}
	// D4 延长 = 轻量再确认（不重走两步），但必须显式再确认。
	if !body.Confirm {
		writeError(w, http.StatusBadRequest, "RECONFIRM_REQUIRED", "续期需轻量再确认（confirm=true）")
		return
	}
	now := time.Now()
	if sess.ExpiresAt != nil && now.After(*sess.ExpiresAt) {
		// 已过期不可续期，置 expired 留痕。
		srv.expireRemoteDesktopSession(r, sessionID, now)
		remoteDesktopGrants.revokeSession(sessionID)
		writeError(w, http.StatusConflict, "SESSION_EXPIRED", "会话已过期，无法续期")
		return
	}
	expiresAt := now.Add(rdSessionTTL)
	ok, err := srv.store.ExtendRemoteDesktopSession(r.Context(), sessionID, expiresAt, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "续期失败")
		return
	}
	if !ok {
		writeError(w, http.StatusConflict, "SESSION_NOT_ACTIVE", "仅活跃会话可续期")
		return
	}
	remoteDesktopGrants.extendSessionGrant(sessionID, expiresAt)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id":         sessionID,
		"status":             store.RemoteDesktopStatusActive,
		"expires_at":         expiresAt,
		"expires_in_seconds": int(rdSessionTTL.Seconds()),
		"message":            "会话已续期（轻量再确认）",
	})
}

// Real sessions require the current actions for the same device. Taking
// ownership of another user's session also requires the protected global
// role-management authority.
func rdTargetAuthority(r *http.Request, pg *store.PGStore, deviceID string) (allowed, takeover bool, err error) {
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || isShare(r) {
		return false, false, nil
	}
	ctx := r.Context()
	for _, action := range []string{"device.read", "remote_desktop.session.manage"} {
		authority, err := pg.ReadScopedRBACAction(ctx, u.ID, action, []string{deviceID})
		if err != nil || !authority.Allowed {
			return false, false, err
		}
	}
	admin, err := pg.ReadScopedRBACAction(ctx, u.ID, "role.manage", nil)
	return err == nil, admin.Allowed, err
}

func (srv *Server) rdCallerCanManage(r *http.Request, sess *store.RemoteDesktopSession) bool {
	caller := UserFromContext(r)
	isOwner := caller != nil && caller.ID == sess.InitiatorUserID
	if pg, ok := srv.store.(*store.PGStore); ok {
		allowed, takeover, err := rdTargetAuthority(r, pg, sess.DeviceID)
		return err == nil && allowed && (isOwner || takeover)
	}
	p := principalFromRequest(r)
	if !p.canWrite() {
		return false
	}
	d, err := srv.store.GetDevice(sess.DeviceID)
	if err != nil {
		return false
	}
	if ok, err := srv.deviceAllowed(r.Context(), p, d); err != nil || !ok {
		return false
	}
	return p.role == "admin" && p.global || isOwner
}
