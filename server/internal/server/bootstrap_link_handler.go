package server

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const defaultBootstrapLinkTTL = 2 * time.Hour

type bootstrapLinkCreateBody struct {
	InstallerKeyID string `json:"installer_key_id"`
	ServerHost     string `json:"server_host"`
	ServerPort     int    `json:"server_port"`
	UseTLS         bool   `json:"use_tls"`
	FileID         string `json:"file_id"`
	TTLSeconds     int64  `json:"ttl_seconds"`
	MaxUses        int    `json:"max_uses"`
}

type bootstrapLinkResponse struct {
	ID             string     `json:"id"`
	InstallerKeyID string     `json:"installer_key_id"`
	ServerHost     string     `json:"server_host,omitempty"`
	ServerPort     int        `json:"server_port,omitempty"`
	UseTLS         bool       `json:"use_tls"`
	FileID         string     `json:"file_id,omitempty"`
	MaxUses        int        `json:"max_uses"`
	UseCount       int        `json:"use_count"`
	RemainingUses  int        `json:"remaining_uses"`
	Revoked        bool       `json:"revoked"`
	Status         string     `json:"status"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

func (srv *Server) handleCreateBootstrapLink(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body bootstrapLinkCreateBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if strings.TrimSpace(body.InstallerKeyID) == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "installer_key_id 必填")
		return
	}
	if body.MaxUses < 0 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "max_uses 不能小于 0")
		return
	}

	fileID := strings.TrimSpace(body.FileID)
	if fileID != "" {
		f, err := srv.store.GetFileByID(fileID)
		if err != nil || f == nil || f.SetupOnly || privateConfigArtifact(f) || f.Purpose == store.FilePurposeOTAFirmware {
			fileNotFound(w)
			return
		}
		if mode := f.CatalogMode(); mode != store.FileLegacyGlobal && mode != store.FileGlobalShared {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "装机引导不能绑定分区文件")
			return
		}
	}

	serverHost := strings.TrimSpace(body.ServerHost)
	if serverHost == "" {
		serverHost = requestHostname(r)
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultBootstrapLinkTTL
	}

	id, err := store.GenerateBootstrapLinkID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "生成链接 id 失败")
		return
	}
	token, err := store.GenerateBootstrapToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL", "生成 token 失败")
		return
	}
	link := store.BootstrapLink{
		ID:             id,
		TokenPlaintext: token,
		InstallerKeyID: strings.TrimSpace(body.InstallerKeyID),
		ServerHost:     serverHost,
		ServerPort:     body.ServerPort,
		UseTLS:         body.UseTLS,
		FileID:         fileID,
		MaxUses:        body.MaxUses,
		ExpiresAt:      time.Now().Add(ttl),
		CreatedBy:      enrollmentActor(r),
		CreatedAt:      time.Now(),
	}
	if err := srv.store.CreateBootstrapLink(r.Context(), link); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("创建引导链接失败: %v", err))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"bootstrap_url": srv.bootstrapURL(token),
		"link":          bootstrapLinkDTO(link, time.Now()),
		"one_time":      true,
	})
}

func (srv *Server) handleListBootstrapLinks(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var revoked *bool
	if raw := r.URL.Query().Get("revoked"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "revoked 必须是 true/false")
			return
		}
		revoked = &v
	}
	if r.Context().Value(managementCookieKey{}) == true && revoked == nil && r.URL.Query().Get("include_revoked") != "true" {
		active := false
		revoked = &active
	}
	links, err := srv.store.ListBootstrapLinks(r.Context(), store.BootstrapLinkFilter{
		ID:             r.URL.Query().Get("id"),
		InstallerKeyID: r.URL.Query().Get("installer_key_id"),
		Revoked:        revoked,
		Limit:          limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询引导链接失败: %v", err))
		return
	}
	resp := make([]bootstrapLinkResponse, 0, len(links))
	for _, link := range links {
		resp = append(resp, bootstrapLinkDTO(link, time.Now()))
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"bootstrap_links": resp, "total": len(resp)})
}

func (srv *Server) handleRevokeBootstrapLink(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeBody(r, &body)
	id := r.PathValue("link_id")
	if err := srv.store.RevokeBootstrapLink(r.Context(), id, enrollmentActor(r), body.Reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "引导链接不存在或已吊销")
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("吊销引导链接失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"revoked": true, "id": id})
}

func (srv *Server) handleListBootstrapLinkEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := srv.store.ListBootstrapLinkEvents(r.Context(), r.PathValue("link_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询引导链接审计失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events, "total": len(events)})
}

// handleBootstrapPull：免鉴权拉取端点(token 即凭据)。GET /bootstrap/{token}。
// 校验通过 → 解出 installer_key 明文 → 渲染并返回预填的 device-agent.answer(自带 server_host +
// installer_key + 包下载 URL)→ use_count++ → 审计。⚠ 响应含口令明文,生产必须 HTTPS;绝不写日志。
func (srv *Server) handleBootstrapPull(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	// 二次加固:即便路由只给单段,这里再确认 token 是合法普通段(无 . / .. / 编码逃逸)。
	if !isPlainFileID(token) {
		http.NotFound(w, r)
		return
	}
	ip := clientIP(r)
	ipStr := ""
	if ip != nil {
		ipStr = ip.String()
	}
	// 复用统一注册限流:按 token-hash 前缀 + IP + global 限速,缓解枚举/刷取。
	tokenHash := store.HashBootstrapToken(token)
	if !srv.enrollmentLimiter.allow("bootstrap:"+tokenHash[:16], ipStr, time.Now()) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁")
		return
	}
	// HTTPS 守门(可选,Human 决策:测试/内网允许 http,线上可强制 https)。开关开启且
	// 本次请求非 TLS 时,在消费 use_count 之前拒绝,避免明文链路下泄露 installer_key。
	if srv.bootstrapRequireHTTPS && !requestIsHTTPS(r) {
		writeError(w, http.StatusForbidden, "HTTPS_REQUIRED", "引导链接拉取要求 HTTPS")
		return
	}
	render, err := srv.store.ConsumeBootstrapLink(r.Context(), tokenHash, ipStr)
	if err != nil {
		// 统一 404,不区分不存在/过期/吊销/超限,避免 oracle 化。
		http.NotFound(w, r)
		return
	}

	// 交付形态:绑定了套件 file_id ⇒ 默认渲染自包含 install-device-agent.cmd(一个 URL 双击即装);
	// 否则渲染预填 device-agent.answer(运维本地自备 cmd+ps1)。?format=answer/cmd 可显式覆盖。
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		if render.FileID != "" {
			format = "cmd"
		} else {
			format = "answer"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if format == "cmd" && render.FileID != "" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="install-device-agent.cmd"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(srv.renderBootstrapCmd(render)))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="device-agent.answer"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(srv.renderBootstrapAnswer(render)))
}

// requestIsHTTPS：仅信任由 Go HTTP server 建立的直连 TLS。
// 未配置可信反向代理列表前，不得信任客户端可伪造的 X-Forwarded-Proto。
func requestIsHTTPS(r *http.Request) bool {
	return r.TLS != nil
}

// renderBootstrapAnswer：渲染预填 answer 文件内容。含 installer_key 明文,调用方仅写入响应体,不得日志化。
func (srv *Server) renderBootstrapAnswer(render store.BootstrapLinkRender) string {
	var b strings.Builder
	b.WriteString("# DeviceOps device-agent bootstrap answer (auto-generated via one-time link)\n")
	b.WriteString("# 安全提示:本文件含 installer_key 明文 —— 用后即焚,勿提交版本库/勿转发。\n")
	if render.BatchLabel != "" {
		b.WriteString("# batch: " + sanitizeAnswerComment(render.BatchLabel) + "\n")
	}
	b.WriteString("\n")
	b.WriteString("server_host=" + answerValue(render.ServerHost) + "\n")
	if render.ServerPort > 0 {
		b.WriteString("server_port=" + strconv.Itoa(render.ServerPort) + "\n")
	}
	b.WriteString("use_tls=" + boolStr(render.UseTLS) + "\n")
	b.WriteString("\n")
	b.WriteString("installer_key_id=" + answerValue(render.InstallerKeyID) + "\n")
	b.WriteString("installer_key=" + answerValue(render.InstallerKey) + "\n")
	b.WriteString("\n")
	// 在线包来源(可选):若链接绑定了文件,给出走 files 下载例外的 agent_url + sha256;
	// 否则留空,运维用同目录离线包(§B 本地优先)。
	if render.FileID != "" {
		b.WriteString("agent_url=" + srv.baseURL + "/api/v1/files/" + render.FileID + "/download\n")
		if f, err := srv.store.GetFileByID(render.FileID); err == nil && f != nil && f.SHA256 != "" {
			b.WriteString("agent_sha256=" + f.SHA256 + "\n")
		}
	}
	return b.String()
}

// bootstrapURL：拼一次性 URL。<base>/bootstrap/<token>。
func (srv *Server) bootstrapURL(token string) string {
	base := strings.TrimRight(srv.baseURL, "/")
	return base + "/bootstrap/" + token
}

// renderBootstrapCmd：渲染自包含 install-device-agent.cmd(turnkey 形态,Human 决策 Option A)。
// 流程:UAC 自提权 → cmd 内建 echo 写预填 answer(installer_key 经 echo 内建命令落文件,
// 不进任何子进程命令行)→ 调 EncodedCommand PowerShell 下载套件 zip(device-agent.exe + ps1)
// → 解压 → 跑套件里的 install-device-agent.ps1 -AnswerFile(ps1 自动用同目录 exe 作离线本地包)。
// ⚠ 本 cmd 文件体含 installer_key 明文(等同 answer 形态),为下载产物,生产端点须 HTTPS。
func (srv *Server) renderBootstrapCmd(render store.BootstrapLinkRender) string {
	kitURL := strings.TrimRight(srv.baseURL, "/") + "/api/v1/files/" + render.FileID + "/download"

	// EncodedCommand 里的 PS:无 secret(只有 kitURL + 固定路径),避免口令进 powershell 命令行。
	ps := strings.ReplaceAll(bootstrapTurnkeyPS, "__KIT_URL__", kitURL)
	encoded := psEncodedCommand(ps)

	var b strings.Builder
	b.WriteString("@echo off\r\n")
	b.WriteString("setlocal EnableExtensions\r\n")
	b.WriteString("chcp 65001 >nul\r\n")
	b.WriteString("\r\n")
	b.WriteString("net session >nul 2>&1\r\n")
	b.WriteString("if not \"%errorlevel%\"==\"0\" (\r\n")
	b.WriteString("  echo Requesting administrator privileges...\r\n")
	b.WriteString("  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath $env:ComSpec -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs -Wait\"\r\n")
	b.WriteString("  exit /b %errorlevel%\r\n")
	b.WriteString(")\r\n")
	b.WriteString("\r\n")
	b.WriteString("set \"WORK=%ProgramData%\\DeviceOps\\bootstrap-turnkey\"\r\n")
	b.WriteString("if not exist \"%WORK%\" mkdir \"%WORK%\" >nul 2>&1\r\n")
	b.WriteString("set \"ANSWER=%WORK%\\device-agent.answer\"\r\n")
	b.WriteString("\r\n")
	// 预填 answer:echo 为 cmd 内建,installer_key 不会出现在任何子进程命令行。
	b.WriteString("> \"%ANSWER%\" echo # DeviceOps device-agent bootstrap answer (auto-generated, one-time). Delete after use.\r\n")
	writeCmdEchoLine(&b, "server_host="+answerValue(render.ServerHost))
	if render.ServerPort > 0 {
		writeCmdEchoLine(&b, "server_port="+strconv.Itoa(render.ServerPort))
	}
	writeCmdEchoLine(&b, "use_tls="+boolStr(render.UseTLS))
	writeCmdEchoLine(&b, "installer_key_id="+answerValue(render.InstallerKeyID))
	writeCmdEchoLine(&b, "installer_key="+answerValue(render.InstallerKey))
	b.WriteString("\r\n")
	b.WriteString("echo Installing DeviceOps device-agent (downloading kit + service install)...\r\n")
	b.WriteString("powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encoded + "\r\n")
	b.WriteString("set \"RC=%errorlevel%\"\r\n")
	b.WriteString("del \"%ANSWER%\" >nul 2>&1\r\n")
	b.WriteString("echo Done. Exit code %RC%\r\n")
	b.WriteString("exit /b %RC%\r\n")
	return b.String()
}

// bootstrapTurnkeyPS：turnkey cmd 内嵌的 PowerShell(EncodedCommand)。__KIT_URL__ 由 Go 替换。
// 仅含套件 URL + 固定路径,无任何 secret。Win7/PS2.0 兼容:Net.WebClient 下载、
// ZipFile 优先 + Shell.Application COM 解压回退。读 cmd 已写好的 answer,跑套件里的 ps1。
const bootstrapTurnkeyPS = `$ErrorActionPreference='Stop'
try { [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
$work=Join-Path $env:ProgramData 'DeviceOps\bootstrap-turnkey'
$answer=Join-Path $work 'device-agent.answer'
$zip=Join-Path $work 'kit.zip'
$kit=Join-Path $work 'kit'
$wc=New-Object Net.WebClient
$wc.Headers.Add('User-Agent','DeviceOps-bootstrap-turnkey/1.0')
$wc.DownloadFile('__KIT_URL__',$zip)
if (Test-Path $kit) { Remove-Item -Recurse -Force $kit }
New-Item -ItemType Directory -Force -Path $kit | Out-Null
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; [System.IO.Compression.ZipFile]::ExtractToDirectory($zip,$kit) }
catch { $sh=New-Object -ComObject Shell.Application; $sh.NameSpace($kit).CopyHere($sh.NameSpace($zip).Items(),0x14); Start-Sleep -Seconds 3 }
$ps=Get-ChildItem -Path $kit -Recurse -Filter 'install-device-agent.ps1' | Select-Object -First 1
if ($ps -eq $null) { Write-Error 'install-device-agent.ps1 not found in kit'; exit 6 }
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ps.FullName -AnswerFile $answer
exit $LASTEXITCODE`

// psEncodedCommand：PowerShell -EncodedCommand 用的 UTF-16LE base64。
func psEncodedCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		buf = append(buf, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// writeCmdEchoLine：追加一行 ">> %ANSWER% echo <escaped>"。对 cmd 特殊字符转义,防注入/截断。
func writeCmdEchoLine(b *strings.Builder, line string) {
	b.WriteString(">> \"%ANSWER%\" echo " + cmdEchoEscape(line) + "\r\n")
}

// cmdEchoEscape：转义 cmd echo 文本里的特殊字符(^ & < > | 加 ^ 前缀;% → %%)。
func cmdEchoEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '^', '&', '<', '>', '|':
			b.WriteByte('^')
			b.WriteRune(c)
		case '%':
			b.WriteString("%%")
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func bootstrapLinkDTO(link store.BootstrapLink, now time.Time) bootstrapLinkResponse {
	var expires *time.Time
	expired := false
	if !link.ExpiresAt.IsZero() {
		t := link.ExpiresAt
		expires = &t
		expired = now.After(link.ExpiresAt)
	}
	remaining := 0
	if link.MaxUses > 0 {
		remaining = link.MaxUses - link.UseCount
		if remaining < 0 {
			remaining = 0
		}
	}
	status := "active"
	if link.Revoked {
		status = "revoked"
	} else if expired {
		status = "expired"
	} else if link.MaxUses > 0 && remaining == 0 {
		status = "exhausted"
	}
	return bootstrapLinkResponse{
		ID:             link.ID,
		InstallerKeyID: link.InstallerKeyID,
		ServerHost:     link.ServerHost,
		ServerPort:     link.ServerPort,
		UseTLS:         link.UseTLS,
		FileID:         link.FileID,
		MaxUses:        link.MaxUses,
		UseCount:       link.UseCount,
		RemainingUses:  remaining,
		Revoked:        link.Revoked,
		Status:         status,
		ExpiresAt:      expires,
		LastUsedAt:     link.LastUsedAt,
		CreatedBy:      link.CreatedBy,
		CreatedAt:      link.CreatedAt,
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// requestHostname：从 r.Host 取主机名(去端口),用作 server_host 缺省。
func requestHostname(r *http.Request) string {
	host := r.Host
	if host == "" {
		return ""
	}
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

// sanitizeAnswerComment：注释里去掉换行,避免注入额外 key=value 行。
func sanitizeAnswerComment(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// answerValue：value 去掉 CR/LF,防止 answer 文件行注入(server_host 等来自运维输入)。
func answerValue(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}
