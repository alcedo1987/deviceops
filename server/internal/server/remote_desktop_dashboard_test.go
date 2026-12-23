package server

import (
	"net/http"
	"strings"
	"testing"
)

// ============================================================
// remote_desktop_dashboard_test.go - S2b dashboard 入口（ADR-20260614-04 D5）
// ============================================================
// ① 设备详情页"远程桌面"按钮仅 operator+ 可见(viewer 不渲染);
// ② /connect 桥接页:Accept text/html → 返回进 Guacamole 的桥接 HTML;非浏览器 → JSON 契约不变。
// 每条带反转 guard。
// ============================================================

// getHTML：带 token + Accept GET，返回 status + body。
func getHTML(t *testing.T, c *http.Client, url, token, accept string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 8192)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return resp.StatusCode, string(buf)
}

// ─── ① 按钮 operator+ 可见性 ───────────────────────────────
func TestRD_Dashboard_ButtonVisibility(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	devURL := env.ts.URL + "/dashboard/devices/" + env.deviceID

	// The API advertises the actual permission, React decides button visibility.
	for _, test := range []struct{ token, want string }{{env.opInTok, "true"}, {env.viewerTok, "false"}} {
		code, body := getHTML(t, c, devURL, test.token, boardMedia)
		if code != http.StatusOK || !strings.Contains(body, "\"CanRemoteDesktop\":"+test.want) {
			t.Fatalf("device desktop capability = %d, expected %s", code, test.want)
		}
	}
}

// ─── ② /connect 桥接页:浏览器 HTML vs 程序 JSON ─────────────
func TestRD_Connect_BridgeVsJSON(t *testing.T) {
	env := newRDTestEnv(t)

	// 浏览器(Accept text/html):走完 initiate→confirm 拿 connect_url,再以 html 取桥接页
	c := rdJarClient(t)
	sid, cid := env.initiate(t, c, env.opInTok)
	_, _, cout := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid})
	connectURL, _ := cout["connect_url"].(string)
	if connectURL == "" {
		t.Fatalf("confirm 缺 connect_url: %v", cout)
	}
	code, body := getHTML(t, c, env.ts.URL+connectURL, "", "text/html")
	if code != http.StatusSeeOther {
		t.Fatalf("connect status %d", code)
	}
	code, body = getHTML(t, c, env.ts.URL+"/remote-desktop/sessions/"+sid+"/bridge", "", "text/html")
	if code != 200 || !strings.Contains(body, "正在进入远程桌面") || !strings.Contains(body, "/ui/portal.js") || strings.Contains(body, sid) {
		t.Fatal("missing static bridge")
	}
	// 结束首会话,释放该终端单活跃锁(D9),以便第二次发起
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/end", env.opInTok, nil)

	// 反转 guard：非浏览器(默认无 Accept html)→ JSON 契约不变
	c2 := rdJarClient(t)
	sid2, cid2 := env.initiate(t, c2, env.opInTok)
	_, _, cout2 := rdDo(t, c2, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid2+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid2})
	connectURL2, _ := cout2["connect_url"].(string)
	code2, _, jout := rdDo(t, c2, http.MethodGet, env.ts.URL+connectURL2, "", nil)
	if code2 != http.StatusOK || jout["status"] != "connected" {
		t.Fatalf("connect(非 html) 应回 JSON {status:connected}, got %d %v", code2, jout)
	}
}
