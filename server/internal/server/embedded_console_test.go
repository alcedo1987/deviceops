package server

import (
	"encoding/json"
	"io"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run this also as a standalone test binary from an empty working directory.
// The fixture supplies only synthetic storage, not an alternate UI server.
func TestEmbeddedConsoleRuntime(t *testing.T) {
	_, h, _ := stage3Fixture(t, true, true)
	ts := httptest.NewServer(h)
	defer ts.Close()
	c := ts.Client()
	c.Jar, _ = cookiejar.New(nil)
	res, err := c.PostForm(ts.URL+"/login", url.Values{"username": {"stage3-operator"}, "password": {unifiedDemoPassword}})
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || res.Request.URL.Path != recoveryPreviewPath || !strings.Contains(string(page), "deviceops-unified") {
		t.Fatalf("login did not reach embedded console: %d", res.StatusCode)
	}
	for _, path := range []string{recoveryPreviewPath + "/app.js", recoveryPreviewPath + "/app.css", "/ui/portal.js", "/ui/board.css", "/dashboard/devices", "/api/v1/ops/releases"} {
		res, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || len(body) == 0 {
			t.Fatalf("%s: HTTP %d", path, res.StatusCode)
		}
		if strings.HasPrefix(path, "/api/") && (!json.Valid(body) || !strings.Contains(string(body), managementDemoTask)) {
			t.Fatal("invalid synthetic task list")
		}
	}
}

func TestIndependentCLIReport(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CLI_REPORT") != "1" {
		t.Skip("requires independently compiled CLI")
	}
	_, h, token := stage3Fixture(t, true, true)
	ts := httptest.NewServer(h)
	defer ts.Close()
	cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
    import {apiGet} from "../../../cli/packages/tools/dist/api-client.js";
    import assert from "node:assert/strict";
    const report = await apiGet("/api/v1/reports/p2p");
    assert.ok(Number.isInteger(report.total_completed));
    delete process.env.DEVICEOPS_API_TOKEN;
    await assert.rejects(apiGet("/api/v1/reports/p2p"), e => e.status === 401);
 `)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "DEVICEOPS_API_BASE_URL=" + ts.URL, "DEVICEOPS_API_TOKEN=" + token}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("CLI report %v: %s", err, out)
	}
}
