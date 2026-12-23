//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestOperationReviewChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Step 5B Chrome")
	}
	f := newOperationHTMLFixture(t)
	maker := httptest.NewServer(f.handlers[0])
	t.Cleanup(maker.Close)
	reviewer := httptest.NewServer(f.handlers[1])
	t.Cleanup(reviewer.Close)
	manifest, _ := json.Marshal(map[string]string{"makerOrigin": maker.URL, "reviewerOrigin": reviewer.URL, "device": f.device})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/operation-review-step5b.spec.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, "DEVICEOPS_STEP5B_FIXTURE="+string(manifest), "DEVICEOPS_STEP5B_CHROME_PASSWORD="+f.password)
	out, err := cmd.CombinedOutput()
	safe := bytes.ReplaceAll(out, []byte(f.password), []byte("[redacted]"))
	t.Logf("%s", safe)
	if err != nil {
		t.Fatal(err)
	}
	w1aPGAssert(t, f.db, "native and review APIs produced one domain effect", `SELECT
 (SELECT count(*) FROM ops.operation_requests WHERE verb='reboot.device' AND source='native' AND state='queued')=1
 AND (SELECT count(*) FROM ops.operation_decisions WHERE decider_user_id='5b-checker' AND initiator_user_id='5b-maker')=1
 AND (SELECT count(*) FROM ops.operation_permits WHERE state='queued')=1
 AND (SELECT count(*) FROM ops.operation_domain_bindings WHERE command_id IS NOT NULL)=1`)
}
