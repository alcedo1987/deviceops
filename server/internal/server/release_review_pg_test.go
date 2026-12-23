package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP103GateOff(t *testing.T) {
	for _, tc := range []struct{ review, preview, recovery bool }{
		{}, {true, false, true}, {true, true, false}, {false, true, true},
	} {
		st := new(store.MockStore)
		srv := NewServer(st, nil, "", nil)
		if tc.recovery {
			srv.EnableLabRecoveryDashboard(labrecovery.NewJobs(nil))
		}
		if tc.preview {
			srv.EnableLabRecoveryPreview()
		}
		if tc.review {
			srv.EnableLabReleaseReview(releasereview.New(nil))
		}
		handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
		r := httptest.NewRequest("GET", releaseReviewPrefix+"/catalog", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("flag %#v: %d", tc, w.Code)
		}
	}
}

func TestP103PrivateTwoGateways(t *testing.T) {
	root := os.Getenv("DEVICEOPS_P103_PG_ROOT")
	if root == "" {
		t.Skip("fresh private Unix-socket PostgreSQL required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dbs := make([]*sql.DB, 2)
	for i := range dbs {
		db, err := labrecovery.Open(ctx, root)
		check(err)
		t.Cleanup(func() { db.Close() })
		dbs[i] = db
	}
	db := dbs[0]
	var fresh bool
	check(db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND NOT EXISTS(
		SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&fresh))
	if !fresh {
		t.Fatal("fresh private PG required")
	}
	check(store.InitSchema(db))
	stores := []*releasereview.Store{releasereview.New(db), releasereview.New(dbs[1])}
	check(stores[0].Migrate(ctx))
	check(stores[1].Migrate(ctx))
	q := func(statement string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, statement, args...)
		check(err)
	}
	sha := func(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
	marshal := func(v any) []byte { t.Helper(); b, err := json.Marshal(v); check(err); return append(b, '\n') }
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		return pub, priv
	}
	pub, publisher := newKey()
	epub, edge := newKey()
	opub, observer := newKey()
	anchor := time.Now().Add(-2 * time.Minute)
	q(`INSERT INTO release_review.scopes(id,environment,tenant,track,profile,key_id,publisher,edge,observer,valid_from,valid_until,label_key,label_value)
		VALUES('east','lab','fixture-tenant','local-test','on','fixture-publisher',$1,$2,$3,$4,$5,'region','east')`,
		[]byte(pub), []byte(epub), []byte(opub), anchor, anchor.Add(time.Hour))
	signed := func(actor string, key ed25519.PrivateKey, body any) []byte {
		raw := marshal(body)
		signature := ed25519.Sign(key, append([]byte("DeviceOps-M3-local-envelope-v1\x00"+actor+"\x00"), raw...))
		return marshal(map[string]string{"actor": actor, "body": base64.StdEncoding.EncodeToString(raw), "signature": base64.StdEncoding.EncodeToString(signature)})
	}
	type entry struct {
		ref releasereview.Reference
		raw []byte
	}
	manifest := func(role string, sequence int64, tag string) entry {
		raw := marshal(map[string]any{"schema": "deviceops.p5.m3.release.v1", "track": "local-test", "profile": "on", "role": role,
			"sequence": sequence, "archive": sha([]byte("agent" + tag)), "sbom": sha([]byte("agent-sbom" + tag)),
			"gateway": sha([]byte("gateway" + tag)), "gatewaySBOM": sha([]byte("gateway-sbom" + tag))})
		h := sha(raw)
		ref := releasereview.Reference{ID: "m3-" + role + "-" + h[:16], Revision: sequence, SHA: h}
		q(`INSERT INTO release_review.catalog(id,revision,scope_id,sequence,sha,original,signature)
			VALUES($1,$2,'east',$2,$3,$4,$5)`, ref.ID, ref.Revision, ref.SHA, raw,
			ed25519.Sign(publisher, append([]byte("DeviceOps-M3-local-manifest-v1\x00"), raw...)))
		return entry{ref, raw}
	}
	forward, rollback := manifest("forward", 1, "f"), manifest("rollback", 2, "r")
	swap := manifest("forward", 1, "same-sequence")
	check(stores[0].AdvanceFloor(ctx, "east", forward.ref))
	check(stores[1].AdvanceFloor(ctx, "east", forward.ref))
	if !errors.Is(stores[1].AdvanceFloor(ctx, "east", swap.ref), releasereview.ErrHidden) {
		t.Fatal("same sequence substitution")
	}
	batches := []map[string]any{}
	for i, n := range []int{1, 3, 10} {
		targets := []map[string]any{}
		for j := 0; j < n; j++ {
			id := fmt.Sprintf("fixture-%d-%d", i, j)
			q(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
				VALUES($1,'synthetic','lab','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, id)
			q(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','east')`, id)
			targets = append(targets, map[string]any{"id": id, "generation": 1, "grant": 1})
		}
		batches = append(batches, map[string]any{"name": fmt.Sprintf("batch-%d", i+1), "targets": targets,
			"maxConcurrent": i + 1, "budget": n, "minimumCoveragePercent": 100, "minimumHealthyPercent": 100, "observationWindowSeconds": 30})
	}
	planID := "local-canary"
	planRaw := marshal(map[string]any{"schema": "deviceops.p5.m3.batchplan.v1", "id": planID, "revision": 1,
		"track": "local-test", "tenant": "fixture-tenant", "profile": "on", "action": "install-agent", "originPlan": "",
		"release": forward.ref.SHA, "rollback": rollback.ref.SHA, "batches": batches})
	planRef := releasereview.Reference{ID: planID, Revision: 1, SHA: sha(planRaw)}
	ledger := []map[string]any{}
	for k, item := range [][2]string{{"batch-1", "fixture-0-0"}, {"batch-2", "fixture-1-0"}, {"batch-2", "fixture-1-1"}} {
		batch, target := item[0], item[1]
		op := sha([]byte(planRef.SHA + "\x00" + batch + "\x00" + target + "\x001\x00install-agent"))
		effect := sha([]byte(op + "\x00synthetic-effect"))
		receipt := signed("edge", edge, map[string]any{"command": "receipt", "plan": planID, "batch": batch, "op": op, "effect": effect})
		health := signed("observer", observer, map[string]any{"command": "health", "plan": planID, "batch": batch, "op": op, "effect": effect, "healthy": true})
		start := time.Now().Add(-time.Minute).UnixMilli()
		healthAt := start + 3
		if k == 2 {
			healthAt = start + 30002
		} // late, but otherwise correctly signed
		ledger = append(ledger, map[string]any{"ID": op, "Plan": planID, "Batch": batch, "Target": target, "Generation": 1, "Grant": 1, "Fence": 1,
			"ClaimedAt": start, "EffectAt": start + 1, "ReceiptAt": start + 2, "HealthAt": healthAt, "EffectSHA": effect, "Receipt": receipt, "Health": health})
	}
	q(`INSERT INTO release_review.plans(id,revision,scope_id,sha,original,envelope,operations)
		VALUES($1,1,'east',$2,$3,$4,$5)`, planID, planRef.SHA, planRaw,
		signed("publisher", publisher, map[string]any{"command": "define", "rawPlan": planRaw}), string(marshal(ledger)))
	st := store.NewPGStore(db)
	for _, x := range []struct{ id, role, region string }{{"viewer", "viewer", "east"}, {"operator", "operator", "east"}, {"west", "operator", "west"}} {
		check(st.CreateUser(store.User{ID: x.id, Username: x.id, Role: x.role, Regions: []string{x.region}}))
		check(st.CreateToken(store.AuthToken{UserID: x.id, TokenHash: hashDashboardAuthToken("browser-fixture-" + x.id),
			ExpiresAt: time.Now().Add(time.Hour)}))
	}
	servers := make([]*httptest.Server, 2)
	for i, pg := range dbs {
		st := store.NewPGStore(pg)
		gateway := NewServer(st, nil, "", nil)
		gateway.EnableLabRecoveryDashboard(labrecovery.NewJobs(pg))
		gateway.EnableLabRecoveryPreview()
		gateway.EnableLabReleaseReview(stores[i])
		servers[i] = httptest.NewServer(gateway.WithRecoveryNavigation(AuthMiddleware(SetupRouter(gateway), st)))
		t.Cleanup(servers[i].Close)
	}
	request := func(gateway int, method, path, actor string, headers map[string]string, code int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, servers[gateway].URL+path, nil)
		check(err)
		if actor != "" {
			req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: "browser-fixture-" + actor})
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := servers[gateway].Client().Do(req)
		check(err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		check(err)
		if res.StatusCode != code || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s [%s]: want=%d got=%d no-store=%q", method, path, actor, code, res.StatusCode, res.Header.Get("Cache-Control"))
		}
		return b
	}
	pathFor := func(kind string, ref releasereview.Reference, original bool) string {
		endpoint := releaseReviewPrefix + "/" + kind + "/" + ref.ID
		if original {
			endpoint += "/original"
		}
		return fmt.Sprintf("%s?revision=%d&sha256=%s", endpoint, ref.Revision, ref.SHA)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		check(db.QueryRowContext(ctx, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM release_review.scopes s),
			(SELECT jsonb_agg(to_jsonb(c) ORDER BY id,revision) FROM release_review.catalog c),
			(SELECT jsonb_agg(to_jsonb(p) ORDER BY id,revision) FROM release_review.plans p),
			(SELECT jsonb_agg(to_jsonb(w) ORDER BY scope_id,kind,ref) FROM release_review.withdrawals w)
		)::text`).Scan(&state))
		return sha([]byte(state))
	}
	before := snapshot()
	indexPath := releaseReviewPrefix + "/catalog"
	planPath := pathFor("plans", planRef, false)
	origPath := pathFor("plans", planRef, true)
	for _, i := range []int{0, 1} {
		var list releasereview.Index
		check(json.Unmarshal(request(i, "GET", indexPath, "viewer", nil, 200), &list))
		if len(list.Catalog) != 2 || len(list.Plans) != 1 || list.Catalog[0].CanReadOriginal {
			t.Fatalf("viewer index %+v", list)
		}
		var p releasereview.PlanView
		check(json.Unmarshal(request(i, "GET", planPath, "viewer", nil, 200), &p))
		if p.State != "HOLD" || p.CanReadOriginal || p.Batches[0].Healthy != 1 ||
			p.Batches[1].Frozen != 3 || p.Batches[1].Observed != 1 || p.Batches[1].Missing != 2 ||
			p.Batches[2].Frozen != 10 || p.Batches[2].State != "WAITING_PRIOR" {
			t.Fatalf("bad progress: %+v", p.Batches)
		}
		if !bytes.Equal(request(i, "GET", origPath, "operator", nil, 200), planRaw) ||
			!bytes.Equal(request(i, "GET", pathFor("catalog", forward.ref, true), "operator", nil, 200), forward.raw) {
			t.Fatal("exact original differs")
		}
		request(i, "GET", origPath, "viewer", nil, 404)
		request(i, "GET", indexPath, "west", nil, 404)
		request(i, "GET", indexPath, "", nil, 404)
		request(i, "GET", indexPath, "operator", map[string]string{"Origin": "https://outside.invalid"}, 404)
		request(i, "GET", indexPath, "operator", map[string]string{"Authorization": "Bearer invalid"}, 404)
		request(i, "GET", planPath+"&extra=ignored", "operator", nil, 404)
		request(i, "GET", strings.Replace(planPath, planRef.SHA, strings.Repeat("0", 64), 1), "operator", nil, 404)
		for _, method := range []string{"POST", "PATCH", "DELETE", "HEAD"} {
			request(i, method, planPath, "viewer", nil, 404)
			request(i, method, planPath, "operator", nil, 404)
		}
	}
	if os.Getenv("DEVICEOPS_P103_CHROME") == "1" {
		cmd := exec.CommandContext(ctx, "node", "../../../web/release-browser.mjs")
		cmd.Env = append(os.Environ(), "DEVICEOPS_P103_URL="+servers[0].URL, "DEVICEOPS_P103_COOKIE="+dashboardAuthCookieName)
		out, err := cmd.CombinedOutput()
		t.Log(string(out))
		check(err)
	}
	if snapshot() != before {
		t.Fatal("HTTP review changed domain state")
	}
	// Inspecting a newer ledger must not mutate the signed plan or overwrite
	// the first receipt bytes. A newly claimed target adds one unknown.
	currentLedger := string(marshal(ledger))
	q(`UPDATE release_review.plans SET operations=$1 WHERE id=$2`, currentLedger, planID)
	if _, err := db.ExecContext(ctx, `UPDATE release_review.plans SET operations='[]' WHERE id=$1`, planID); err == nil {
		t.Fatal("ledger reset accepted")
	}
	if _, err := db.ExecContext(ctx, `UPDATE release_review.plans SET operations=jsonb_set(operations,'{0,Receipt}','"different"')
		WHERE id=$1`, planID); err == nil {
		t.Fatal("first receipt overwritten")
	}
	if _, err := db.ExecContext(ctx, `UPDATE release_review.plans SET operations=operations||jsonb_build_array(operations->0)
		WHERE id=$1`, planID); err == nil {
		t.Fatal("duplicate target accepted")
	}
	nextTarget := "fixture-1-2"
	nextOp := sha([]byte(planRef.SHA + "\x00batch-2\x00" + nextTarget + "\x001\x00install-agent"))
	ledger = append(ledger, map[string]any{"ID": nextOp, "Plan": planID, "Batch": "batch-2", "Target": nextTarget,
		"Generation": 1, "Grant": 1, "Fence": 2, "ClaimedAt": time.Now().Add(-time.Second).UnixMilli()})
	q(`UPDATE release_review.plans SET operations=$1 WHERE id=$2`, string(marshal(ledger)), planID)
	for _, i := range []int{0, 1} {
		var p releasereview.PlanView
		check(json.Unmarshal(request(i, "GET", planPath, "viewer", nil, 200), &p))
		if b := p.Batches[1]; b.Frozen != 3 || b.Claimed != 3 || b.Unknown != 1 || b.Observed != 1 {
			t.Fatalf("appended ledger altered counts: %+v", b)
		}
	}
	q(`DELETE FROM fleet.device_labels WHERE device_id='fixture-2-9' AND key='region'`)
	request(0, "GET", planPath, "operator", nil, 404)
	q(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES('fixture-2-9','region','east')`)
	q(`DELETE FROM iam.user_label_grants WHERE user_id='viewer'`)
	request(1, "GET", planPath, "viewer", nil, 404)
	// Lock the private read gate independently, then prove the other gateway's
	// writer cannot pass it and the first subsequent read sees the tombstone.
	enter, release, read := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		read <- stores[0].Read(ctx, releasereview.Query{Credential: hashDashboardAuthToken("browser-fixture-operator"),
			Kind: "plan", Reference: planRef, Original: true}, func(value any, _ time.Time) error {
			close(enter)
			<-release
			if !bytes.Equal(value.([]byte), planRaw) {
				return errors.New("original changed")
			}
			return nil
		})
	}()
	select {
	case <-enter:
	case err := <-read:
		t.Fatalf("read gate unavailable: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writer := make(chan error, 1)
	go func() { writer <- stores[1].Withdraw(ctx, "east", "manifest", forward.ref.SHA) }()
	select {
	case err := <-writer:
		close(release)
		t.Fatalf("withdraw bypassed read fence: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	close(release)
	check(<-read)
	check(<-writer)
	check(stores[1].Withdraw(ctx, "east", "manifest", forward.ref.SHA))
	check(stores[0].AdvanceFloor(ctx, "east", rollback.ref))
	if !errors.Is(stores[1].AdvanceFloor(ctx, "east", forward.ref), releasereview.ErrHidden) {
		t.Fatal("floor decreased")
	}
	if _, err := db.ExecContext(ctx, `UPDATE release_review.scopes SET floor=1,floor_sha=$1 WHERE id='east'`, forward.ref.SHA); err == nil {
		t.Fatal("authority accepted stale floor update")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM release_review.withdrawals WHERE scope_id='east'`); err == nil {
		t.Fatal("tombstone deleted")
	}
	for _, i := range []int{0, 1} {
		request(i, "GET", planPath, "operator", nil, 404)
		request(i, "GET", origPath, "operator", nil, 404)
		request(i, "GET", pathFor("catalog", forward.ref, true), "operator", nil, 404)
		request(i, "GET", pathFor("catalog", rollback.ref, true), "operator", nil, 200)
	}
	t.Log("two gateways: fixed 1/3/10; 3 receipt envelopes; 2 accepted independent observations; late health excluded; no stale original or writable route")
}
