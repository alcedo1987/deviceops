package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/scopedcases"
	sh "github.com/QF1987/terminal-agent-go/internal/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP202DefaultOff(t *testing.T) {
	t.Setenv(multiEntryFlag, "")
	st := store.NewMockStore()
	srv := NewServer(st, nil, "")
	srv.recovery = labrecovery.NewJobs(nil)
	srv.EnableLabRecoveryPreview()
	srv.multiEntry = &multiEntryAuthority{}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	for _, p := range []string{multiEntryPage, multiEntryShare, multiEntryAPI, multiEntryTS} {
		for _, method := range []string{"GET", "POST", "HEAD", "PATCH"} {
			t.Run(method+p, func(t *testing.T) {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, p, nil))
				if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("default-off %d %v", w.Code, w.Header())
				}
			})
		}
	}
}

func TestP202DeepLinks(t *testing.T) {
	link := multiEntryLink("p102-event", 42, "terminal")
	if id, rev, entry, ok := parseEntryLink(strings.Split(link, "?")[1]); !ok || id != "p102-event" || rev != 42 || entry != "terminal" {
		t.Fatal(link)
	}
	base := "event_id=p102-event&view_revision=42&entry="
	for _, raw := range []string{base + "https://example.invalid", base + "terminal&entry=cases", base + "terminal#fragment", base + "terminal&next=other",
		"event_id=p102-event&view_revision=042&entry=terminal", "event_id=p102-event&view_revision=9007199254740992&entry=terminal",
		"event_id=p102-event&view_revision=42&entry=%"} {
		if _, _, _, ok := parseEntryLink(raw); ok {
			t.Fatalf("unexpected link: %s", raw)
		}
	}
}

func TestP202RemoteDeniedAndExpiredOrLostScope(t *testing.T) {
	env := newRDTestEnv(t)
	client := rdJarClient(t)
	sid, challenge := env.initiate(t, client, env.opInTok)
	confirm := env.ts.URL + "/api/v1/remote-desktop/sessions/" + sid + "/confirm"
	// Keep the expired challenge bound to its real caller and session.
	remoteDesktopGrants.mu.Lock()
	entry := remoteDesktopGrants.challenges[challenge]
	entry.expiresAt = time.Now().Add(-time.Second)
	remoteDesktopGrants.challenges[challenge] = entry
	remoteDesktopGrants.mu.Unlock()
	for _, item := range []struct {
		token, errorCode string
		status           int
	}{
		{env.opOutTok, "DEVICE_NOT_FOUND", 404}, {env.opInTok, "CHALLENGE_INVALID", 403}, {env.viewerTok, "FORBIDDEN", 403},
	} {
		code, _, body := rdDo(t, client, http.MethodPost, confirm, item.token, map[string]any{"challenge_id": challenge})
		if code != item.status || body["error"] != item.errorCode || body["connect_url"] != nil {
			t.Fatalf("remote refusal: %d %v", code, body)
		}
	}
	sid, challenge = env.initiate(t, client, env.opInTok)
	u, err := env.mock.GetUserByToken(hashBearerToken(env.opInTok))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.mock.ChangePrincipalAccess(u.ID, store.PrincipalAccessChange{Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	code, _, body := rdDo(t, client, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": challenge})
	if (code != 403 && code != 401) || body["connect_url"] != nil {
		t.Fatalf("remote lost role: %d %v", code, body)
	}
	srv := NewServer(env.capStore, nil, "")
	srv.labEnrollment = &labEnrollmentGuard{}
	if reason := srv.remoteEntryReason(labrecovery.Job{Target: env.deviceID}); reason != "STRICT_RELAY_DISABLED" {
		t.Fatal(reason)
	}
}

func p202Canary(t *testing.T, ctx context.Context, db *sql.DB, target string) (*releasereview.Store, releasereview.Reference) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ex := func(q string, a ...any) { t.Helper(); _, err := db.ExecContext(ctx, q, a...); must(err) }
	js := func(v any) []byte { b, err := json.Marshal(v); must(err); return b }
	newKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		return p, k
	}
	pub, key := newKey()
	edge, _ := newKey()
	observer, _ := newKey()
	review := releasereview.New(db)
	must(review.Migrate(ctx))
	at := time.Now().Add(-time.Minute)
	ex(`INSERT INTO release_review.scopes(id,environment,tenant,track,profile,key_id,publisher,edge,observer,valid_from,valid_until,label_key,label_value)
		VALUES('p202-release','lab','p202','local-test','on','p202-key',$1,$2,$3,$4,$5,'region','east')`, []byte(pub), []byte(edge), []byte(observer), at, at.Add(time.Hour))
	manifest := func(role string, n int64) releasereview.Reference {
		raw := js(map[string]any{"schema": "deviceops.p5.m3.release.v1", "track": "local-test", "profile": "on", "role": role, "sequence": n,
			"archive": hashToken(role + "archive"), "sbom": hashToken(role + "sbom"), "gateway": hashToken(role + "gateway"), "gatewaySBOM": hashToken(role + "gateway-sbom")})
		h := hashToken(string(raw))
		ref := releasereview.Reference{ID: "m3-" + role + "-" + h[:16], Revision: n, SHA: h}
		ex(`INSERT INTO release_review.catalog(id,revision,scope_id,sequence,sha,original,signature) VALUES($1,$2,'p202-release',$2,$3,$4,$5)`,
			ref.ID, n, h, raw, ed25519.Sign(key, append([]byte("DeviceOps-M3-local-manifest-v1\x00"), raw...)))
		return ref
	}
	f, b := manifest("forward", 1), manifest("rollback", 2)
	must(review.AdvanceFloor(ctx, "p202-release", f))
	raw := js(map[string]any{"schema": "deviceops.p5.m3.batchplan.v1", "id": "p202-canary", "revision": 1, "track": "local-test", "tenant": "p202",
		"profile": "on", "action": "install-agent", "originPlan": "", "release": f.SHA, "rollback": b.SHA,
		"batches": []map[string]any{{"name": "batch-one", "targets": []map[string]any{{"id": target, "generation": 1, "grant": 1}}, "maxConcurrent": 1, "budget": 1,
			"minimumCoveragePercent": 100, "minimumHealthyPercent": 100, "observationWindowSeconds": 30}}})
	ref := releasereview.Reference{ID: "p202-canary", Revision: 1, SHA: hashToken(string(raw))}
	body := js(map[string]any{"command": "define", "rawPlan": raw})
	env := js(map[string]string{"actor": "publisher", "body": base64.StdEncoding.EncodeToString(body),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte("DeviceOps-M3-local-envelope-v1\x00publisher\x00"), body...)))})
	ex(`INSERT INTO release_review.plans(id,revision,scope_id,sha,original,envelope) VALUES($1,1,'p202-release',$2,$3,$4)`, ref.ID, ref.SHA, raw, env)
	return review, ref
}

func exerciseP202PrivateSources(t *testing.T, ctx context.Context, root string, db, peer *sql.DB, target, id, browserToken, serviceToken string) {
	t.Helper()
	t.Setenv(multiEntryFlag, "1")
	t.Setenv(sh.Flag, "1")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	ex := func(db *sql.DB, q string, a ...any) { t.Helper(); _, err := db.ExecContext(ctx, q, a...); must(err) }
	auth := store.NewPGStore(db)
	must(auth.CreateUser(store.User{ID: "p202-west", Username: "p202-west", Role: "viewer", Regions: []string{"west"}}))
	must(auth.CreateUser(store.User{ID: "p202-changing", Username: "p202-changing", Role: "operator", Regions: []string{"east"}}))
	const wrongToken, changedToken = "p202-west", "p202-changing"
	for _, actor := range []string{wrongToken, changedToken} {
		must(auth.CreateToken(store.AuthToken{UserID: actor, TokenHash: hashDashboardAuthToken(actor), ExpiresAt: time.Now().Add(time.Hour)}))
	}
	for i, duration := range []time.Duration{time.Minute, -time.Second, 10 * time.Minute} {
		token := "share1_" + strings.Repeat(string(rune('a'+i)), 64)
		must(auth.CreateToken(store.AuthToken{UserID: "operator", TokenHash: hashDashboardShareToken(token), ExpiresAt: time.Now().Add(duration),
			ShareScope: &store.ShareScope{Path: multiEntryShare, Grants: []store.UserLabelGrant{{Key: "region", Value: "east"}}}}))
	}
	review, ref := p202Canary(t, ctx, db, target)
	shadow, err := sh.Open(ctx, root)
	must(err)
	defer shadow.Close()
	const shadowAlias = "p202-mac"
	must(shadow.Init(ctx, []sh.Binding{{Scope: "p202-shadow", LabelKey: "region", LabelValue: "east", Targets: []sh.Target{{Ref: shadowAlias, Generation: 1}}}}))
	for tick := int64(0); tick <= 3; tick++ {
		frame := sh.Batch{Tick: tick}
		if tick < 2 {
			frame.Observations = []sh.Observation{{Schema: sh.Schema, Scope: "p202-shadow", Target: shadowAlias,
				Generation: 1, Source: "events", Key: []string{"p202-first", "p202-second"}[tick], Revision: 1, Observed: tick, Received: tick, Kind: "peripheral_error"}}
		}
		must(shadow.Apply(ctx, "p202-shadow", frame))
	}
	var episode sh.Episode
	must(shadow.Read(ctx, sh.Query{Credential: hashDashboardAuthToken(browserToken)}, func(data any, _ time.Time) error {
		list, ok := data.(sh.List)
		if !ok || len(list.Boards) != 1 || len(list.Boards[0].Episodes) == 0 {
			return errors.New("no shadow fixture episode")
		}
		episode = list.Boards[0].Episodes[0]
		return nil
	}))
	binding := MultiEntryBinding{EventID: id, Target: target, Canary: ref}
	binding.Shadow.ID, binding.Shadow.Scope, binding.Shadow.TargetAlias, binding.Shadow.Revision = episode.ID, "p202-shadow", shadowAlias, episode.Revision
	gateway := NewServer(auth, nil, "")
	gateway.EnableLabRecoveryDashboard(labrecovery.NewJobs(db))
	gateway.EnableLabRecoveryPreview()
	gateway.EnableLabScopedCases(scopedcases.New(db))
	gateway.EnableLabReleaseReview(review)
	gateway.EnableLabShadowOncall(shadow)
	must(gateway.EnableLabMultiEntry(db, binding))
	h := gateway.WithRecoveryNavigation(AuthMiddleware(SetupRouter(gateway), auth))
	srv := httptest.NewServer(h)
	defer srv.Close()
	request := func(method, p, cookie, bearer, site string, code int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+p, nil)
		must(err)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: cookie})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		res, err := srv.Client().Do(req)
		must(err)
		defer res.Body.Close()
		j, err := io.ReadAll(res.Body)
		must(err)
		if res.StatusCode != code || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d expected %d %s", method, p, res.StatusCode, code, j)
		}
		if code == 404 && bytes.Contains(j, []byte(id)) {
			t.Fatalf("404 leaked an object: %s", j)
		}
		return j
	}
	get := func(p, actor, bearer string) entryProjection {
		t.Helper()
		var view entryProjection
		must(json.Unmarshal(request("GET", p, actor, bearer, "", 200), &view))
		return view
	}
	view := get(multiEntryAPI, browserToken, "")
	if view.EventID != id || len(view.Phases) != 6 || view.Sources[0].State != "PROPOSED" || view.Sources[1].State != "APPLICABLE" ||
		view.Sources[2].State != "PENDING" || view.Sources[2].Frozen != 1 || view.Sources[3].State != episode.State || view.Sources[4].State != "PROPOSED" {
		t.Fatalf("independent source verdicts missing: %+v", view.Sources)
	}
	for n, source := range view.Sources {
		if source.Kind != entryKinds[n] || source.entryReference != view.entryReference {
			t.Fatalf("unaligned source: %+v", source)
		}
	}
	terminal := get(multiEntryTS, "", serviceToken)
	if terminal.entryReference != view.entryReference || terminal.Sources[1].State != "APPLICABLE" ||
		terminal.Sources[2].State != "UNAVAILABLE" || terminal.Sources[3].State != "UNAVAILABLE" || terminal.Remote != "BROWSER_ONLY" {
		t.Fatalf("wrong service projection: %+v", terminal)
	}
	for _, substitute := range []struct{ route, name string }{
		{view.DashboardPath, "index.html"}, {recoveryPreviewPath + "/app.js", "app.js"}, {recoveryPreviewPath + "/app.css", "app.css"},
	} {
		disk, err := os.ReadFile("../webui/dist/recovery_preview/" + substitute.name)
		must(err)
		if substitute.name == "index.html" {
			disk = (recoveryPreviewModules{releaseReview: true, shadowOncall: true, multiEntry: true}).page(disk)
		}
		if !bytes.Equal(disk, request("GET", substitute.route, browserToken, "", "", 200)) {
			t.Fatalf("HTTP embed differs from tracked build file %s", substitute.name)
		}
	}
	t.Log("http_index_js_css_embed_bytes_equal=true")
	request("GET", view.DashboardPath, wrongToken, "", "", 404)
	request("GET", multiEntryAPI, wrongToken, "", "", 404)
	request("GET", multiEntryAPI, browserToken, "", "cross-site", 404)
	request("GET", multiEntryAPI+"?event_id="+id+"&event_id=other", browserToken, "", "", 404)
	request("POST", multiEntryAPI, browserToken, "", "", 404)
	share := "share1_" + strings.Repeat("a", 64)
	var summary map[string]string
	must(json.Unmarshal(request("GET", multiEntryShare, "", share, "", 200), &summary))
	if !reflect.DeepEqual(summary, map[string]string{"alias": "值守摘要", "state": "待人工核对", "message": "详情请由获准人员在独立工作台核对。"}) {
		t.Fatalf("share projection expanded: %v", summary)
	}
	request("GET", multiEntryShare, "", "share1_"+strings.Repeat("b", 64), "", 401)
	request("GET", multiEntryShare, "", "share1_"+strings.Repeat("c", 64), "", 404)
	request("GET", multiEntryAPI, "", share, "", 404)

	// The same credential must not finish serializing using its old role.
	old, err := auth.GetUserByToken(hashDashboardAuthToken(changedToken))
	must(err)
	ex(peer, "UPDATE iam.users SET role='viewer' WHERE id=$1", old.ID)
	req := httptest.NewRequest("GET", multiEntryAPI, nil).WithContext(ctx)
	response := httptest.NewRecorder()
	must(auth.WithScopeAuthority(ctx, false, func() {
		gateway.serveMultiEntry(response, withCredential(req, old, hashDashboardAuthToken(changedToken)))
	}))
	if response.Code != 404 || bytes.Contains(response.Body.Bytes(), []byte(id)) {
		t.Fatal("role drift leaked old authority")
	}
	ex(peer, "DELETE FROM iam.user_label_grants WHERE user_id=$1", old.ID)
	request("GET", multiEntryAPI, changedToken, "", "", 404)

	if out := os.Getenv("DEVICEOPS_P202_CHROME_OUT"); out != "" {
		// The built TS reader consumes the same live Go authority as React.
		tsCheck := exec.CommandContext(ctx, "node", "--input-type=module", "-e", `
			import {createRecoveryReader} from "../../../cli/packages/cli/dist/intelligence.js";
			const read=createRecoveryReader(process.env.P202_LOOPBACK,process.env.P202_READ_TOKEN,fetch,true);
			const view=await read(process.env.P202_EVENT);
			console.log(JSON.stringify({event_id:view.eventID,scope_epoch:view.reference.scopeEpoch,
				authority_epoch:view.reference.authorityEpoch,view_revision:view.reference.revision}));
		`)
		tsCheck.Env = append(os.Environ(), "P202_LOOPBACK="+srv.URL, "P202_READ_TOKEN="+serviceToken, "P202_EVENT="+id)
		line, err := tsCheck.Output()
		must(err)
		var cli entryReference
		must(json.Unmarshal(line, &cli))
		if cli != view.entryReference {
			t.Fatal("built CLI reader and browser reference differ")
		}
		t.Log("built_ts_reader_matches_go_browser_reference=true")
		cmd := exec.CommandContext(ctx, "node", "../../../web/multi-entry-browser.mjs")
		cmd.Env = append(os.Environ(), "P202_LOOPBACK="+srv.URL, "P202_COOKIE="+dashboardAuthCookieName, "P202_BROWSER_FIXTURE="+browserToken)
		data, err := cmd.CombinedOutput()
		t.Log(string(data))
		must(err)
	}
	ex(peer, "UPDATE lab_recovery.jobs SET state='HOLD' WHERE id=$1", id)
	next := get(multiEntryAPI, browserToken, "")
	if next.ViewRevision <= view.ViewRevision || next.ScopeEpoch != view.ScopeEpoch || next.AuthorityEpoch != view.AuthorityEpoch || next.Digest == view.Digest {
		t.Fatal("changed authority digest failed revision monotonicity")
	}
	if got := get(multiEntryTS, "", serviceToken).entryReference; got != next.entryReference {
		t.Fatal("TS reference did not advance with React")
	}
	must(review.Withdraw(ctx, "p202-release", "plan", ref.SHA))
	withdrawn := get(multiEntryAPI, browserToken, "")
	if withdrawn.ViewRevision <= next.ViewRevision || withdrawn.Sources[2].State != "UNAVAILABLE" || withdrawn.Sources[2].SourceID != "" {
		t.Fatalf("withdrawal did not clear source %v", withdrawn.Sources[2])
	}
	ex(peer, "DELETE FROM iam.auth_tokens WHERE token_hash=$1", hashDashboardShareToken(share))
	request("GET", multiEntryShare, "", share, "", 401)
	ex(peer, "UPDATE fleet.device_enrollments SET status='revoked' WHERE device_id=$1", target)
	request("GET", multiEntryAPI, browserToken, "", "", 404)
	request("GET", multiEntryTS, "", serviceToken, "", 404)
	// Restore only synthetic case-test preconditions for the remaining shared fixture.
	ex(peer, "UPDATE fleet.device_enrollments SET status='active' WHERE device_id=$1", target)
	ex(peer, "UPDATE lab_recovery.jobs SET state='PROPOSED' WHERE id=$1", id)
	t.Log("six_stages=6 aligned_sources=5 wrong_scope=0 revoked_read=0 share_escape=0 role_drift=0 canary_withdrawal_read=0")
}
