//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestReportP2PPGScope(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	db := pgtest.Open(t)
	dsn := pgtest.RoleDSN(t, db, "deviceops_app")
	app, err := sql.Open("postgres", dsn+" application_name=p2p_report_reader")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	second, err := sql.Open("postgres", dsn+" application_name=p2p_report_revoker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { second.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		must(err)
	}
	st, peer := store.NewPGStore(app), store.NewPGStore(second)
	for _, entry := range []struct {
		key    string
		values []string
	}{
		{"partition", []string{"a", "b"}}, {"site", []string{"alpha", "beta"}},
	} {
		must(st.UpsertLabelKey(ctx, store.LabelKey{Key: entry.key, Kind: store.LabelKindDimension, Controlled: true}))
		for _, value := range entry.values {
			must(st.UpsertLabelValue(ctx, store.LabelValue{Key: entry.key, Value: value}))
		}
	}
	const project = "p2p-report-fixture"
	must(st.UpsertProject(ctx, store.Project{ID: project, DisplayName: project, Dimensions: []string{"partition", "site"}}))
	node, _, err := st.RegisterOrganizationPath(ctx, project, []store.LabelValue{{Key: "partition", Value: "a"}})
	must(err)
	const task, business, seed, file = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002",
		"00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	exec(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path)
	       VALUES($1,'fixture.apk',10,'apk','synthetic','/fixture')`, file)
	exec(`INSERT INTO delivery.release_tasks(task_id,name,file_type) VALUES($1,'fixture','apk')`, task)
	exec(`INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,is_seed_batch)
	       VALUES($1,$2,1,false),($1,$3,2,true)`, task, business, seed)
	for _, d := range []struct {
		id, partition, site, path   string
		downloaded, peer, web, cell int64
	}{
		{"DEV-001", "a", "alpha", "p2p_primary", 100, 80, 20, 17},
		{"DEV-002", "b", "beta", "http_fallback", 900, 50, 40, 319},
		{"DEV-003", "b", "alpha", "p2p_primary", 120, 11, 3, 22},
	} {
		exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		       VALUES($1,$1,'fixture','','online',now(),'','{}',now(),'{}')`, d.id)
		must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: d.id, Key: "partition", Value: d.partition}))
		must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: d.id, Key: "site", Value: d.site}))
		exec(`INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,completion_path,downloaded_bytes,peer_bytes,web_seed_bytes)
		       VALUES($1,$2,$3,'downloaded',$4,$5,$6,$7)`, business, d.id, file, d.path, d.downloaded, d.peer, d.web)
		_, err := st.AccumulateDeviceP2PUpload(ctx, d.id, d.cell, d.cell)
		must(err)
	}
	exec(`INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,completion_path,peer_bytes)
	       VALUES($1,'DEV-001',$2,'installed','p2p_primary',998)`, seed, file)

	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "Synthetic-P2P-Reporting-Bootstrap")
	must(store.SeedData(db))
	const passDigest = "synthetic-unused-p2p"
	for _, id := range []string{"global", "restricted", "multi", "wildcard"} {
		must(st.CreateUser(store.User{ID: id, Username: id, PasswordHash: passDigest}))
		must(st.CreateToken(store.AuthToken{UserID: id, TokenHash: hashBearerToken(id), ExpiresAt: time.Now().Add(time.Hour)}))
	}
	grantJarvisFixtureRole(t, db, "global", "", "", "reports.p2p.read")
	restrictedRole := grantJarvisFixtureRole(t, db, "restricted", project, node.ID, "reports.p2p.read")
	root := store.OrganizationNodeID(project, nil)
	for _, id := range []string{"multi", "wildcard"} {
		role := grantJarvisFixtureRole(t, db, id, "", "", "reports.p2p.read")
		exec(`DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, id, role)
		exec(`INSERT INTO iam.rbac_bindings (user_id,role_id,selector,project_id,node_id,descendants) VALUES($1,$2,'device_node',$3,$4,true)`, id, role, project, root)
	}
	exec(`DELETE FROM iam.rbac_bindings WHERE user_id='restricted' AND role_id=$1`, restrictedRole)
	exec(`INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
		VALUES('restricted',$1,'device_node',$2,$3,true)`, restrictedRole, project, node.ID)
	cookieValue := strings.Repeat("a", 64)
	must(st.CreateHumanLoginToken(ctx, store.AuthToken{UserID: "restricted", TokenHash: hashDashboardAuthToken(cookieValue),
		SessionKind: store.AuthSessionBrowser, ExpiresAt: time.Now().Add(time.Hour)}, passDigest))

	reader := AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st)
	for _, tc := range []struct {
		subject, query                string
		count                         int
		hit                           float64
		peer, estimate, cellularBytes int64
		deviceIDs                     []string
	}{
		{"restricted", "", 1, 1, 80, 100, 17, []string{"DEV-001"}},
		{"global", "", 3, 2.0 / 3, 141, 220, 358, []string{"DEV-002", "DEV-003", "DEV-001"}},
		{"multi", "?label.site=alpha", 2, 1, 91, 220, 39, []string{"DEV-003", "DEV-001"}},
		{"wildcard", "?label.site=beta", 1, 0, 50, 0, 319, []string{"DEV-002"}},
		{"wildcard", "?label.site=missing", 0, 0, 0, 0, 0, nil},
	} {
		t.Run(tc.subject+tc.query, func(t *testing.T) {
			got := decodeP2PReport(t, p001Request(reader, "GET", p2pReportPath+tc.query, tc.subject, "", nil))
			guard := got.CellularUploadGuard
			if got.TotalCompleted != tc.count || got.P2PHitRate != tc.hit || got.SavedBytesExact.Bytes != tc.peer ||
				got.SavedBytesEstimate.Bytes != tc.estimate || guard.TotalBytes != tc.cellularBytes ||
				guard.DeviceCount != len(tc.deviceIDs) || len(guard.Devices) != len(tc.deviceIDs) {
				t.Fatalf("unexpected projection: %+v", got)
			}
			for i, want := range tc.deviceIDs {
				if guard.Devices[i].DeviceID != want {
					t.Fatalf("offender order/scope = %+v", guard.Devices)
				}
			}
			if tc.subject == "restricted" && (len(got.Paths) != 1 || got.Paths[0].DownloadedBytes != 100 ||
				got.Paths[0].PeerBytes != 80 || got.Paths[0].WebSeedBytes != 20) {
				t.Fatalf("KPI bytes in wrong fields: %+v", got.Paths)
			}
		})
	}
	emptyRows, err := st.GetCellularUploadOffenders(ctx, nil, []store.UserLabelGrant{}...)
	must(err)
	if len(emptyRows) != 0 {
		t.Fatal("empty grants must not widen the scope")
	}

	share := w1aPGServe(reader, w1aPGRequest(http.MethodPost, dashboardSharePath, `{"page":"p2p"}`,
		&http.Cookie{Name: dashboardAuthCookieName, Value: cookieValue}))
	p001Status(t, share, 200)
	var link struct{ URL string }
	must(json.Unmarshal(share.Body.Bytes(), &link))
	exchange := p001Request(reader, "GET", link.URL, "", "", nil)
	p001Status(t, exchange, 302)
	cookies := exchange.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected one share cookie")
	}
	headers := map[string]string{"Cookie": cookies[0].String(), "Accept": boardMedia}
	requireScopedP2PDashboard(t, p001Request(reader, "GET", p2pDashboardPath, "", "", headers), "DEV-001", "DEV-002", false)

	// Hold the writer in the existing authority critical section, then let a
	// second gateway try a poll. The resulting response must observe revocation.
	blocked := make(chan struct{})
	unblock := make(chan struct{})
	writerDone := make(chan error, 1)
	go func() {
		var mutationErr error
		leaseErr := peer.WithScopeAuthorityContext(ctx, true, func(held context.Context) {
			close(blocked)
			select {
			case <-unblock:
			case <-ctx.Done():
				mutationErr = ctx.Err()
				return
			}
			tx, err := db.BeginTx(held, nil)
			if err != nil {
				mutationErr = err
				return
			}
			defer tx.Rollback()
			if _, err = tx.ExecContext(held, `DELETE FROM iam.rbac_bindings WHERE user_id='restricted' AND role_id=$1`, restrictedRole); err == nil {
				_, err = tx.ExecContext(held, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
			}
			if err == nil {
				err = tx.Commit()
			}
			mutationErr = err
		})
		writerDone <- errors.Join(leaseErr, mutationErr)
	}()

	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { readDone <- p001Request(reader, "GET", p2pDashboardPath, "", "", headers) }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		must(second.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity a
		    JOIN pg_locks l USING(pid) WHERE a.application_name='p2p_report_reader' AND l.locktype='advisory' AND NOT l.granted)`).Scan(&waiting))
		if waiting {
			break
		}
		select {
		case <-readDone:
			t.Fatal("poll passed the held authority lock")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	close(unblock)
	select {
	case err := <-writerDone:
		must(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case result := <-readDone:
		p001Status(t, result, http.StatusUnauthorized)
		assertNoP2PData(t, result, "DEV-001", "DEV-002", "DEV-003")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	r := p001Request(reader, "GET", p2pReportPath, "restricted", "", nil)
	p001Status(t, r, 403)
	assertNoP2PData(t, r, "DEV-001", "DEV-002", "DEV-003")
}
