//go:build integration

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestW3BDelegatedListingHTTPPG(t *testing.T) {
	f := newW1cFixture(t)
	f.capability(t, true)
	ctx := t.Context()
	const subject = "fixture-listing-owner"
	const peer = "fixture-listing-peer"
	const unbound = "fixture-listing-unbound"
	const otherDevice = "w3b-listing-other-node"
	const site = "w3b_listing_site"
	const project = "w3b-listing-project"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
		VALUES ($1,'Other node','synthetic','','online',now(),'fixture','{}',now(),'{}','linux')`, otherDevice)
	must(f.st.UpsertLabelKey(ctx, store.LabelKey{Key: site, Kind: store.LabelKindDimension, Controlled: true}))
	for _, target := range []struct{ id, node string }{{w1cFixtureDevice, "east"}, {otherDevice, "west"}} {
		must(f.st.UpsertLabelValue(ctx, store.LabelValue{Key: site, Value: target.node}))
		for _, label := range []store.LabelValue{{Key: site, Value: target.node}} {
			must(f.st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: target.id, Key: label.Key, Value: label.Value, Source: store.LabelSourceManual}))
		}
	}
	must(f.st.UpsertProject(ctx, store.Project{ID: project, DisplayName: "Listing fixture", Dimensions: []string{site}}))
	node, _, err := f.st.RegisterOrganizationPath(ctx, project, []store.LabelValue{{Key: site, Value: "east"}})
	must(err)
	for _, user := range []store.User{
		{ID: subject, Role: "operator", ScopeMode: store.ScopeRestricted},
		{ID: peer, Role: "viewer", ScopeMode: store.ScopeRestricted},
		{ID: unbound, Role: "viewer", ScopeMode: store.ScopeRestricted},
	} {
		user.Username, user.PasswordHash = user.ID, "synthetic-listing-cookie-fixture"
		must(f.st.CreateUser(user))
	}
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_roles(name) VALUES ('listing reader'), ('listing create')`)
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT id,'terminal_file.listing.read' FROM iam.rbac_roles WHERE name='listing reader'
		UNION ALL SELECT id,'terminal_file.create' FROM iam.rbac_roles WHERE name='listing create'
		UNION ALL SELECT id,'device.read' FROM iam.rbac_roles WHERE name='listing create'`)
	w1aPGExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
		SELECT $1,id,'device_node',$3,$4,false FROM iam.rbac_roles WHERE name IN ('listing reader','listing create')
		UNION ALL SELECT $2,id,'device_node',$3,$4,false FROM iam.rbac_roles WHERE name='listing reader'`,
		subject, peer, project, node.ID)

	listing, err := f.st.CreateTerminalFileListing(ctx, store.TerminalFileListingRequest{
		ActorID: subject, DeviceID: w1cFixtureDevice, PolicyID: f.policy.ID, IdempotencyKey: uuid.NewString(),
	})
	must(err)
	generation := uuid.NewString()
	flow := w1dTestFlow{store: f.st, actor: subject, device: w1cFixtureDevice, policy: f.policy.ID}
	command := flow.reserve(t, generation)
	receipt := w1cFixtureListingReceipt(command)
	const entryName = "synthetic-fixture.log"
	receipt.GetTerminalFile().GetListing().Entries = []*v1.TerminalFileEntry{{
		EntryId: uuid.NewString(), Name: entryName, SizeBytes: 1, ModifiedAtUnixMs: time.Now().UnixMilli(),
	}}
	flow.receipt(t, generation, receipt)
	w1aPGExec(t, f.db, `DELETE FROM iam.rbac_bindings b USING iam.rbac_roles r
		WHERE b.role_id=r.id AND b.user_id=$1 AND r.name='listing create'`, subject)

	cookie := func(id, password, token string) *http.Cookie {
		t.Helper()
		must(f.st.CreateHumanLoginToken(ctx, store.AuthToken{TokenHash: hashDashboardAuthToken(token),
			UserID: id, SessionKind: store.AuthSessionBrowser, ExpiresAt: time.Now().Add(time.Hour)}, password))
		return &http.Cookie{Name: dashboardAuthCookieName, Value: token}
	}
	ownerCookie := cookie(subject, "synthetic-listing-cookie-fixture", strings.Repeat("b", 64))
	peerCookie := cookie(peer, "synthetic-listing-cookie-fixture", strings.Repeat("c", 64))
	unboundCookie := cookie(unbound, "synthetic-listing-cookie-fixture", strings.Repeat("d", 64))
	srv := NewServer(f.st, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	files, _ := w1dTemporaryStorage(t)
	_, err = srv.EnableTerminalFilePull(files)
	must(err)
	server := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st)))
	defer server.Close()
	call := func(method, path, body string, token *http.Cookie, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, strings.NewReader(body))
		must(err)
		req.AddCookie(token)
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", server.URL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		res, err := server.Client().Do(req)
		must(err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		must(err)
		if res.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, res.StatusCode, want, data)
		}
		return data
	}

	listingPath := func(deviceID string) string {
		return dashboardDevicesPath + "/" + deviceID + "/" + terminalFileListingsResource + "/" + listing.ListingID
	}
	writePath := dashboardDevicesPath + "/" + w1cFixtureDevice + "/" + terminalFileListingsResource
	data := call(http.MethodGet, listingPath(w1cFixtureDevice), "", ownerCookie, http.StatusOK)
	var read store.TerminalFileListing
	must(json.Unmarshal(data, &read))
	if read.ListingID != listing.ListingID || read.Status != "ready" || len(read.Entries) != 1 || read.Entries[0].Name != entryName {
		t.Fatalf("unexpected actual listing projection: %+v", read)
	}
	call(http.MethodGet, listingPath(otherDevice), "", ownerCookie, http.StatusNotFound)
	call(http.MethodGet, listingPath(w1cFixtureDevice), "", peerCookie, http.StatusNotFound)
	call(http.MethodGet, listingPath(w1cFixtureDevice), "", unboundCookie, http.StatusForbidden)
	call(http.MethodPost, writePath, fmt.Sprintf(`{"policy_id":%q}`, f.policy.ID), ownerCookie, http.StatusForbidden)
	w1aPGAssert(t, f.db, "viewer cannot add listings, jobs or dispatch records", `SELECT
		(SELECT count(*) FROM ops.terminal_file_listings)=1 AND (SELECT count(*) FROM ops.terminal_file_pull_jobs)=0
		AND (SELECT count(*) FROM ops.terminal_file_pull_dispatch)=1`)

	// Catalog drift fails closed independently of any rollout proof.
	w1aPGExec(t, f.db, `UPDATE iam.rbac_actions SET resource_kind='wrong_fixture' WHERE action=$1`, store.RBACActionTerminalFileListingRead)
	call(http.MethodGet, listingPath(w1cFixtureDevice), "", ownerCookie, http.StatusServiceUnavailable)
	w1aPGExec(t, f.db, `UPDATE iam.rbac_actions SET resource_kind='terminal_file' WHERE action=$1`, store.RBACActionTerminalFileListingRead)
	w1aPGExec(t, f.db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, subject)
	call(http.MethodGet, listingPath(w1cFixtureDevice), "", ownerCookie, http.StatusForbidden)
}
