//go:build integration

package store

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestOrganizationTreePG(t *testing.T) {
	const dbName = "deviceops_phase1_org_test"
	dsn := os.Getenv("DEVICEOPS_PHASE1_ORG_TEST_DSN")
	if dsn == "" {
		t.Skip("DEVICEOPS_PHASE1_ORG_TEST_DSN requires an isolated local PostgreSQL fixture")
	}
	fixture, err := url.Parse(dsn)
	if err != nil || fixture.Scheme != "postgres" || fixture.Host != "" || fixture.Path != "/"+dbName || fixture.User == nil {
		t.Fatal("use a local Unix-socket PostgreSQL URI for the dedicated organization test database")
	}
	options, err := url.ParseQuery(fixture.RawQuery)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture options")
	}
	for key, values := range options {
		if len(values) != 1 || (key != "host" && key != "port" && key != "sslmode") {
			t.Fatal("invalid PostgreSQL fixture option")
		}
	}
	socket := options.Get("host")
	port, portErr := strconv.Atoi(options.Get("port"))
	if !strings.HasPrefix(socket, "/private/tmp/") || filepath.Clean(socket) != socket ||
		strings.ContainsAny(socket, ", \t\r\n") || options.Get("sslmode") != "disable" ||
		portErr != nil || port < 1 || port > 65535 {
		t.Fatal("use a temporary private Unix socket and an explicit port")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal("could not open isolated organization test database")
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := t.Context()
	var emptyLocalDB bool
	err = db.QueryRowContext(ctx, `SELECT current_database() = $1 AND inet_server_addr() IS NULL
		AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') AND schemaname NOT LIKE 'pg_%')`, dbName).Scan(&emptyLocalDB)
	if err != nil || !emptyLocalDB {
		t.Fatalf("organization fixture database must be empty and Unix-socket only: %v", err)
	}
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	s := NewPGStore(db)
	const projectID = "org-pg-fixture"
	if err := s.UpsertProject(ctx, Project{ID: projectID, DisplayName: "Facility", Dimensions: []string{"org_site", "org_floor"}}); err != nil {
		t.Fatal(err)
	}
	for key, values := range map[string][]string{"org_site": {"east", "west", "empty"}, "org_floor": {"one"}} {
		if err := s.UpsertLabelKey(ctx, LabelKey{Key: key, Kind: LabelKindDimension, Controlled: true}); err != nil {
			t.Fatal(err)
		}
		for _, value := range values {
			if err := s.UpsertLabelValue(ctx, LabelValue{Key: key, Value: value}); err != nil {
				t.Fatal(err)
			}
		}
	}

	emptyPath := []LabelValue{{Key: "org_site", Value: "empty"}, {Key: "org_floor", Value: "one"}}
	node, created, err := s.RegisterOrganizationPath(ctx, projectID, emptyPath)
	if err != nil || !created || node.DeviceCount != 0 || node.ID != OrganizationNodeID(projectID, emptyPath) {
		t.Fatalf("register empty path: %+v, %t, %v", node, created, err)
	}
	if err := InitSchema(db); err != nil {
		t.Fatalf("second schema init: %v", err)
	}
	repeated, created, err := s.RegisterOrganizationPath(ctx, projectID, emptyPath)
	if err != nil || created || repeated.ID != node.ID {
		t.Fatalf("schema init changed registered path: %+v, %t, %v", repeated, created, err)
	}
	t.Run("atomic new leaf value", func(t *testing.T) {
		assertOrganizationTreeNewLeafValue(t, s, projectID, LabelValue{Key: "org_site", Value: "empty"}, "org_floor")
	})

	for _, site := range []string{"east", "west"} {
		id := "org-fixture-" + site
		_, err := db.ExecContext(ctx, `INSERT INTO fleet.devices
			(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,token,device_secret)
			VALUES ($1,$2,'fixture','','online',clock_timestamp(),'','{}',clock_timestamp(),'{}','windows','fixture-token','fixture-secret')`, id, site)
		if err != nil {
			t.Fatal(err)
		}
		for _, pair := range []LabelValue{{Key: "org_site", Value: site}, {Key: "org_floor", Value: "one"}} {
			if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: id, Key: pair.Key, Value: pair.Value}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.AddDeviceTag(ctx, DeviceTag{DeviceID: id, Tag: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}

	eastScope := OrganizationScope{Grants: []UserLabelGrant{{Key: "org_site", Value: "east"}}}
	rootID := OrganizationNodeID(projectID, nil)
	eastPage, err := s.ListOrganizationTree(ctx, eastScope, OrganizationTreeQuery{ParentID: rootID, Search: "one", Page: 1, PageSize: 10})
	if err != nil || eastPage.Total != 1 || len(eastPage.Nodes) != 1 || eastPage.Nodes[0].Path[0].Value != "east" ||
		eastPage.Nodes[0].DeviceCount != 1 || len(eastPage.Ancestors) != 2 {
		t.Fatalf("scoped tree: %+v, %v", eastPage, err)
	}
	hiddenID := OrganizationNodeID(projectID, []LabelValue{{Key: "org_site", Value: "west"}})
	hidden, err := s.ListOrganizationTree(ctx, eastScope, OrganizationTreeQuery{ParentID: hiddenID})
	if err != nil || hidden.Total != 0 || len(hidden.Ancestors) != 0 {
		t.Fatalf("hidden branch: %+v, %v", hidden, err)
	}
	devices, err := s.ListOrganizationDevices(ctx, eastScope, OrganizationDeviceQuery{
		OrgNodeID: rootID, Platform: "windows", Filters: device.DeviceFilters{Tags: []string{"fixture"}},
	})
	if err != nil || devices.Total != 1 || len(devices.Devices) != 1 || devices.Devices[0].Device.ID != "org-fixture-east" {
		t.Fatalf("scoped devices: %+v, %v", devices, err)
	}
	row := devices.Devices[0]
	if row.Device.Token != "" || row.Device.DeviceSecret != "" || row.OrganizationProjectID != projectID || len(row.OrganizationPath) != 2 {
		t.Fatalf("invalid summary projection: %+v", row)
	}
}
