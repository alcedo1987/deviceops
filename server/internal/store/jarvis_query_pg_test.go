//go:build integration

package store

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/google/uuid"
)

func TestJarvisQueryPostgresScopeParity(t *testing.T) {
	app := openBatch0TestRole(t, "DEVICEOPS_BATCH0_APP_DSN", "deviceops_app")
	// Validate the role and isolated server before opening the production reader.
	openBatch0TestRole(t, "DEVICEOPS_BATCH0_RO_DSN", "deviceops_ro")
	reader, err := OpenJarvisQueryReader(t.Context(), os.Getenv("DEVICEOPS_BATCH0_RO_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	if privileged, err := OpenJarvisQueryReader(t.Context(), os.Getenv("DEVICEOPS_BATCH0_APP_DSN")); err == nil {
		privileged.Close()
		t.Fatal("the reporting pool accepted deviceops_app")
	}

	s := NewPGStore(app)
	ctx := t.Context()
	if err := reader.ValidateDatabase(ctx, s); err != nil {
		t.Fatal(err)
	}
	prefix := "jarvis-fixture-" + uuid.NewString()
	projectA, projectB, projectC := prefix+"-a", prefix+"-b", prefix+"-c"
	siteKey, altKey, registeredKey := prefix+"-site", prefix+"-alt", prefix+"-registered"
	regionKey := prefix + "-region"
	gapKey, hiddenName := prefix+"-gap", "不可见前缀"+prefix
	sharedName := "共同站<&>" + prefix
	for _, key := range []LabelKey{
		{Key: siteKey, Kind: LabelKindDimension, Controlled: true},
		{Key: regionKey, Kind: LabelKindDimension, Controlled: true},
		{Key: altKey, Kind: LabelKindDimension},
		{Key: gapKey, Kind: LabelKindDimension},
		{Key: registeredKey, Kind: LabelKindDimension, Controlled: true},
	} {
		if err := s.UpsertLabelKey(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	for _, project := range []Project{
		{ID: projectA, DisplayName: "区域组织", Dimensions: []string{regionKey, siteKey}},
		{ID: projectB, DisplayName: "业务组织", Dimensions: []string{altKey, gapKey, regionKey}},
		{ID: projectC, DisplayName: "登记组织", Dimensions: []string{registeredKey}},
	} {
		if err := s.UpsertProject(ctx, project); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: registeredKey, Value: sharedName}); err != nil {
		t.Fatal(err)
	}
	registered, _, err := s.RegisterOrganizationPath(ctx, projectC, []LabelValue{{Key: registeredKey, Value: sharedName}})
	if err != nil {
		t.Fatal(err)
	}

	for _, value := range []LabelValue{{regionKey, "A"}, {regionKey, "B"}, {siteKey, sharedName}} {
		if err := s.UpsertLabelValue(ctx, value); err != nil {
			t.Fatal(err)
		}
	}
	for _, region := range []string{"A", "B"} {
		if _, _, err := s.RegisterOrganizationPath(ctx, projectA, []LabelValue{{regionKey, region}, {siteKey, sharedName}}); err != nil {
			t.Fatal(err)
		}
	}

	for _, fixture := range []struct {
		id, platform string
		stale        bool
		labels       map[string]string
	}{
		{"a", "android", false, map[string]string{regionKey: "A", siteKey: sharedName, altKey: "校验组"}},
		{"b", "\t WiN \u00a0", false, map[string]string{regionKey: "A", altKey: hiddenName}},
		{"c", "mac", false, map[string]string{regionKey: "B", siteKey: sharedName}},
		{"d", "not-reported", false, nil},
		{"e", "", false, map[string]string{regionKey: "A"}},
		{"f", "win", true, map[string]string{regionKey: "A"}},
	} {
		heartbeat := time.Now()
		if fixture.stale {
			heartbeat = heartbeat.Add(-2 * DeviceLivenessTimeout)
		}
		id := prefix + "-" + fixture.id
		_, err := app.ExecContext(ctx, `INSERT INTO fleet.devices
			(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
			VALUES ($1,$2,'fixture','','online',$3,'','{}',CURRENT_TIMESTAMP,'{}',$4)`,
			id, prefix+" "+fixture.id, heartbeat, fixture.platform)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range fixture.labels {
			if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: id, Key: k, Value: v}); err != nil {
				t.Fatal(err)
			}
		}
	}
	global := OrganizationScope{Global: true}
	regionA := OrganizationScope{Nodes: []RBACDeviceNode{{ProjectID: projectA, PathKeys: []string{regionKey}, PathValues: []string{"A"}, Descendants: true}}}
	twoNodes := OrganizationScope{Nodes: append(slices.Clone(regionA.Nodes), RBACDeviceNode{ProjectID: projectA, PathKeys: []string{regionKey, siteKey}, PathValues: []string{"B", sharedName}})}
	east := OrganizationNodeID(projectA, []LabelValue{{Key: regionKey, Value: "A"}})
	west := OrganizationNodeID(projectA, []LabelValue{{Key: regionKey, Value: "B"}})
	eastLeaf := OrganizationNodeID(projectA, []LabelValue{{Key: regionKey, Value: "A"}, {Key: siteKey, Value: sharedName}})
	westLeaf := OrganizationNodeID(projectA, []LabelValue{{Key: regionKey, Value: "B"}, {Key: siteKey, Value: sharedName}})

	type fixtureCase struct {
		name, project, node, platform string
		scope                         OrganizationScope
		want                          []string
	}
	runMatrix := func(cases []fixtureCase) {
		t.Helper()
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				filters := []jarvisquery.Filter{{Field: "name", Op: "contains", Value: prefix}, {Field: "status", Op: "eq", Value: "online"}}
				if tc.project != "" {
					filters = append(filters, jarvisquery.Filter{Field: "project_id", Op: "eq", Value: tc.project})
				}
				if tc.node != "" {
					filters = append(filters, jarvisquery.Filter{Field: "org_node_id", Op: "eq", Value: tc.node})
				}
				if tc.platform != "" {
					filters = append(filters, jarvisquery.Filter{Field: "platform", Op: "eq", Value: tc.platform})
				}
				query := jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: 1, Action: jarvisquery.List,
					Filters: filters, Limit: 50}
				got := executeJarvisFixture(t, reader, query, jarvisFixtureScope(tc.scope))
				native, err := s.ListOrganizationDevices(ctx, tc.scope, OrganizationDeviceQuery{
					OrgNodeID: tc.node, ProjectID: tc.project, Platform: tc.platform, NameContains: prefix, PageSize: 50,
					Filters: device.DeviceFilters{Status: "online"},
				})
				if err != nil {
					t.Fatal(err)
				}
				ids := make([]string, 0, len(got.Rows))
				for i, row := range got.Rows {
					id := row["device_id"].(string)
					ids = append(ids, strings.TrimPrefix(id, prefix+"-"))
					if _, ok := row["token"]; ok {
						t.Fatal("credential left the dataset")
					}
					if i >= len(native.Devices) || native.Devices[i].Device.ID != id {
						t.Fatalf("row %d: reporting=%q native=%+v", i, id, native.Devices)
					}
					nativeRow := native.Devices[i]
					var wantProject, wantNode any
					if nativeRow.OrganizationProjectID != "" {
						wantProject = nativeRow.OrganizationProjectID
						wantNode = OrganizationNodeID(nativeRow.OrganizationProjectID, nativeRow.OrganizationPath)
					}
					var wantPath []string
					for _, label := range nativeRow.OrganizationPath {
						wantPath = append(wantPath, label.Value)
					}
					if row["project_id"] != wantProject || row["org_node_id"] != wantNode ||
						!slices.Equal(row["org_path"].([]string), wantPath) {
						t.Fatalf("row %d organization: reporting=%+v native=%+v", i, row, nativeRow)
					}
				}
				if got.ResultStatus != "READY" || got.ObservedAt.IsZero() || got.HasMore ||
					got.Totals["device_count"] != int64(native.Total) || !slices.Equal(ids, tc.want) {
					t.Fatalf("reporting=%v total=%v; native=%d; expected=%v", ids, got.Totals, native.Total, tc.want)
				}
			})
		}
	}
	runMatrix([]fixtureCase{
		{name: "global/unique devices across projects and no membership", scope: global, want: []string{"a", "b", "c", "d", "e"}},
		{name: "restricted/region A", scope: regionA, want: []string{"a", "b", "e"}},
		{name: "restricted/union of complete selectors", scope: twoNodes, want: []string{"a", "b", "c", "e"}},
		{name: "restricted/prefix includes incomplete unregistered devices", scope: regionA, project: projectA, node: east, want: []string{"a", "b", "e"}},
		{name: "restricted/hidden branch", scope: regionA, project: projectA, node: west},
		{name: "restricted/derived path with escaped Unicode-safe hash", scope: regionA, project: projectA, node: eastLeaf, want: []string{"a"}},
		{name: "restricted/another project excluded despite the same region value", scope: regionA,
			project: projectB, node: OrganizationNodeID(projectB, nil)},
		{name: "restricted/project-only cannot cross into an unauthorized project", scope: regionA, project: projectB},
		{name: "global/registered empty branch", scope: global, project: projectC, node: registered.ID},
		{name: "global/normalize reported platform including whitespace", scope: global, platform: "windows", want: []string{"b"}},
	})
	t.Run("exact scoped organization candidates", func(t *testing.T) {
		globalMatches, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(global), sharedName, nil)
		if err != nil || len(globalMatches) != 3 {
			t.Fatalf("want three paths including the registered empty branch: %+v %v", globalMatches, err)
		}
		restricted, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(regionA), sharedName, nil)
		if err != nil || len(restricted) != 1 || restricted[0].OrgNodeID != eastLeaf ||
			!slices.Equal(restricted[0].OrgPath, []string{"A", sharedName}) {
			t.Fatalf("restricted candidates: %+v, %v", restricted, err)
		}
		hidden, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(regionA), sharedName,
			&jarvisquery.Organization{ProjectID: projectA, OrgNodeID: westLeaf})
		if err != nil || len(hidden) != 0 {
			t.Fatalf("selected hidden candidate must remain hidden: %+v, %v", hidden, err)
		}
		hiddenPrefix, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(regionA), hiddenName, nil)
		if err != nil || len(hiddenPrefix) != 0 {
			t.Fatalf("grant after a gap must not expose an ungranted prefix: %+v, %v", hiddenPrefix, err)
		}
		visiblePrefix, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(global), hiddenName, nil)
		if err != nil || len(visiblePrefix) != 1 || !slices.Equal(visiblePrefix[0].OrgPath, []string{hiddenName}) {
			t.Fatalf("global scope must retain the visible incomplete prefix: %+v, %v", visiblePrefix, err)
		}
		miss, err := reader.ResolveOrganizations(ctx, jarvisFixtureScope(global), sharedName+"! ", nil)
		if err != nil || len(miss) != 0 {
			t.Fatalf("misspelled org name should miss exactly: %+v, %v", miss, err)
		}
	})

	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: prefix + "-a", Key: regionKey, Value: "B"}); err != nil {
		t.Fatal(err)
	}
	runMatrix([]fixtureCase{
		{name: "label A→B/live restricted visibility", scope: regionA, want: []string{"b", "e"}},
		{name: "label A→B/live prior prefix", scope: regionA, project: projectA, node: east, want: []string{"b", "e"}},
		{name: "label A→B/live destination prefix", scope: global, project: projectA, node: west, want: []string{"a", "c"}},
	})
	t.Run("snapshot grouping and lookahead", func(t *testing.T) {
		query := jarvisquery.Query{
			DatasetID: jarvisquery.DatasetDevices, DatasetVersion: 1, Action: jarvisquery.Aggregate,
			Filters: []jarvisquery.Filter{{Field: "name", Op: "contains", Value: prefix}}, GroupBy: []string{"platform", "status"},
		}
		scope := jarvisFixtureScope(global)
		got := executeJarvisFixture(t, reader, query, scope)
		var sum, unknown int64
		for _, group := range got.Rows {
			sum += group["device_count"].(int64)
			if group["platform"] == "unknown" {
				unknown += group["device_count"].(int64)
			}
		}
		if sum != got.Totals["device_count"] || sum != 6 || unknown != 2 {
			t.Fatalf("grouped totals=%v rows=%v", got.Totals, got.Rows)
		}
		query.Action, query.GroupBy, query.Limit = jarvisquery.List, nil, 2
		got = executeJarvisFixture(t, reader, query, scope)
		if !got.HasMore || len(got.Rows) != 2 ||
			got.Rows[0]["device_id"] != prefix+"-a" || got.Rows[1]["device_id"] != prefix+"-b" {
			t.Fatalf("list lookahead and ordering: %+v", got)
		}
	})
	t.Run("true zero, query error and closed plan", func(t *testing.T) {
		query := jarvisquery.Query{
			DatasetID: jarvisquery.DatasetDevices, DatasetVersion: 1, Action: jarvisquery.Lookup,
			Filters: []jarvisquery.Filter{{Field: "name", Op: "eq", Value: sharedName + "' OR TRUE"}},
		}
		scope := jarvisFixtureScope(global)
		got := executeJarvisFixture(t, reader, query, scope)
		if got.ResultStatus != "READY" || got.Totals["device_count"] != 0 || len(got.Rows) != 0 {
			t.Fatalf("parameterized lookup should find zero devices: %+v", got)
		}
		query.Filters = []jarvisquery.Filter{{Field: "device_id", Op: "eq", Value: prefix + "-b"}}
		if lookup := executeJarvisFixture(t, reader, query, scope); lookup.Totals["device_count"] != 1 ||
			len(lookup.Rows) != 1 || lookup.Rows[0]["device_id"] != prefix+"-b" {
			t.Fatalf("exact device ID lookup returned %+v", lookup)
		}
		plan, err := jarvisquery.NewPlan(query, scope)
		if err != nil {
			t.Fatal(err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if got, err := reader.Execute(canceled, plan, "canceled"); err == nil || got.ResultStatus == "READY" {
			t.Fatalf("canceled query should have no ready result: %+v %v", got, err)
		}
		if got, err := reader.Execute(ctx, jarvisquery.AuthzQueryPlan{}, "unvalidated"); err == nil || got.ResultStatus == "READY" {
			t.Fatalf("zero-value plan should be rejected: %+v %v", got, err)
		}
	})
}

func executeJarvisFixture(t *testing.T, reader *JarvisQueryReader, query jarvisquery.Query, scope jarvisquery.Scope) jarvisquery.Result {
	t.Helper()
	plan, err := jarvisquery.NewPlan(query, scope)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	result, err := reader.Execute(t.Context(), plan, id)
	if err != nil {
		t.Fatal(err)
	}
	if query.DatasetID != jarvisquery.DatasetDevices {
		raw, err := json.Marshal(result)
		if err != nil || !jarvisquery.ValidateStep2Result(raw, plan.Query(), id) {
			t.Fatalf("reporting fixture produced an invalid DTO: %s (%v)", raw, err)
		}
	}
	return result
}

func jarvisFixtureScope(scope OrganizationScope) jarvisquery.Scope {
	return jarvisquery.Scope{Global: scope.Global, Nodes: scope.Nodes}
}

func TestJarvisQueryPostgresReportingDatasets(t *testing.T) {
	app := openBatch0TestRole(t, "DEVICEOPS_BATCH0_APP_DSN", "deviceops_app")
	openBatch0TestRole(t, "DEVICEOPS_BATCH0_RO_DSN", "deviceops_ro")
	reader, err := OpenJarvisQueryReader(t.Context(), os.Getenv("DEVICEOPS_BATCH0_RO_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })

	prefix := "m3-" + uuid.NewString()
	first, second, hidden := prefix+"-a", prefix+"-b", prefix+"-c"
	name := "共享设备 " + prefix
	region := prefix + "-region"
	regionKey := prefix + "-dimension"
	project := prefix + "-project"
	st := NewPGStore(app)
	if err := st.UpsertLabelKey(t.Context(), LabelKey{Key: regionKey, Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProject(t.Context(), Project{ID: project, DisplayName: project, Dimensions: []string{regionKey}}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{region, region + "-outside"} {
		if _, _, err := st.RegisterOrganizationPathWithLeafValue(t.Context(), project, []LabelValue{{regionKey, value}}); err != nil {
			t.Fatal(err)
		}
	}
	visible := jarvisquery.Scope{Nodes: []jarvisquery.NodeSelector{{ProjectID: project, PathKeys: []string{regionKey}, PathValues: []string{region}}}}
	global := jarvisquery.Scope{Global: true}
	observed := time.Now().UTC().Truncate(time.Second)
	for _, id := range []string{first, second, hidden} {
		migrationExec(t, app, `INSERT INTO fleet.devices
			(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
			VALUES ($1,$2,'fixture','','online',CURRENT_TIMESTAMP,'','{}',CURRENT_TIMESTAMP,'{}','android')`, id, name)
		value := region
		if id == hidden {
			value += "-outside"
		}
		migrationExec(t, app, `INSERT INTO fleet.device_labels (device_id,key,value) VALUES ($1,$2,$3)`, id, regionKey, value)
	}

	t.Run("delivery task object access and counts", func(t *testing.T) {
		restrictedFile, sharedFile := uuid.NewString(), uuid.NewString()
		migrationExec(t, app, `INSERT INTO delivery.files
			(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id)
			VALUES ($1,'fixture package',1,'custom','fixture','/synthetic','restricted',$4,$3,'fixture'),
			($2,'unverified package',1,'custom','fixture','/synthetic','global_shared','','','fixture')`,
			restrictedFile, sharedFile, region, regionKey)

		newTask := func(file any, installArgs string) string {
			t.Helper()
			id := uuid.NewString()
			migrationExec(t, app, `INSERT INTO delivery.release_tasks (task_id,name,file_type,file_id,install_args)
				VALUES ($1,$4,'custom',$2,$3)`, id, file, installArgs, "fixture\u202e \u2028task")
			return id
		}
		newOutcome := func(task string, number int, seed bool, device, file, status string) {
			t.Helper()
			batch := uuid.NewString()
			migrationExec(t, app, `INSERT INTO delivery.release_batches (task_id,batch_id,batch_number,is_seed_batch)
				VALUES ($1,$2,$3,$4)`, task, batch, number, seed)
			migrationExec(t, app, `INSERT INTO delivery.release_batch_devices (batch_id,device_id,file_id,status,error_code)
				VALUES ($1,$2,$3,$4,'UNRECOGNIZED')`, batch, device, file, status)
		}
		queryTask := func(task, action string) jarvisquery.Query {
			return jarvisquery.Query{
				DatasetID: jarvisquery.DatasetDeliveryOutcomes, DatasetVersion: jarvisquery.DatasetVersion, Action: action,
				Filters: []jarvisquery.Filter{{Field: "task_id", Op: "eq", Value: task}},
			}
		}

		pureDownload := newTask(restrictedFile, "  ")
		newOutcome(pureDownload, 0, true, first, restrictedFile, "installed")
		newOutcome(pureDownload, 1, false, first, restrictedFile, "installed")
		newOutcome(pureDownload, 2, false, first, restrictedFile, "downloaded")
		newOutcome(pureDownload, 3, false, second, restrictedFile, "needs_attended")
		newOutcome(pureDownload, 4, false, first, restrictedFile, "install_failed")

		group := queryTask(pureDownload, jarvisquery.Aggregate)
		group.GroupBy = []string{"outcome_status"}
		got := executeJarvisFixture(t, reader, group, visible)
		var groupedDevices int64
		for _, row := range got.Rows {
			groupedDevices += row[jarvisquery.DeviceCount].(int64)
		}
		if got.Totals[jarvisquery.OutcomeCount] != 4 || got.Totals[jarvisquery.DeviceCount] != 2 ||
			groupedDevices != 4 || len(got.Rows) != 4 || got.HasMore {
			t.Fatalf("release grouping must exclude seed and count devices independently in each group: %+v", got)
		}
		for outcome, want := range map[string]int64{"success": 2, "failed": 1, "needs_attended": 1} {
			query := queryTask(pureDownload, jarvisquery.Aggregate)
			query.Filters = append(query.Filters, jarvisquery.Filter{Field: "outcome", Op: "eq", Value: outcome})
			got := executeJarvisFixture(t, reader, query, visible)
			if got.Totals[jarvisquery.OutcomeCount] != want {
				t.Fatalf("semantic outcome %s: %+v", outcome, got)
			}
		}
		list := queryTask(pureDownload, jarvisquery.List)
		list.Limit, list.Metrics = 1, []string{jarvisquery.DeviceCount}
		got = executeJarvisFixture(t, reader, list, visible)
		if !got.HasMore || len(got.Rows) != 1 || got.Totals[jarvisquery.OutcomeCount] != 4 ||
			got.Rows[0]["file_name"] != "fixture package" || got.Rows[0]["task_name"] != "fixture task" || got.Rows[0]["error_code"] != nil {
			t.Fatalf("release pagination and nullable error projection: %+v", got)
		}

		install := newTask(restrictedFile, "--install")
		newOutcome(install, 1, false, first, restrictedFile, "downloaded")
		installed := queryTask(install, jarvisquery.Aggregate)
		installed.Filters = append(installed.Filters, jarvisquery.Filter{Field: "outcome", Op: "eq", Value: "success"})
		if got := executeJarvisFixture(t, reader, installed, visible); got.Totals[jarvisquery.OutcomeCount] != 0 {
			t.Fatalf("download does not complete an installation task: %+v", got)
		}

		for _, tc := range []struct {
			name        string
			taskFile    any
			rowFile     string
			hasSeed     bool
			restrictedN int64
			globalN     int64
		}{
			{"hidden seed member", sharedFile, sharedFile, true, 0, 1},
			{"restricted partition also limits global", restrictedFile, restrictedFile, true, 0, 0},
			{"dangling task file", uuid.NewString(), sharedFile, false, 0, 0},
			{"mismatched row-file metadata", restrictedFile, sharedFile, false, 1, 1},
			{"absent task-file metadata", nil, sharedFile, false, 1, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				task := newTask(tc.taskFile, "")
				newOutcome(task, 1, false, first, tc.rowFile, "pending")
				if tc.hasSeed {
					newOutcome(task, 0, true, hidden, tc.rowFile, "ready")
				}
				query := queryTask(task, jarvisquery.List)
				for _, cases := range []struct {
					scope jarvisquery.Scope
					want  int64
				}{{visible, tc.restrictedN}, {global, tc.globalN}} {
					got := executeJarvisFixture(t, reader, query, cases.scope)
					if got.Totals[jarvisquery.OutcomeCount] != cases.want || int64(len(got.Rows)) != cases.want {
						t.Fatalf("task object access with scope %+v: %+v", cases.scope, got)
					}
					if cases.want != 0 && !tc.hasSeed && got.Rows[0]["file_name"] != nil {
						t.Fatalf("file metadata escaped task/row identity verification: %+v", got)
					}
				}
			})
		}
	})

	migrationExec(t, app, `INSERT INTO telemetry.device_telemetry_samples
		(device_id,received_at,reported_at,cpu_percent,memory_percent,disk_percent,network_rx_bytes,network_tx_bytes)
		VALUES ($1,$2,$2,43,79,62,100,200),
			($1,$2,NULL,0,NULL,'NaN',9007199254740992,0)`, first, observed)
	for _, fixture := range []struct {
		suffix, device, severity string
		at                       time.Time
		resolved                 bool
	}{
		{"-f1", first, "low", observed.Add(-time.Minute), false},
		{"-f2", first, "raw-unrecognized", observed.Add(-time.Minute), true},
		{"-f3", first, "critical", observed.Add(-48 * time.Hour), true},
		{"-f4", hidden, "high", observed.Add(-time.Minute), false},
	} {
		migrationExec(t, app, `INSERT INTO telemetry.fault_logs (id,device_id,type,severity,message,timestamp,resolved)
			VALUES ($1,$2,'network',$3,'synthetic private message',$4,$5)`,
			prefix+fixture.suffix, fixture.device, fixture.severity, fixture.at, fixture.resolved)
	}

	t.Run("health exact and ambiguous lookups", func(t *testing.T) {
		query := jarvisquery.Query{
			DatasetID: jarvisquery.DatasetDeviceHealth, DatasetVersion: jarvisquery.DatasetVersion, Action: jarvisquery.Lookup,
			Filters: []jarvisquery.Filter{{Field: "name", Op: "eq", Value: name}},
		}
		got := executeJarvisFixture(t, reader, query, visible)
		if got.Totals[jarvisquery.DeviceCount] != 2 || len(got.Rows) != 2 || got.Rows[0]["device_id"] != first ||
			got.Rows[1]["device_id"] != second || len(got.Rows[0]) != 2 {
			t.Fatalf("same-name candidates must remain scoped and omit metrics: %+v", got)
		}
		query.Filters = []jarvisquery.Filter{{Field: "device_id", Op: "eq", Value: first}}
		got = executeJarvisFixture(t, reader, query, visible)
		if len(got.Rows) != 1 {
			t.Fatalf("wanted one health row: %+v", got)
		}
		row := got.Rows[0]
		stamp, ok := row["telemetry_received_at"].(time.Time)
		if row["cpu_percent"] != float64(0) || row["memory_percent"] != nil || row["disk_percent"] != nil ||
			row["telemetry_reported_at"] != nil || row["network_rx_bytes"] != nil || row["network_tx_bytes"] != int64(0) ||
			row["open_fault_count"] != int64(1) || !ok || !stamp.Equal(observed) {
			t.Fatalf("latest tie, nullable fields, finite values, open faults: %+v", row)
		}
		query.Filters[0].Value = second
		got = executeJarvisFixture(t, reader, query, visible)
		if len(got.Rows) != 1 || got.Rows[0]["telemetry_received_at"] != nil ||
			got.Rows[0]["cpu_percent"] != nil || got.Rows[0]["open_fault_count"] != int64(0) {
			t.Fatalf("missing health sample remains distinct from metric zero: %+v", got)
		}
		query.Filters[0].Value = hidden
		got = executeJarvisFixture(t, reader, query, visible)
		if got.Totals[jarvisquery.DeviceCount] != 0 || len(got.Rows) != 0 {
			t.Fatalf("hidden exact ID must produce safe empty result: %+v", got)
		}
	})

	t.Run("fault windows, event row limit, and all severity levels", func(t *testing.T) {
		query := jarvisquery.Query{
			DatasetID: jarvisquery.DatasetFaultEvents, DatasetVersion: jarvisquery.DatasetVersion, Action: jarvisquery.List,
			Filters: []jarvisquery.Filter{{Field: "name", Op: "eq", Value: name}}, Limit: 1,
		}
		got := executeJarvisFixture(t, reader, query, visible)
		if got.Totals[jarvisquery.EventCount] != 2 || !got.HasMore || len(got.Rows) != 1 ||
			got.Rows[0]["fault_id"] != prefix+"-f2" || got.Rows[0]["severity"] != "unknown" || len(got.Rows[0]) != 10 {
			t.Fatalf("default time window and stable event ordering: %+v", got)
		}

		query.Action, query.GroupBy = jarvisquery.Aggregate, []string{"severity", "resolved"}
		got = executeJarvisFixture(t, reader, query, visible)
		if len(got.Rows) != 2 || got.HasMore || got.Rows[0]["severity"] != "low" || got.Rows[0]["resolved"] != false ||
			got.Rows[0][jarvisquery.EventCount] != int64(1) {
			t.Fatalf("low severity participates and resolution groups keep boolean type: %+v", got)
		}

		query.Action, query.GroupBy = jarvisquery.List, nil
		query.Filters = append(query.Filters,
			jarvisquery.Filter{Field: "occurred_at", Op: "gte", Value: observed.Add(-48 * time.Hour).Format(time.RFC3339Nano)},
			jarvisquery.Filter{Field: "occurred_at", Op: "lt", Value: observed.Add(-time.Minute).Format(time.RFC3339Nano)})
		got = executeJarvisFixture(t, reader, query, visible)
		if got.Totals[jarvisquery.EventCount] != 1 || got.HasMore || len(got.Rows) != 1 || got.Rows[0]["fault_id"] != prefix+"-f3" {
			t.Fatalf("explicit time window must include its lower and exclude its upper boundary: %+v", got)
		}
	})
}
