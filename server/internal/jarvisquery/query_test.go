package jarvisquery

import (
	"errors"
	"reflect"
	"testing"
)

func TestBuddyIntent(t *testing.T) {
	catalog := AuthorizedCatalog(Scope{Global: true}, true, true)
	for _, test := range []struct {
		input, target, action, organization string
		explicit, remote                    bool
		filters                             []Filter
	}{
		{input: "有多少台设备在线", target: "devices", action: Aggregate, filters: []Filter{{"status", "eq", "online"}}},
		{input: "Android有多少台?", target: "devices", action: Aggregate, filters: []Filter{{"platform", "eq", "android"}}},
		{input: "Linux有几台", target: "devices", action: Aggregate, filters: []Filter{{"platform", "eq", "linux"}}},
		{input: "Android"},
		{input: "Android有多少？"},
		{input: "Win11 设备有多少台？"},
		{input: "Android 14 有多少台？"},
		{input: "帮我搜一下有多少台 `windwos` 设备在线", target: "devices", action: Aggregate, explicit: true,
			filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}}},
		{input: "列出总部在线的 Android 设备", target: "devices", action: List, organization: "总部", explicit: true,
			filters: []Filter{{"status", "eq", "online"}, {"platform", "eq", "android"}}},
		{input: "我想远程操作一台安卓设备", target: "remote", action: List, remote: true,
			filters: []Filter{{"platform", "eq", "android"}, {"status", "eq", "online"}}},
		{input: "打开待审批的恢复提案", target: "recovery", explicit: true},
		{input: "远程桌面入口", target: "remote", explicit: true},
		{input: "打开终端拉取文件", target: "files", explicit: true},
		{input: "对比华东和华南上周在线率谁下降得更快"},
		{input: "对比华东和华南上周在线设备数"},
		{input: "有多少台系统负载超过百分之八十的设备在线"},
		{input: "查找设备名：\"windwos\"", target: "devices", action: Lookup,
			filters: []Filter{{"name", "eq", "windwos"}}},
		{input: "查找设备 ID：DEV-001", target: "devices", action: Lookup,
			filters: []Filter{{"device_id", "eq", "DEV-001"}}},
		{input: "打开设备ID：DEV-001", target: "devices", action: Lookup, explicit: true,
			filters: []Filter{{"device_id", "eq", "DEV-001"}}},
		{input: "组织：\"windwos\" 有多少台在线设备", target: "devices", action: Aggregate, organization: "windwos",
			filters: []Filter{{"status", "eq", "online"}}},
	} {
		t.Run(test.input, func(t *testing.T) {
			got, err := ResolveIntent(t.Context(), BM25{}, test.input, catalog)
			if err != nil || got.Target != test.target || got.Organization != test.organization ||
				got.ExplicitAction != test.explicit || got.Remote != test.remote {
				t.Fatalf("intent %+v, %v", got, err)
			}
			if got.Query == nil {
				if test.action != "" || len(test.filters) > 0 {
					t.Fatal("missing normalized query")
				}
			} else if got.Query.Action != test.action || !reflect.DeepEqual(got.Query.Filters, test.filters) {
				t.Fatalf("query %+v", got.Query)
			}
			if test.remote && (got.Query == nil || !got.Query.RemoteSelection || got.Query.Limit != RemoteLimit) {
				t.Fatalf("remote query is not the bounded candidate cohort: %+v", got.Query)
			}
		})
	}
	_, err := ResolveIntent(t.Context(), BM25{}, "我想远程操作一台安卓设备", AuthorizedCatalog(Scope{Global: true}, false, false))
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer remote: %v", err)
	}
}

func TestNewPlanGuard(t *testing.T) {
	q := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"status", "eq", "online"}}, GroupBy: []string{"platform"}}
	scope := Scope{Grants: []LabelGrant{{"region", "A"}}}
	plan, err := NewPlan(q, scope)
	if err != nil {
		t.Fatal(err)
	}
	q.Filters[0].Value = "error"
	view := plan.Query()
	view.GroupBy[0] = "status"
	scope.Grants[0].Value = "B"
	if plan.Query().Filters[0].Value != "online" || plan.Query().GroupBy[0] != "platform" || plan.Scope().Grants[0].Value != "A" {
		t.Fatal("authorized plan retains caller-mutable storage")
	}
	for _, mutate := range []func(*Query){
		func(q *Query) { q.DatasetVersion++ },
		func(q *Query) { q.Filters[0].Op = "OR TRUE" },
		func(q *Query) { q.Filters[0].Field = "token" },
		func(q *Query) { q.Filters[0].Value = "online' OR true" },
		func(q *Query) { q.GroupBy = []string{"name"} },
		func(q *Query) { q.Metrics = []string{"AVG(device_secret)"} },
		func(q *Query) { q.Limit = MaxLimit + 1 },
	} {
		candidate := plan.Query()
		mutate(&candidate)
		if _, err := NewPlan(candidate, scope); !errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("accepted invalid query %+v (%v)", candidate, err)
		}
	}
	if _, err := NewPlan(plan.Query(), Scope{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("accepted absent scope (%v)", err)
	}
}

func BenchmarkBuddyBM25(b *testing.B) {
	catalog := AuthorizedCatalog(Scope{Global: true}, true, true)
	for b.Loop() {
		_, _ = (BM25{}).Search(b.Context(), "帮我搜一下有多少台 windwos 设备在线", catalog)
	}
}
