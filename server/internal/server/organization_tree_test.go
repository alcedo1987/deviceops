package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestPhase1OrganizationTree(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	ctx := t.Context()
	for _, v := range []store.LabelValue{
		{Key: "p1-site", Value: "main"},
		{Key: fileACLKey, Value: "A"},
		{Key: fileACLKey, Value: "B"},
		{Key: "p1-level", Value: "shared-floor"},
		{Key: "p1-level", Value: "empty-floor"},
	} {
		if err := f.store.UpsertLabelKey(ctx, store.LabelKey{Key: v.Key, Kind: store.LabelKindDimension, Controlled: true}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.UpsertLabelValue(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, project := range []store.Project{
		{ID: "p1-site", DisplayName: "P1 site", Dimensions: []string{"p1-site", fileACLKey, "p1-level"}},
		{ID: "p1-private", DisplayName: "P1 hidden project", Dimensions: []string{"p1-level"}},
	} {
		if err := f.store.UpsertProject(ctx, project); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{dashboardReleaseDeviceA, dashboardReleaseDeviceB} {
		for _, v := range []store.LabelValue{{Key: "p1-site", Value: "main"}, {Key: "p1-level", Value: "shared-floor"}} {
			if err := f.store.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: id, Key: v.Key, Value: v.Value, Source: "manual"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	const tree = "/api/v1/ops/catalog/organization-tree"
	root := store.OrganizationNodeID("p1-site", nil)
	a := []store.LabelValue{{Key: "p1-site", Value: "main"}, {Key: fileACLKey, Value: "A"}}
	b := []store.LabelValue{{Key: "p1-site", Value: "main"}, {Key: fileACLKey, Value: "B"}}
	hidden := store.OrganizationNodeID("p1-site", b)
	deviceNode := store.OrganizationNodeID("p1-site", a)

	for _, tc := range []struct {
		role, path string
		status     int
	}{
		{"scoped", tree, 200}, {"viewer", tree, 200}, {"admin", tree, 200},
		{"empty", tree, 403}, {"", tree, 401}, {"expired", tree, 401},
		{"scoped", tree + "?page_size=11", 400}, {"scoped", tree + "?page=1&page=2", 400},
		{"scoped", "/api/v1/ops/catalog/projects", 403},
		{"scoped", "/api/v1/ops/catalog/label-keys", 403},
	} {
		w := fileACLSend(h, dashboardReleaseRequest("GET", tc.path, "", cookies[tc.role]))
		p001Status(t, w, tc.status)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cacheable organization response: %s", tc.path)
		}
	}
	w := fileACLSend(h, dashboardReleaseRequest("GET", tree+"?q=shared-floor", "", cookies["scoped"]))
	var result store.OrganizationTreePage
	p001Status(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Total != 1 ||
		len(result.Ancestors) != 3 || strings.Contains(w.Body.String(), hidden) ||
		strings.Contains(w.Body.String(), "P1 hidden project") {
		t.Fatalf("scoped organization search: %s (%v)", w.Body, err)
	}
	for _, query := range []string{
		"?parent_id=" + hidden, "?parent_id=" + strings.Repeat("0", 64), "?project_id=p1-private",
	} {
		w = fileACLSend(h, dashboardReleaseRequest("GET", tree+query, "", cookies["scoped"]))
		p001Status(t, w, 200)
		if body := w.Body.String(); !strings.Contains(body, `"nodes":[]`) ||
			!strings.Contains(body, `"ancestors":[]`) || !strings.Contains(body, `"total":0`) {
			t.Fatalf("hidden or unknown node: %s", body)
		}
	}

	const register = `{"project_id":"p1-site","path":[{"key":"p1-site","value":"main"},{"key":"` + fileACLKey + `","value":"A"},{"key":"p1-level","value":"empty-floor"}]}`
	for _, role := range []string{"viewer", "scoped", "operator"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("POST", tree, register, cookies[role])), 403)
	}
	for _, created := range []string{"true", "false"} {
		w = fileACLSend(h, dashboardReleaseRequest("POST", tree, register, cookies["admin"]))
		p001Status(t, w, 200)
		if !strings.Contains(w.Body.String(), `"created":`+created) || !strings.Contains(w.Body.String(), `"device_count":0`) {
			t.Fatalf("precreated path: %s", w.Body)
		}
	}
	cross := dashboardReleaseRequest("POST", tree, register, cookies["admin"])
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	p001Status(t, fileACLSend(h, cross), 403)

	novel := strings.Replace(register, "empty-floor", "new-floor", 1)
	withNovel := strings.TrimSuffix(novel, "}") + `,"create_leaf_value":true}`
	for _, role := range []string{"viewer", "scoped", "operator"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("POST", tree, withNovel, cookies[role])), 403)
	}
	for _, data := range []string{novel, strings.Replace(withNovel, `"value":"main"`, `"value":"missing-ancestor"`, 1)} {
		w = fileACLSend(h, dashboardReleaseRequest("POST", tree, data, cookies["admin"]))
		p001Status(t, w, 400)
		if !strings.Contains(w.Body.String(), "CONTROLLED_VALUE_REJECTED") {
			t.Fatalf("invalid organization value: %s", w.Body)
		}
	}
	for _, created := range []string{"true", "false"} {
		w = fileACLSend(h, dashboardReleaseRequest("POST", tree, withNovel, cookies["admin"]))
		p001Status(t, w, 200)
		if !strings.Contains(w.Body.String(), `"created":`+created) ||
			!strings.Contains(w.Body.String(), `"name":"new-floor"`) {
			t.Fatalf("precreated novel path: %s", w.Body)
		}
	}

	const devices = "/api/v1/ops/devices"
	w = fileACLSend(h, dashboardReleaseRequest("GET", devices+"?org_node_id="+deviceNode+"&page_size=10", "", cookies["scoped"]))
	p001Status(t, w, 200)
	if body := w.Body.String(); !strings.Contains(body, dashboardReleaseDeviceA) ||
		strings.Contains(body, dashboardReleaseDeviceB) || !strings.Contains(body, `"organization_project_id":"p1-site"`) ||
		!strings.Contains(body, `"page_size":10`) ||
		!strings.Contains(body, `"organization_project_names":{"p1-site":"P1 site"}`) {
		t.Fatalf("scoped device page: %s", body)
	}
	w = fileACLSend(h, dashboardReleaseRequest("GET", devices+"?org_node_id="+root+"&page=2", "", cookies["scoped"]))
	p001Status(t, w, 200)
	if !strings.Contains(w.Body.String(), `"devices":[]`) ||
		!strings.Contains(w.Body.String(), `"organization_project_names":{}`) {
		t.Fatalf("out-of-range device page: %s", w.Body)
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", devices+"?org_node_id=%zz", "", cookies["scoped"])), 400)
	for _, req := range []*http.Request{
		dashboardReleaseRequest("GET", devices, "", cookies["scoped"]),
		dashboardReleaseRequest("GET", devices+"?org_node_id="+hidden+"&page=2", "", nil),
	} {
		if req.URL.RawQuery != "" {
			req.Header.Set("Authorization", "Bearer "+cli)
		}
		w = fileACLSend(h, req)
		p001Status(t, w, 200)
		if strings.Contains(w.Body.String(), "organization_path") || strings.Contains(w.Body.String(), "page_size") {
			t.Fatalf("legacy device listing changed: %s", w.Body)
		}
	}
}

func TestPhase1OrganizationPlatformAliases(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	for _, fixture := range []struct{ id, platform string }{
		{dashboardReleaseDeviceA, "win"},
		{dashboardReleaseDeviceB, "darwin"},
	} {
		if _, err := f.store.PersistDeviceObservability(t.Context(), store.DeviceObservabilityReport{
			DeviceID: fixture.id, Platform: fixture.platform, Inventory: &store.DeviceInventory{},
		}); err != nil {
			t.Fatal(err)
		}
	}

	windows := map[string]string{dashboardReleaseDeviceA: "win", dashboardReleaseDeviceA2: "windows"}
	macos := map[string]string{dashboardReleaseDeviceB: "darwin"}
	for _, tc := range []struct {
		role, filter string
		want         map[string]string
	}{
		{"scoped", "windows", windows},
		{"scoped", "win", windows},
		{"admin", "macos", macos},
		{"admin", "darwin", macos},
		{"scoped", "macos", nil},
	} {
		t.Run(tc.role+"/"+tc.filter, func(t *testing.T) {
			w := fileACLSend(h, dashboardReleaseRequest("GET", "/api/v1/ops/devices?platform="+tc.filter, "", cookies[tc.role]))
			p001Status(t, w, 200)
			var page struct {
				Devices []struct {
					ID       string `json:"id"`
					Platform string `json:"platform"`
				} `json:"devices"`
				Total int `json:"total"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			reported := make(map[string]string, len(page.Devices))
			for _, row := range page.Devices {
				reported[row.ID] = row.Platform
			}
			if page.Total != len(tc.want) || len(page.Devices) != len(tc.want) || !maps.Equal(reported, tc.want) {
				t.Fatalf("devices for %s/%s = %+v (total %d), want %v", tc.role, tc.filter, reported, page.Total, tc.want)
			}
		})
	}
}

type organizationUnavailableStore struct{ store.Store }

func (s organizationUnavailableStore) ListOrganizationTree(context.Context, store.OrganizationScope, store.OrganizationTreeQuery) (store.OrganizationTreePage, error) {
	return store.OrganizationTreePage{}, errors.New("organization fixture unavailable")
}

func TestPhase1OrganizationTreeAuthorityUnavailable(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	f.srv.store = organizationUnavailableStore{Store: f.srv.store}
	w := fileACLSend(h, dashboardReleaseRequest("GET", consoleCatalogPrefix+"organization-tree", "", cookies["admin"]))
	p001Status(t, w, 503)
	if !strings.Contains(w.Body.String(), "AUTHORITY_UNAVAILABLE") {
		t.Fatalf("authority error payload: %s", w.Body)
	}
}
