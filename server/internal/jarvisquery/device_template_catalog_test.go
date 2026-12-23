package jarvisquery

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestJarvisTemplateCatalogCompile(t *testing.T) {
	if err := ValidateJarvisTemplateCatalog(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	var catalog deviceTemplateConfig
	if !strictExplanationDecode(deviceTemplateJSON, &catalog) || JarvisTemplateCatalogRevision() != catalog.CatalogRevision {
		t.Fatal("embedded catalog revision does not match the covered rollout")
	}
	for _, version := range []int{1, 2} {
		row, ok := JarvisPhraseCoverage(version, "platform_unknown")
		if !ok || row.State != PhraseCoverageCovered || row.TemplateID != "platform_unknown" {
			t.Fatalf("v%d active coverage = %+v", version, row)
		}
		row, ok = JarvisPhraseCoverage(version, "platform_unknown:device")
		if !ok || row.State != PhraseCoverageReview || row.TemplateID != "" {
			t.Fatalf("v%d device suffix coverage = %+v", version, row)
		}
	}
	if _, ok := JarvisPhraseCoverage(1, "heartbeat_policy"); ok {
		t.Fatal("v2 topic may not be projected into the historical vocabulary")
	}
	if row, ok := JarvisPhraseCoverage(2, "heartbeat_policy"); !ok || row.State != PhraseCoverageCandidate {
		t.Fatalf("v2 coverage candidate = %+v", row)
	}
	if _, ok := JarvisPhraseCoverage(2, "unclassified"); ok {
		t.Fatal("unsupported phrases may not become template candidates")
	}

	for _, tc := range []struct{ name, old, next string }{
		{"number", "该分类包含未填写或未归类的平台值。", "该分类共有 777 台。"},
		{"entity", "该分类包含未填写或未归类的平台值。", "其中有 DEV-777。"},
		{"intent", "该分类包含未填写或未归类的平台值。", "请重启设备。"},
		{"format", "该分类包含未填写或未归类的平台值。", "<b>仅说明</b>"},
		{"normalized duplicate alias", "为什么没有平台类型？", "为什么没有  系统平台?"},
		{"generic alias", "为什么没有系统平台？", "平台"},
		{"structured alias", "为什么没有系统平台？", "列出这些未上报平台的设备"},
		{"unsafe alias", "为什么没有系统平台？", "为什么要重启平台设备？"},
		{"missing slot", `"fact_slots": ["total", "unknown"]`, `"fact_slots": ["total"]`},
		{"missing action", `"actions": ["aggregate", "list"]`, `"actions": []`},
		{"missing condition", `"preconditions": ["unknown_positive"]`, `"preconditions": []`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			templates := strings.Replace(deviceTemplateJSON, tc.old, tc.next, 1)
			if templates == deviceTemplateJSON {
				t.Fatal("mutation did not match fixture")
			}
			if err := ValidateJarvisTemplateCatalog([]byte(templates), nil, nil); err == nil {
				t.Fatal("unsafe template accepted")
			}
		})
	}
	for _, tc := range []struct{ name, old, next string }{
		{"catalog revision", `"catalog_revision": 2`, `"catalog_revision": 9`},
		{"invalid topic", `"phrase_key": "platform_unknown"`, `"phrase_key": "external_text"`},
		{"condition mismatch", `"applies": "unknown_positive"`, `"applies": "online_zero"`},
		{"duplicate topic identity", `"phrase_key": "platform_unknown:device"`, `"phrase_key": "platform_unknown"`},
		{"historical trend promotion", `"phrase_key": "historical_trend", "state": "excluded", "reason": "outside_capability"`, `"phrase_key": "historical_trend", "state": "candidate"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coverage := strings.Replace(jarvisPhraseCoverageJSON, tc.old, tc.next, 1)
			if coverage == jarvisPhraseCoverageJSON {
				t.Fatal("mutation did not match fixture")
			}
			if err := ValidateJarvisTemplateCatalog(nil, nil, []byte(coverage)); err == nil {
				t.Fatal("unsafe coverage accepted")
			}
		})
	}
}

func TestJarvisTemplateCatalogRevision(t *testing.T) {
	if err := ValidateJarvisTemplateCatalogRevision([]byte(deviceTemplateJSON), nil); err != nil {
		t.Fatal(err)
	}

	newCopy := strings.Replace(deviceTemplateJSON, "该分类包含未填写或未归类的平台值。", "未填写的值归到该分类。", 1)
	if err := ValidateJarvisTemplateCatalog([]byte(newCopy), nil, nil); err != nil {
		t.Fatalf("copy mutation should be semantically valid: %v", err)
	}
	if err := ValidateJarvisTemplateCatalogRevision([]byte(deviceTemplateJSON), []byte(newCopy)); err == nil {
		t.Fatal("unversioned semantic change accepted")
	}
	newRevision := strings.Replace(newCopy, `"catalog_revision": 2`, `"catalog_revision": 3`, 1)
	newRevision = strings.Replace(newRevision, `"id": "platform_unknown",
      "version": 2`, `"id": "platform_unknown",
      "version": 3`, 1)
	if err := ValidateJarvisTemplateCatalogRevision([]byte(deviceTemplateJSON), []byte(newRevision)); err != nil {
		t.Fatal(err)
	}
}

func TestRegisteredTemplateIDsAreIndependentOfActiveCatalog(t *testing.T) {
	const empty = `{"version":1,"catalog_revision":2,"templates":[]}`
	compiled, err := loadDeviceExplanationConfig(empty, deviceRuleJSON)
	if err != nil || len(compiled.templates) != 0 {
		t.Fatalf("compile disabled catalog: %v", err)
	}
	o := ObservationV1{Version: 1, DecisionRoute: "template_a", DeliveryRoute: "template_a", TemplateID: "platform_unknown"}
	if !IsPublishedDeviceTemplateID(o.TemplateID) || !o.Valid() || IsPublishedDeviceTemplateID("unsupported") {
		t.Fatal("historical observation support tracks published IDs")
	}
}

func TestActiveDeviceTemplatesHaveGoldenSelectionCoverage(t *testing.T) {
	selected := make(map[string]bool)
	for _, fixture := range loadGoldenQueries(t) {
		if fixture.Expected.ExpectRoute != "template_a" || fixture.Expected.ExpectDecision != "template_a" {
			continue
		}
		for _, reply := range fixture.Script {
			if reply.Tool != deviceExplanationTemplateTool {
				continue
			}
			var args struct {
				ID    string `json:"template_id"`
				Focus string `json:"focus"`
			}
			if err := json.Unmarshal(reply.Arguments, &args); err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(deviceExplanationSettings.templates, func(tpl deviceExplanationTemplate) bool {
				return tpl.ID == args.ID && tpl.IntentKey == args.Focus
			}) {
				selected[args.ID] = true
			}
		}
	}
	for _, tpl := range deviceExplanationSettings.templates {
		if !selected[tpl.ID] {
			t.Fatalf("active template %s needs a positive Golden selection", tpl.ID)
		}
	}
}
