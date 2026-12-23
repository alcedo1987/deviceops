package jarvisquery

import (
	_ "embed"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

type deviceTemplateKind struct {
	intent    string
	condition string
	actions   []string
	slots     []string
}

// The registry is independent of the active embedded catalog. Removing a
// template from the active configuration preserves historical observations.
var publishedDeviceTemplates = map[string]deviceTemplateKind{
	"platform_unknown": {"unknown_platform", "unknown_positive", []string{Aggregate, List}, []string{"total", "unknown"}},
	"online_zero":      {"zero_online", "online_zero", []string{Aggregate, List}, []string{"heartbeat_seconds"}},
	"list_truncated":   {"truncated_list", "truncated", []string{List}, []string{"total", "shown"}},
}

func IsPublishedDeviceTemplateID(id string) bool {
	_, known := publishedDeviceTemplates[id]
	return known
}

const (
	PhraseCoverageCovered   = "covered"
	PhraseCoverageCandidate = "candidate"
	PhraseCoverageReview    = "review_scope"
	PhraseCoverageExcluded  = "excluded"
	PhraseCoverageIgnored   = "ignored"
)

type JarvisPhraseCoverageEntry struct {
	PhraseVersion int    `json:"phrase_version"`
	PhraseKey     string `json:"phrase_key"`
	State         string `json:"state"`
	TemplateID    string `json:"template_id,omitempty"`
	Applies       string `json:"applies,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

type phraseCoverageKey struct {
	version int
	key     string
}

type phraseCoverageCatalog struct {
	Version         int                         `json:"version"`
	CatalogRevision int                         `json:"catalog_revision"`
	Entries         []JarvisPhraseCoverageEntry `json:"entries"`
}

//go:embed coverage.v1.json
var jarvisPhraseCoverageJSON string

func JarvisTemplateCatalogRevision() int {
	return deviceExplanationSettings.revision
}

func JarvisPhraseCoverage(version int, key string) (JarvisPhraseCoverageEntry, bool) {
	row, known := deviceExplanationSettings.coverage[phraseCoverageKey{version, key}]
	return row, known
}

func loadJarvisTemplateCatalog(templates, rules, rawCoverage string) (deviceExplanationConfig, error) {
	config, err := loadDeviceExplanationConfig(templates, rules)
	if err != nil {
		return deviceExplanationConfig{}, err
	}
	var coverage phraseCoverageCatalog
	if !strictExplanationDecode(rawCoverage, &coverage) || coverage.Version != 1 ||
		coverage.CatalogRevision != config.revision || len(coverage.Entries) > 128 {
		return deviceExplanationConfig{}, errExplanationConfig
	}
	config.coverage = make(map[phraseCoverageKey]JarvisPhraseCoverageEntry)
	for _, row := range coverage.Entries {
		key := phraseCoverageKey{row.PhraseVersion, row.PhraseKey}
		phrase, valid := ObservationPhrase(row.PhraseKey, row.PhraseVersion)
		if _, duplicate := config.coverage[key]; duplicate || !valid || phrase == "" ||
			!validJarvisPhraseCoverage(row, config.templates) {
			return deviceExplanationConfig{}, errExplanationConfig
		}
		config.coverage[key] = row
	}
	return config, nil
}

func validJarvisPhraseCoverage(row JarvisPhraseCoverageEntry, templates []deviceExplanationTemplate) bool {
	key, _, hasSuffix := strings.Cut(row.PhraseKey, ":")
	if key == "historical_trend" || key == "monitoring_operation" {
		return row.State == PhraseCoverageExcluded && row.TemplateID == "" && row.Applies == "" && row.Reason == "outside_capability"
	}
	if hasSuffix && row.State != PhraseCoverageReview && row.State != PhraseCoverageIgnored {
		return false
	}
	if row.State == PhraseCoverageCovered {
		return row.Reason == "" && slices.ContainsFunc(templates, func(template deviceExplanationTemplate) bool {
			return row.TemplateID == template.ID && slices.Contains(template.Preconditions, row.Applies)
		})
	}
	if row.TemplateID != "" || row.Applies != "" {
		return false
	}
	switch row.State {
	case PhraseCoverageCandidate:
		return row.Reason == ""
	case PhraseCoverageReview:
		return row.Reason == "context_review"
	case PhraseCoverageExcluded:
		return row.Reason == "outside_capability"
	case PhraseCoverageIgnored:
		return row.Reason == "reviewed_ignore"
	default:
		return false
	}
}

// ValidateJarvisTemplateCatalog runs the same compiler used by the planner.
// A nil input selects the corresponding embedded configuration.
func ValidateJarvisTemplateCatalog(templates, rules, coverage []byte) error {
	templatesText, rulesText, coverageText := deviceTemplateJSON, deviceRuleJSON, jarvisPhraseCoverageJSON
	if templates != nil {
		templatesText = string(templates)
	}
	if rules != nil {
		rulesText = string(rules)
	}
	if coverage != nil {
		coverageText = string(coverage)
	}
	_, err := loadJarvisTemplateCatalog(templatesText, rulesText, coverageText)
	return err
}

// ValidateJarvisTemplateCatalogRevision compares template semantics against a
// trusted reviewed export. The initial catalog predates its revision field.
func ValidateJarvisTemplateCatalogRevision(base, current []byte) error {
	currentText := deviceTemplateJSON
	if current != nil {
		currentText = string(current)
	}
	next, err := loadDeviceExplanationConfig(currentText, deviceRuleJSON)
	if err != nil {
		return err
	}
	var old deviceTemplateConfig
	if !strictExplanationDecode(string(base), &old) || old.Version != 1 || old.CatalogRevision < 0 ||
		len(old.Templates) > 32 {
		return fmt.Errorf("invalid reviewed template baseline")
	}
	oldRevision := max(old.CatalogRevision, 1)
	if next.revision < oldRevision {
		return fmt.Errorf("catalog_revision regressed")
	}
	byID := make(map[string]deviceExplanationTemplate, len(old.Templates))
	for _, template := range old.Templates {
		if _, seen := byID[template.ID]; seen || !IsPublishedDeviceTemplateID(template.ID) ||
			template.Version < 1 || template.Version > oldRevision {
			return fmt.Errorf("invalid reviewed template baseline")
		}
		byID[template.ID] = template
	}

	changed := len(next.templates) != len(byID)
	for _, template := range next.templates {
		previous, found := byID[template.ID]
		if !found {
			changed = true
			continue
		}
		// A version-only bump is not a change to template behavior.
		previousVersion := previous.Version
		previous.Version = template.Version
		if template.Version < previousVersion {
			return fmt.Errorf("template version regressed")
		}
		if !reflect.DeepEqual(previous, template) {
			changed = true
			if template.Version <= previousVersion {
				return fmt.Errorf("changed template requires a higher version")
			}
		} else if template.Version != previousVersion {
			changed = true
		}
	}
	if changed && next.revision <= oldRevision {
		return fmt.Errorf("changed template catalog requires a higher catalog_revision")
	}
	return nil
}

func validDeviceTemplateCopy(template deviceExplanationTemplate, constants map[string]int64) bool {
	covered := make(map[string]bool)
	for _, turn := range deviceTemplateValidationFixtures() {
		facts, eligible := deviceTemplateFacts(turn, template, constants)
		if !eligible {
			continue
		}
		if code := checkDeviceExplanation(turn, deviceTemplateMessage(turn, template, facts), nil); code != "" {
			return false
		}
		covered[turn.Action] = true
	}
	return len(covered) == len(template.Actions)
}

func deviceTemplateValidationFixtures() []ContextTurn {
	anchor := func(action string, summary CollectionSummary, filters ...Filter) ContextTurn {
		return ContextTurn{Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: action,
			Summary: &summary, Query: &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: action, Filters: filters}}
	}
	list := func(total, shown int64, limit int, truncation string, platforms, statuses map[string]int64, filters ...Filter) ContextTurn {
		return anchor(List, CollectionSummary{Version: 1, Total: total, Shown: &shown, Limit: limit, HasMore: new(total > shown),
			Truncation: truncation, Platform: platforms, Status: statuses}, filters...)
	}
	online := Filter{Field: "status", Op: "eq", Value: "online"}
	return []ContextTurn{
		anchor(Aggregate, CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 13, "windows": 26}}),
		anchor(Aggregate, CollectionSummary{Version: 1, Total: MaxCollectionCount, Platform: map[string]int64{"unknown": MaxCollectionCount}}),
		anchor(Aggregate, CollectionSummary{Version: 1, Total: 79, Status: map[string]int64{"online": 0, "offline": 79}}),
		anchor(Aggregate, CollectionSummary{Version: 1}, online),
		list(13, 13, DefaultLimit, "", map[string]int64{"unknown": 5, "windows": 8}, map[string]int64{"online": 0, "offline": 13}),
		list(0, 0, DefaultLimit, "", nil, nil, online),
		list(39, DefaultLimit, DefaultLimit, TruncationQueryLimit, nil, nil),
		list(MaxCollectionCount, MaxLimit, MaxLimit, TruncationQueryLimit, nil, nil),
		list(58, 7, 7, TruncationQueryLimit, nil, nil),
		list(35, 13, MaxLimit, TruncationPayloadBudget, nil, nil),
		list(35, 13, DefaultLimit, TruncationBoth, nil, nil),
		list(39, DefaultLimit, DefaultLimit, "", nil, nil),
	}
}
