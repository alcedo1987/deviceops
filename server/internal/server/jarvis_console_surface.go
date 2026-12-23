package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	jarvisConsoleA2UIVersion = "1.0"
	jarvisConsoleA2UICatalog = "deviceops:jarvis.console.v1"
	jarvisConsoleA2UIHeader  = "X-DeviceOps-Jarvis-Surface"
	jarvisConsoleA2UITurn    = "/turn"
)

type jarvisConsoleResponseTurn struct {
	store.JarvisConsoleTurn
	Surface           *jarvisConsoleSurface `json:"surface,omitempty"`
	RemoteInteractive bool                  `json:"remote_interactive,omitempty"`
}

type jarvisConsoleSurface struct {
	Version       string                     `json:"version"`
	CreateSurface jarvisConsoleSurfaceCreate `json:"createSurface"`
}

type jarvisConsoleSurfaceCreate struct {
	SurfaceID     string                           `json:"surfaceId"`
	CatalogID     string                           `json:"catalogId"`
	SendDataModel bool                             `json:"sendDataModel"`
	Components    [1]jarvisConsoleSurfaceComponent `json:"components"`
	DataModel     jarvisConsoleSurfaceModel        `json:"dataModel"`
}

type jarvisConsoleSurfaceComponent struct {
	ID        string                      `json:"id"`
	Component string                      `json:"component"`
	Turn      jarvisConsoleSurfaceBinding `json:"turn"`
}

type jarvisConsoleSurfaceBinding struct {
	Path string `json:"@path"`
}

type jarvisConsoleSurfaceModel struct {
	Turn jarvisConsoleSurfaceTurn `json:"turn"`
}

type jarvisConsoleSurfaceTurn struct {
	Ordinal int64 `json:"ordinal"`
}

type jarvisConsoleExplanation struct {
	SchemaVersion   int64                         `json:"schema_version"`
	SourceOrdinal   int64                         `json:"source_ordinal"`
	Recommendations []jarvisConsoleRecommendation `json:"recommendations,omitempty"`
}

type jarvisConsoleRecommendation struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// jarvisConsoleTurnResponse projects a one-shot, opt-in surface over an already
// authorized turn. The surface binds only the sibling DTO's ordinal. The host
// owns the registered components and their actions, and nothing in this
// projection is persisted or grants permission to start a remote session.
func jarvisConsoleTurnResponse(r *http.Request, turn store.JarvisConsoleTurn, live, remoteInteractive bool) jarvisConsoleResponseTurn {
	turn = validateJarvisConsoleTurnDTO(turn)
	out := jarvisConsoleResponseTurn{JarvisConsoleTurn: turn}
	if turn.Masked || !live || turn.Status != "completed" || !jarvisUUID(turn.ID) ||
		turn.Ordinal < 1 || turn.Ordinal > jarvisAgentMaxSafeInt {
		return out
	}
	component := jarvisConsoleTurnComponent(turn)
	if component == "" {
		return out
	}
	out.RemoteInteractive = remoteInteractive && turn.Query.RemoteSelection &&
		(component == "DeviceCandidatePicker" || component == "OrganizationClarification")
	if header := r.Header.Values(jarvisConsoleA2UIHeader); len(header) != 1 || header[0] != jarvisConsoleA2UIVersion {
		return out
	}
	out.Surface = &jarvisConsoleSurface{
		Version: jarvisConsoleA2UIVersion,
		CreateSurface: jarvisConsoleSurfaceCreate{
			SurfaceID: "jarvis-turn-" + turn.ID, CatalogID: jarvisConsoleA2UICatalog,
			Components: [1]jarvisConsoleSurfaceComponent{{
				ID: "root", Component: component, Turn: jarvisConsoleSurfaceBinding{Path: jarvisConsoleA2UITurn},
			}},
			DataModel: jarvisConsoleSurfaceModel{Turn: jarvisConsoleSurfaceTurn{Ordinal: turn.Ordinal}},
		},
	}
	return out
}

// The same DTO validation applies to live turns, history, and replays.
func validateJarvisConsoleTurnDTO(turn store.JarvisConsoleTurn) store.JarvisConsoleTurn {
	if turn.Masked {
		return store.JarvisConsoleTurn{
			ID: turn.ID, Ordinal: turn.Ordinal, Kind: turn.Kind, Status: turn.Status,
			CreatedAt: turn.CreatedAt, CompletedAt: turn.CompletedAt, Masked: true,
		}
	}
	turn.Display = projectJarvisConsoleDisplay(turn)
	isReporting := func(id string) bool { return id != "" && id != jarvisquery.DatasetDevices }
	if !isReporting(turn.DatasetID) && (turn.Query == nil || !isReporting(turn.Query.DatasetID)) {
		return turn
	}
	if turn.Status != "completed" && turn.Query == nil && len(turn.Result) == 0 && turn.ObservedAt == nil {
		return turn
	}
	if turn.Status == "completed" && turn.Kind == "query" && turn.Query != nil && turn.DatasetID == turn.Query.DatasetID &&
		jarvisquery.ValidateStep2Result(turn.Result, *turn.Query, turn.ID) {
		turn.Display = nil
		return turn
	}
	turn.Status, turn.Query, turn.Result, turn.ObservedAt = "failed", nil, nil, nil
	turn.Display = []byte(`{"error_code":"QUERY_RESULT_INVALID","message":"查询结果无法核验，请重新查询。"}`)
	return turn
}

func projectJarvisConsoleDisplay(turn store.JarvisConsoleTurn) json.RawMessage {
	var fields map[string]json.RawMessage
	if len(turn.Display) == 0 || json.Unmarshal(turn.Display, &fields) != nil {
		return turn.Display
	}
	if raw, hasExplanation := fields["explanation"]; hasExplanation {
		return projectJarvisConsoleExplanation(turn, fields, raw)
	}
	raw, hasRecommendations := fields["recommendations"]
	if !hasRecommendations {
		return turn.Display
	}
	recommendations, valid := decodeJarvisConsoleRecommendations(raw)
	if !valid || turn.Kind != "query" || turn.Status != "completed" || turn.DatasetID != jarvisquery.DatasetDevices ||
		turn.Query == nil || turn.Query.DatasetID != turn.DatasetID || turn.Query.DatasetVersion != jarvisquery.DatasetVersion ||
		turn.Query.RemoteSelection || len(turn.Result) == 0 ||
		!oneOfConsoleTabs(turn.Query.Action, jarvisquery.Aggregate, jarvisquery.List) {
		delete(fields, "recommendations")
	} else {
		fields["recommendations"], _ = json.Marshal(recommendations)
	}
	projected, _ := json.Marshal(fields)
	return projected
}

func projectJarvisConsoleExplanation(turn store.JarvisConsoleTurn, fields map[string]json.RawMessage, raw json.RawMessage) json.RawMessage {
	if len(fields) != 2 || turn.Kind != "query" || turn.Status != "completed" || turn.DatasetID != jarvisquery.DatasetDevices ||
		turn.Query != nil || len(turn.Result) != 0 || turn.ObservedAt != nil || turn.RunID != "" || turn.ClarificationActive {
		return nil
	}
	var message string
	var explanationFields map[string]json.RawMessage
	var explanation jarvisConsoleExplanation
	if json.Unmarshal(fields["message"], &message) != nil || !jarvisConsoleDisplayText(message, 640) || utf8.RuneCountInString(message) > 200 ||
		json.Unmarshal(raw, &explanationFields) != nil || json.Unmarshal(explanationFields["schema_version"], &explanation.SchemaVersion) != nil ||
		explanation.SchemaVersion < 1 || explanation.SchemaVersion > jarvisAgentMaxSafeInt {
		return nil
	}
	display := jarvisConsoleDisplay{Message: message}
	if explanation.SchemaVersion == 1 {
		if turn.Ordinal > jarvisAgentMaxSafeInt || json.Unmarshal(explanationFields["source_ordinal"], &explanation.SourceOrdinal) != nil ||
			explanation.SourceOrdinal < 1 || explanation.SourceOrdinal >= turn.Ordinal {
			return nil
		}
		if raw, ok := explanationFields["recommendations"]; ok {
			var valid bool
			explanation.Recommendations, valid = decodeJarvisConsoleRecommendations(raw)
			if !valid {
				return nil
			}
			delete(explanationFields, "recommendations")
		}
		if len(explanationFields) != 2 {
			return nil
		}
		display.Explanation = &explanation
	}
	projected, _ := json.Marshal(display)
	return projected
}

func decodeJarvisConsoleRecommendations(raw json.RawMessage) ([]jarvisConsoleRecommendation, bool) {
	var fields []map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) > 2 {
		return nil, false
	}
	recommendations := make([]jarvisConsoleRecommendation, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		var recommendation jarvisConsoleRecommendation
		if len(field) != 2 || json.Unmarshal(field["id"], &recommendation.ID) != nil ||
			!oneOfConsoleTabs(recommendation.ID, "device_list", "unknown_platform_list", "device_list_more", "device_status_summary") ||
			seen[recommendation.ID] || json.Unmarshal(field["label"], &recommendation.Label) != nil ||
			!jarvisConsoleDisplayText(recommendation.Label, 128) || strings.TrimSpace(recommendation.Label) != recommendation.Label {
			return nil, false
		}
		seen[recommendation.ID] = true
		recommendations = append(recommendations, recommendation)
	}
	return recommendations, true
}

func jarvisConsoleDisplayText(value string, limit int) bool {
	return len(value) <= limit && strings.TrimSpace(value) != "" && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	})
}

func jarvisConsoleTurnComponent(turn store.JarvisConsoleTurn) string {
	if turn.Query == nil || turn.Query.DatasetID != turn.DatasetID || turn.Query.DatasetVersion != jarvisquery.DatasetVersion {
		return ""
	}
	if turn.DatasetID != jarvisquery.DatasetDevices {
		if turn.Kind != "query" || len(turn.Result) == 0 || turn.Query.RemoteSelection {
			return ""
		}
		switch turn.DatasetID {
		case jarvisquery.DatasetDeliveryOutcomes:
			return "DeliveryOutcomesCard"
		case jarvisquery.DatasetDeviceHealth:
			return "DeviceHealthCard"
		case jarvisquery.DatasetFaultEvents:
			return "FaultEventsCard"
		default:
			return ""
		}
	}
	if turn.Kind == "clarify" && len(turn.Display) > 0 {
		return "OrganizationClarification"
	}
	if len(turn.Result) == 0 {
		return ""
	}
	switch turn.Kind {
	case "remote_select":
		if turn.Query.RemoteSelection && turn.Query.Action == jarvisquery.List {
			return "DeviceCandidatePicker"
		}
	case "query":
		if turn.Query.RemoteSelection {
			return ""
		}
		switch turn.Query.Action {
		case jarvisquery.Aggregate:
			return "DeviceSummaryCard"
		case jarvisquery.List, jarvisquery.Lookup:
			return "DeviceResultTable"
		}
	}
	return ""
}
