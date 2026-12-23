package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

const jarvisConsoleCollectionLimit = 6

// JarvisConsoleCollectionCapture carries an opaque proof from a successful M3
// read into the completion transaction. It is never part of a response.
type JarvisConsoleCollectionCapture struct {
	claim *jarvisConsoleCollectionClaim
}

type jarvisConsoleCollectionCaptureKey struct{}
type jarvisConsoleCollectionAuthorityKey struct{}

func WithJarvisConsoleCollectionCapture(ctx context.Context, capture *JarvisConsoleCollectionCapture) context.Context {
	return context.WithValue(ctx, jarvisConsoleCollectionCaptureKey{}, capture)
}

type jarvisConsoleCollectionClaim struct {
	Ordinal               int64  `json:"ordinal"`
	DatasetID             string `json:"dataset_id"`
	DatasetVersion        int    `json:"dataset_version"`
	MetricVersion         int    `json:"metric_version"`
	AuthzVersion          int64  `json:"authz_version"`
	DeviceAuthority       string `json:"device_read_fingerprint"`
	OrganizationID        string `json:"project_id,omitempty"`
	OrganizationNodeID    string `json:"org_node_id,omitempty"`
	OrganizationAuthority string `json:"organization_read_fingerprint,omitempty"`
}

func (claim jarvisConsoleCollectionClaim) valid() bool {
	return claim.Ordinal > 0 && claim.Ordinal <= jarvisConsoleMaxJSNumber &&
		claim.DatasetID == jarvisquery.DatasetDevices && claim.DatasetVersion == jarvisquery.DatasetVersion &&
		claim.MetricVersion == jarvisquery.MetricVersion && claim.AuthzVersion > 0 &&
		IsOrganizationNodeID(claim.DeviceAuthority) &&
		(claim.OrganizationID == "" && claim.OrganizationNodeID == "" && claim.OrganizationAuthority == "" ||
			jarvisConsoleContextDeviceID(claim.OrganizationID) && IsOrganizationNodeID(claim.OrganizationNodeID) &&
				IsOrganizationNodeID(claim.OrganizationAuthority))
}

func jarvisCollectionQuery(query jarvisquery.Query) (projectID, nodeID string, eligible bool) {
	if query.DatasetID != jarvisquery.DatasetDevices || query.DatasetVersion != jarvisquery.DatasetVersion ||
		query.RemoteSelection || !jarvisquery.EligibleDeviceCollectionQuery(query.Action, query.Filters) {
		return "", "", false
	}
	for _, filter := range query.Filters {
		switch filter.Field {
		case "project_id":
			projectID = filter.Value
		case "org_node_id":
			nodeID = filter.Value
		}
	}
	// A project without a node is the precise project root.
	if projectID != "" && nodeID == "" {
		nodeID = OrganizationNodeID(projectID, nil)
	}
	return projectID, nodeID, projectID == "" && nodeID == "" ||
		jarvisConsoleContextDeviceID(projectID) && IsOrganizationNodeID(nodeID)
}

func (claim jarvisConsoleCollectionClaim) matches(query jarvisquery.Query) bool {
	project, node, eligible := jarvisCollectionQuery(query)
	return eligible && claim.OrganizationID == project && claim.OrganizationNodeID == node
}

func (claim jarvisConsoleCollectionClaim) recheck(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization) error {
	if !claim.valid() || !current.scope.Allowed() || current.version != claim.AuthzVersion ||
		current.snapshot.Device != claim.DeviceAuthority {
		return ErrJarvisDatasetForbidden
	}
	if claim.OrganizationID == "" {
		return nil
	}
	if current.snapshot.Organization != claim.OrganizationAuthority || !current.organization.Allowed() {
		return ErrJarvisDatasetForbidden
	}
	scope := current.scope
	scope.Additional = append(slices.Clone(scope.Additional), jarvisquery.NodeScope{
		Global: current.organization.Global, Nodes: current.organization.Nodes,
	})
	return recheckJarvisCollectionOrganization(ctx, tx, scope, claim.OrganizationID, claim.OrganizationNodeID)
}

// Capture a stamp only inside the application/reporting snapshot pair. The
// same authorization transaction compiled the scopes used by M3.
func captureJarvisConsoleCollection(ctx context.Context, tx *sql.Tx, query jarvisquery.Query) (*JarvisConsoleCollectionCapture, *jarvisConsoleCollectionClaim, error) {
	capture, _ := ctx.Value(jarvisConsoleCollectionCaptureKey{}).(*JarvisConsoleCollectionCapture)
	projections, _ := ctx.Value(jarvisConsoleCollectionAuthorityKey{}).(map[string]RBACNodeProjection)
	project, node, eligible := jarvisCollectionQuery(query)
	device := projections["device.read"]
	if capture == nil || !eligible || !device.Allowed() || device.Version <= 0 {
		return nil, nil, nil
	}
	claim := &jarvisConsoleCollectionClaim{
		DatasetID: query.DatasetID, DatasetVersion: query.DatasetVersion, MetricVersion: jarvisquery.MetricVersion,
		AuthzVersion: device.Version, DeviceAuthority: jarvisProjectionFingerprint(device),
		OrganizationID: project, OrganizationNodeID: node,
	}
	if project != "" {
		org := projections["device.organization.read"]
		if !org.Allowed() || org.Version != device.Version {
			return nil, nil, nil
		}
		claim.OrganizationAuthority = jarvisProjectionFingerprint(org)
		scope := jarvisquery.Scope{Global: device.Global, Nodes: device.Nodes,
			Additional: []jarvisquery.NodeScope{{Global: org.Global, Nodes: org.Nodes}}}
		if err := recheckJarvisCollectionOrganization(ctx, tx, scope, project, node); err != nil {
			if errors.Is(err, ErrJarvisDatasetForbidden) {
				// The query still has its normal scoped results, but an
				// unverifiable path cannot become a reusable explanation.
				return nil, nil, nil
			}
			return nil, nil, err
		}
	}
	return capture, claim, nil
}

func jarvisConsoleCollectionProof(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization,
	ordinal int64, in JarvisConsoleCompletion) (*jarvisConsoleCollectionClaim, error) {
	if in.CollectionCapture.claim == nil || in.Query == nil || in.ObservedAt == nil ||
		in.Kind != "query" || in.Status != "completed" || len(in.Result) == 0 {
		return nil, nil
	}
	claim := *in.CollectionCapture.claim
	claim.Ordinal = ordinal
	if !claim.matches(*in.Query) {
		return nil, nil
	}
	if err := claim.recheck(ctx, tx, current); err != nil {
		if errors.Is(err, ErrJarvisDatasetForbidden) {
			return nil, nil
		}
		return nil, err
	}
	return &claim, nil
}

func (s storedJarvisConsoleTurn) collectionContextTurn(current jarvisConsoleAuthorization) (jarvisquery.ContextTurn, *jarvisConsoleDependencies, bool) {
	var item jarvisquery.ContextTurn
	claim := s.meta.CollectionClaim
	if claim == nil || !claim.valid() || claim.Ordinal != s.turn.Ordinal || s.turn.Kind != "query" ||
		s.turn.Status != "completed" || s.turn.Query == nil || s.turn.ObservedAt == nil ||
		s.turn.DatasetID != jarvisquery.DatasetDevices || s.visible(current).Masked || !claim.matches(*s.turn.Query) {
		return item, nil, false
	}
	plan, err := jarvisquery.NewPlan(*s.turn.Query, current.scope)
	if err != nil {
		return item, nil, false
	}
	query := plan.Query()
	var result struct {
		jarvisquery.Result
		HasMore *bool `json:"has_more"`
	}
	decoder := json.NewDecoder(bytes.NewReader(s.turn.Result))
	decoder.UseNumber()
	if decoder.Decode(&result) != nil || !json.Valid(s.turn.Result) ||
		result.QueryID != s.turn.ID || result.DatasetID != claim.DatasetID ||
		result.DatasetVersion != claim.DatasetVersion || result.MetricVersion != claim.MetricVersion ||
		result.ResultStatus != "READY" || !result.ObservedAt.Equal(*s.turn.ObservedAt) ||
		result.Rows == nil || result.HasMore == nil || !slices.Equal(result.Filters, query.Filters) {
		return item, nil, false
	}
	summary := jarvisCollectionSummary(query, result.Result, *result.HasMore)
	if summary == nil {
		return item, nil, false
	}
	item = jarvisquery.ContextTurn{Ordinal: s.turn.Ordinal, DatasetID: query.DatasetID,
		DatasetVersion: query.DatasetVersion, Action: query.Action, Query: &query, Summary: summary}
	for _, filter := range query.Filters {
		if filter.Field == "platform" || filter.Field == "status" {
			item.Filters = append(item.Filters, filter)
		}
	}
	if claim.OrganizationID != "" {
		item.Organization = &jarvisquery.Organization{ProjectID: claim.OrganizationID, OrgNodeID: claim.OrganizationNodeID}
		var display struct {
			Organization *jarvisquery.Organization `json:"organization"`
		}
		if json.Unmarshal(s.turn.Display, &display) == nil && display.Organization != nil &&
			display.Organization.ProjectID == claim.OrganizationID && display.Organization.OrgNodeID == claim.OrganizationNodeID {
			item.Organization = display.Organization
		}
	}
	deps, err := s.meta.Sources.merge(&jarvisConsoleDependencies{
		Version: 2, CollectionClaims: []jarvisConsoleCollectionClaim{*claim}, RequiresOrganization: claim.OrganizationID != "",
	})
	return item, deps, err == nil
}

func (s storedJarvisConsoleTurn) explanationSourceOrdinal() (int64, bool) {
	var display struct {
		Explanation *struct {
			Version int   `json:"schema_version"`
			Ordinal int64 `json:"source_ordinal"`
		} `json:"explanation"`
	}
	if s.turn.Kind != "query" || s.turn.DatasetID != jarvisquery.DatasetDevices || s.turn.Status != "completed" ||
		s.turn.Query != nil || len(s.turn.Result) != 0 || s.turn.ObservedAt != nil ||
		json.Unmarshal(s.meta.Display, &display) != nil || display.Explanation == nil ||
		display.Explanation.Version != 1 || display.Explanation.Ordinal <= 0 || display.Explanation.Ordinal >= s.turn.Ordinal {
		return 0, false
	}
	return display.Explanation.Ordinal, true
}

func (d *jarvisConsoleDependencies) provesCollection(ordinal int64) bool {
	return d != nil && d.valid() && slices.ContainsFunc(d.CollectionClaims, func(claim jarvisConsoleCollectionClaim) bool {
		return claim.Ordinal == ordinal
	})
}

func (d *jarvisConsoleDependencies) matchesCollection(claim jarvisConsoleCollectionClaim) bool {
	return d != nil && d.valid() && slices.Contains(d.CollectionClaims, claim)
}

func jarvisCollectionSummary(query jarvisquery.Query, result jarvisquery.Result, more bool) *jarvisquery.CollectionSummary {
	count, ok := result.Totals[jarvisquery.DeviceCount]
	if !ok || count < 0 || count > jarvisquery.MaxCollectionCount {
		return nil
	}
	summary := &jarvisquery.CollectionSummary{Version: 1, Total: count}
	if query.Action == jarvisquery.List {
		shown := int64(len(result.Rows))
		summary.Shown, summary.HasMore, summary.Limit = &shown, &more, query.Limit
		if more {
			switch {
			case count > int64(query.Limit) && shown == int64(query.Limit):
				summary.Truncation = jarvisquery.TruncationQueryLimit
			case count > int64(query.Limit):
				summary.Truncation = jarvisquery.TruncationBoth
			default:
				summary.Truncation = jarvisquery.TruncationPayloadBudget
			}
		}
	} else if more || !jarvisProjectCollectionGroups(summary, query, result.Rows) {
		return nil
	}
	if !summary.Valid(query.Action) {
		return nil
	}
	return summary
}

func jarvisProjectCollectionGroups(summary *jarvisquery.CollectionSummary, query jarvisquery.Query, rows []map[string]any) bool {
	platform := slices.Contains(query.GroupBy, "platform")
	status := slices.Contains(query.GroupBy, "status")
	fixed := make(map[string]string, 2)
	for _, filter := range query.Filters {
		if filter.Field == "platform" || filter.Field == "status" {
			fixed[filter.Field] = filter.Value
		}
	}
	if platform {
		summary.Platform = jarvisCollectionBuckets(fixed["platform"], "windows", "android", "linux", "macos", "unknown")
	} else if fixed["platform"] != "" {
		summary.Platform = map[string]int64{fixed["platform"]: summary.Total}
	}
	if status {
		summary.Status = jarvisCollectionBuckets(fixed["status"], "online", "offline", "error", "maintenance")
	} else if fixed["status"] != "" {
		summary.Status = map[string]int64{fixed["status"]: summary.Total}
	}
	if !platform && !status {
		return len(rows) == 0
	}
	seen := make(map[[2]string]bool, len(rows))
	var sum int64
	for _, row := range rows {
		raw, ok := row["device_count"].(json.Number)
		count, err := raw.Int64()
		if !ok || err != nil || count <= 0 || count > summary.Total-sum || len(row) != len(query.GroupBy)+1 {
			return false
		}
		p, _ := row["platform"].(string)
		s, _ := row["status"].(string)
		if platform {
			if _, ok := summary.Platform[p]; !ok {
				return false
			}
		}
		if status {
			if _, ok := summary.Status[s]; !ok {
				return false
			}
		}
		key := [2]string{p, s}
		if seen[key] {
			return false
		}
		seen[key] = true
		sum += count
		if platform {
			summary.Platform[p] += count
		}
		if status {
			summary.Status[s] += count
		}
	}
	return sum == summary.Total
}

func jarvisCollectionBuckets(fixed string, dimensions ...string) map[string]int64 {
	if fixed != "" {
		return map[string]int64{fixed: 0}
	}
	out := make(map[string]int64, len(dimensions))
	for _, dimension := range dimensions {
		out[dimension] = 0
	}
	return out
}
