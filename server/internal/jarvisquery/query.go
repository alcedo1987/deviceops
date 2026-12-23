package jarvisquery

import (
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DatasetDevices = "devices.current"
	DatasetVersion = 1
	MetricVersion  = 1
	DeviceCount    = "device_count"
	Aggregate      = "aggregate"
	List           = "list"
	Lookup         = "lookup"
	DefaultLimit   = 20
	MaxLimit       = 50
	RemoteLimit    = 3
)

var (
	ErrInvalidPlan     = errors.New("invalid dataset query")
	ErrForbidden       = errors.New("dataset query is not authorized")
	ErrRemoteForbidden = errors.Join(ErrForbidden, errors.New("remote selection is not authorized"))
)

type LabelGrant struct {
	Key, Value string // an empty value grants all values of the key
}

// NodeSelector is a trusted canonical path compiled from an explicit RBAC binding.
type NodeSelector struct {
	ProjectID   string   `json:"project_id"`
	PathKeys    []string `json:"path_keys"`
	PathValues  []string `json:"path_values"`
	Descendants bool     `json:"descendants"`
}

type NodeScope struct {
	Global bool           `json:"global_scope"`
	Nodes  []NodeSelector `json:"nodes"`
}

// Scope is compiled by the application from authenticated RBAC bindings.
// Additional requires an independent action on each row (such as monitoring).
// Release covers all release-task members and the artifact partition.
type Scope struct {
	Global     bool
	Nodes      []NodeSelector
	Additional []NodeScope
	Release    *NodeScope
	// Grants remains available to synthetic planner fixtures, whose scopes
	// never reach the PostgreSQL reporting compiler.
	Grants []LabelGrant
}

func (s Scope) Allowed() bool { return s.Global || len(s.Nodes) > 0 || len(s.Grants) > 0 }

func cloneNodeSelectors(nodes []NodeSelector) []NodeSelector {
	out := slices.Clone(nodes)
	for i := range out {
		out[i].PathKeys = slices.Clone(out[i].PathKeys)
		out[i].PathValues = slices.Clone(out[i].PathValues)
	}
	return out
}

func (s Scope) clone() Scope {
	s.Nodes = cloneNodeSelectors(s.Nodes)
	s.Grants = slices.Clone(s.Grants)
	s.Additional = slices.Clone(s.Additional)
	for i := range s.Additional {
		s.Additional[i].Nodes = cloneNodeSelectors(s.Additional[i].Nodes)
	}
	if s.Release != nil {
		s.Release = &NodeScope{Global: s.Release.Global, Nodes: cloneNodeSelectors(s.Release.Nodes)}
	}
	return s
}

type Filter struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

type Query struct {
	DatasetID       string   `json:"dataset_id"`
	DatasetVersion  int      `json:"dataset_version"`
	Action          string   `json:"action"`
	Filters         []Filter `json:"filters"`
	Metrics         []string `json:"metrics,omitempty"`
	GroupBy         []string `json:"group_by,omitempty"`
	Limit           int      `json:"limit,omitempty"`
	RemoteSelection bool     `json:"remote_selection,omitempty"`
}

type Column struct {
	Field string `json:"field"`
	Label string `json:"label"`
	Unit  string `json:"unit,omitempty"`
}

type Result struct {
	QueryID        string           `json:"query_id"`
	DatasetID      string           `json:"dataset_id"`
	DatasetVersion int              `json:"dataset_version"`
	MetricVersion  int              `json:"metric_version"`
	ResultStatus   string           `json:"result_status"`
	ObservedAt     time.Time        `json:"observed_at"`
	Filters        []Filter         `json:"filters"`
	Totals         map[string]int64 `json:"totals"`
	Columns        []Column         `json:"columns"`
	Rows           []map[string]any `json:"rows"`
	HasMore        bool             `json:"has_more"`
	// ContextDeviceIDs is internal evidence from the same reporting snapshot.
	// Nil means unproven; a non-nil empty slice proves an empty contributor set.
	ContextDeviceIDs []string `json:"-"`
}

type Organization struct {
	ProjectID   string   `json:"project_id"`
	OrgNodeID   string   `json:"org_node_id"`
	OrgPath     []string `json:"org_path,omitempty"`
	Name        string   `json:"name,omitempty"`
	ProjectName string   `json:"project_name,omitempty"`
}

// AuthzQueryPlan encloses a validated query and its mandatory scope. The
// zero value is invalid and accessors return copies for independent execution.
type AuthzQueryPlan struct {
	query Query
	scope Scope
}

func (p AuthzQueryPlan) Query() Query { return cloneQuery(p.query) }

func (p AuthzQueryPlan) Scope() Scope {
	return p.scope.clone()
}

func cloneQuery(q Query) Query {
	q.Filters = slices.Clone(q.Filters)
	q.Metrics = slices.Clone(q.Metrics)
	q.GroupBy = slices.Clone(q.GroupBy)
	return q
}

func NewPlan(q Query, scope Scope) (AuthzQueryPlan, error) {
	if !scope.Allowed() {
		return AuthzQueryPlan{}, ErrForbidden
	}
	for _, grant := range scope.Grants {
		if grant.Key == "" {
			return AuthzQueryPlan{}, ErrForbidden
		}
	}
	if q.DatasetID != DatasetDevices {
		return newReportingPlan(q, scope)
	}
	if q.DatasetVersion != DatasetVersion ||
		!slices.Contains([]string{Aggregate, List, Lookup}, q.Action) ||
		len(q.Metrics) > 1 || len(q.Metrics) == 1 && q.Metrics[0] != DeviceCount ||
		len(q.GroupBy) > 2 || len(q.Filters) > 6 ||
		q.Action != Aggregate && len(q.GroupBy) > 0 || q.Limit < 0 || q.Limit > MaxLimit {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}

	groups := make(map[string]bool, len(q.GroupBy))
	for _, field := range q.GroupBy {
		if field != "platform" && field != "status" || groups[field] {
			return AuthzQueryPlan{}, ErrInvalidPlan
		}
		groups[field] = true
	}
	fields := make(map[string]bool, len(q.Filters))
	for _, f := range q.Filters {
		if fields[f.Field] || !validFilter(f) {
			return AuthzQueryPlan{}, ErrInvalidPlan
		}
		fields[f.Field] = true
	}
	if q.RemoteSelection && (q.Action != List || q.Limit != RemoteLimit ||
		!slices.Contains(q.Filters, Filter{Field: "status", Op: "eq", Value: "online"}) ||
		slices.Contains(q.Filters, Filter{Field: "platform", Op: "eq", Value: "unknown"})) {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}
	if fields["org_node_id"] && !fields["project_id"] ||
		q.Action == Lookup && !fields["name"] && !fields["device_id"] {
		return AuthzQueryPlan{}, ErrInvalidPlan
	}

	q = cloneQuery(q)
	if q.Filters == nil {
		q.Filters = []Filter{}
	}
	if len(q.Metrics) == 0 {
		q.Metrics = []string{DeviceCount}
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	return AuthzQueryPlan{query: q, scope: scope.clone()}, nil
}

func validFilter(f Filter) bool {
	if !validValue(f.Value, 256) || f.Op != "eq" && (f.Op != "contains" || f.Field != "name") {
		return false
	}
	switch f.Field {
	case "platform":
		return slices.Contains([]string{"windows", "linux", "macos", "android", "unknown"}, f.Value)
	case "status":
		return slices.Contains([]string{"online", "offline", "error", "maintenance"}, f.Value)
	case "org_node_id":
		return validNodeID(f.Value)
	case "project_id":
		return utf8.RuneCountInString(f.Value) <= 64
	case "name", "device_id":
		return true
	}
	return false
}

func validValue(value string, maxBytes int) bool {
	return value != "" && value == strings.TrimSpace(value) && len(value) <= maxBytes &&
		utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validNodeID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
