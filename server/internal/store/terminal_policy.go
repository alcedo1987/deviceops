package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

type TerminalPolicyModule string

const (
	TerminalPolicyPull      TerminalPolicyModule = "pull"
	TerminalPolicyApps      TerminalPolicyModule = "apps"
	TerminalPolicyParams    TerminalPolicyModule = "params"
	TerminalPolicyTemplates TerminalPolicyModule = "templates"
)

var (
	ErrInvalidTerminalPolicy          = errors.New("invalid terminal policy")
	ErrTerminalPolicyReasonRequired   = errors.New("terminal policy change requires a valid reason")
	ErrTerminalPolicyNotFound         = errors.New("terminal policy not found")
	ErrTerminalPolicyConflict         = errors.New("terminal policy already exists")
	ErrTerminalPolicyRevisionConflict = errors.New("terminal policy revision changed")
	ErrTerminalPolicyOrgChanged       = errors.New("terminal policy organization is not bindable")
	ErrTerminalParameterInUse         = errors.New("terminal parameter definition is in use")
	ErrNoPolicyChange                 = errors.New("terminal policy did not change")
	ErrTerminalPolicyForbidden        = errors.New("terminal policy access denied")
	ErrTerminalPolicyDeviceNotFound   = errors.New("terminal policy device not found")
)

// TerminalPolicyStore is the catalog capability implemented by the main stores.
type TerminalPolicyStore interface {
	ListTerminalPolicies(context.Context, TerminalPolicyModule, TerminalPolicyQuery) (TerminalPolicyPage, error)
	GetTerminalPolicy(context.Context, TerminalPolicyModule, string) (TerminalPolicyItem, error)
	MutateTerminalPolicy(context.Context, string, TerminalPolicyModule, TerminalPolicyMutation) (TerminalPolicyItem, error)
	ListTerminalPolicyAudit(context.Context, TerminalPolicyModule, TerminalPolicyQuery) (TerminalPolicyAuditPage, error)
	ListApplicableFilePullPolicies(context.Context, string, string, TerminalPolicyQuery) (ApplicableFilePullPolicyPage, error)
}

type TerminalPolicyQuery struct {
	Page, PageSize int
	Search         string
	EnabledOnly    bool
}

type TerminalPolicyPage struct {
	Items    []TerminalPolicyItem `json:"items"`
	Page     int                  `json:"page"`
	PageSize int                  `json:"page_size"`
	Total    int                  `json:"total"`
}

type TerminalPolicyMutation struct {
	Key      string
	Revision int64
	Reason   string
	Item     TerminalPolicyInput
}

type TerminalPolicyInput interface {
	terminalPolicyInput()
}

type PullPolicyInput struct {
	Name           string          `json:"name"`
	Platform       string          `json:"platform"`
	OrgNodeID      json.RawMessage `json:"org_node_id"`
	Path           string          `json:"path"`
	Extensions     []string        `json:"extensions"`
	MaxMB          int             `json:"max_mb"`
	RetentionHours *int            `json:"retention_hours"`
	Enabled        bool            `json:"enabled"`
}

type AppConfigProfileInput struct {
	Name      string          `json:"name"`
	Platform  string          `json:"platform"`
	OrgNodeID json.RawMessage `json:"org_node_id"`
	Root      string          `json:"root"`
	Paths     []string        `json:"paths"`
	Services  []string        `json:"services"`
	Enabled   bool            `json:"enabled"`
}

type ParameterDefinitionInput struct {
	Key             string          `json:"key"`
	Name            string          `json:"name"`
	ControlType     string          `json:"control_type"`
	DefaultValue    json.RawMessage `json:"default_value"`
	MinValue        *float64        `json:"min_value"`
	MaxValue        *float64        `json:"max_value"`
	Options         []string        `json:"options"`
	Platforms       []string        `json:"platforms"`
	MinAgentVersion string          `json:"min_agent_version"`
	Enabled         bool            `json:"enabled"`
}

type ParameterTemplateInput struct {
	Name    string                     `json:"name"`
	Values  map[string]json.RawMessage `json:"values"`
	Enabled bool                       `json:"enabled"`
}

func (*PullPolicyInput) terminalPolicyInput()          {}
func (*AppConfigProfileInput) terminalPolicyInput()    {}
func (*ParameterDefinitionInput) terminalPolicyInput() {}
func (*ParameterTemplateInput) terminalPolicyInput()   {}

func NewTerminalPolicyInput(module TerminalPolicyModule) TerminalPolicyInput {
	switch module {
	case TerminalPolicyPull:
		return &PullPolicyInput{}
	case TerminalPolicyApps:
		return &AppConfigProfileInput{}
	case TerminalPolicyParams:
		return &ParameterDefinitionInput{}
	case TerminalPolicyTemplates:
		return &ParameterTemplateInput{}
	default:
		return nil
	}
}

type TerminalPolicyItem interface {
	policyMeta() *TerminalPolicyMeta
}

type TerminalPolicyMeta struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Revision int64  `json:"revision,string"`
}

func (m *TerminalPolicyMeta) policyMeta() *TerminalPolicyMeta { return m }

type TerminalFilePullPolicy struct {
	TerminalPolicyMeta
	ID             string   `json:"id"`
	Platform       string   `json:"platform"`
	OrgNodeID      *string  `json:"org_node_id"`
	Path           string   `json:"path"`
	Extensions     []string `json:"extensions"`
	MaxMB          int      `json:"max_mb"`
	RetentionHours int      `json:"retention_hours"`
}

type TerminalAppConfigProfile struct {
	TerminalPolicyMeta
	ID        string   `json:"id"`
	Platform  string   `json:"platform"`
	OrgNodeID *string  `json:"org_node_id"`
	Root      string   `json:"root"`
	Paths     []string `json:"paths"`
	Services  []string `json:"services"`
}

type TerminalParameterDefinition struct {
	TerminalPolicyMeta
	Key             string          `json:"key"`
	ControlType     string          `json:"control_type"`
	DefaultValue    json.RawMessage `json:"default_value"`
	MinValue        *float64        `json:"min_value"`
	MaxValue        *float64        `json:"max_value"`
	Options         []string        `json:"options"`
	Platforms       []string        `json:"platforms"`
	MinAgentVersion string          `json:"min_agent_version"`
	Builtin         bool            `json:"builtin"`
}

type TerminalParameterTemplate struct {
	TerminalPolicyMeta
	ID              string                     `json:"id"`
	Values          map[string]json.RawMessage `json:"values"`
	Platforms       []string                   `json:"platforms"`
	MinAgentVersion string                     `json:"min_agent_version"`
}

type TerminalPolicyAuditEntry struct {
	ID        int64                `json:"id,string"`
	Actor     string               `json:"actor"`
	Time      time.Time            `json:"time"`
	Module    TerminalPolicyModule `json:"module"`
	Action    string               `json:"action"`
	Summary   string               `json:"summary"`
	Reason    string               `json:"reason"`
	ObjectKey string               `json:"object_key"`
	Revision  int64                `json:"revision,string"`
}

type TerminalPolicyAuditPage struct {
	Items    []TerminalPolicyAuditEntry `json:"items"`
	Page     int                        `json:"page"`
	PageSize int                        `json:"page_size"`
	Total    int                        `json:"total"`
}

type ApplicableFilePullPolicy struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Revision       int64    `json:"revision,string"`
	Extensions     []string `json:"extensions"`
	MaxMB          int      `json:"max_mb"`
	RetentionHours int      `json:"retention_hours"`
}

type ApplicableFilePullPolicyPage struct {
	Policies []ApplicableFilePullPolicy `json:"policies"`
	Page     int                        `json:"page"`
	PageSize int                        `json:"page_size"`
	Total    int                        `json:"total"`
}

func projectFilePullPolicies(items []*TerminalFilePullPolicy, q TerminalPolicyQuery) ApplicableFilePullPolicyPage {
	out := ApplicableFilePullPolicyPage{Policies: []ApplicableFilePullPolicy{}, Page: q.Page, PageSize: q.PageSize, Total: len(items)}
	for _, item := range terminalPolicyPageSlice(items, q) {
		out.Policies = append(out.Policies, ApplicableFilePullPolicy{
			ID: item.ID, Name: item.Name, Revision: item.Revision, Extensions: slices.Clone(item.Extensions), MaxMB: item.MaxMB, RetentionHours: item.RetentionHours,
		})
	}
	return out
}

func terminalPolicyPageSlice[T any](rows []T, q TerminalPolicyQuery) []T {
	from := (q.Page - 1) * q.PageSize
	if from >= len(rows) {
		return rows[:0]
	}
	return rows[from : from+min(q.PageSize, len(rows)-from)]
}

func terminalPolicyMatchesModule(module TerminalPolicyModule, item TerminalPolicyItem) bool {
	switch item.(type) {
	case *TerminalFilePullPolicy:
		return module == TerminalPolicyPull
	case *TerminalAppConfigProfile:
		return module == TerminalPolicyApps
	case *TerminalParameterDefinition:
		return module == TerminalPolicyParams
	case *TerminalParameterTemplate:
		return module == TerminalPolicyTemplates
	default:
		return false
	}
}

func terminalPolicyIdentity(item TerminalPolicyItem) string {
	switch p := item.(type) {
	case *TerminalFilePullPolicy:
		return p.ID
	case *TerminalAppConfigProfile:
		return p.ID
	case *TerminalParameterDefinition:
		return p.Key
	case *TerminalParameterTemplate:
		return p.ID
	}
	return ""
}

func terminalPolicyNode(item TerminalPolicyItem) *string {
	switch p := item.(type) {
	case *TerminalFilePullPolicy:
		return p.OrgNodeID
	case *TerminalAppConfigProfile:
		return p.OrgNodeID
	default:
		return nil
	}
}

func terminalPolicySearchFields(item TerminalPolicyItem) []string {
	name := item.policyMeta().Name
	switch p := item.(type) {
	case *TerminalFilePullPolicy:
		return []string{name, p.Platform, p.Path}
	case *TerminalAppConfigProfile:
		return []string{name, p.Platform, p.Root}
	case *TerminalParameterDefinition:
		return []string{name, p.Key, p.ControlType}
	default:
		return []string{name}
	}
}

func terminalPolicyMatchesQuery(item TerminalPolicyItem, q TerminalPolicyQuery) bool {
	if q.EnabledOnly && !item.policyMeta().Enabled {
		return false
	}
	s := strings.ToLower(q.Search)
	return slices.ContainsFunc(terminalPolicySearchFields(item), func(f string) bool {
		return strings.Contains(strings.ToLower(f), s)
	})
}

// Audit summarizes persisted data and omits all configurable values. Keep
// potential credentials inside the policy itself, outside the audit trail.
func terminalPolicyAuditSnapshot(item TerminalPolicyItem) map[string]any {
	if item == nil {
		return nil
	}
	m := item.policyMeta()
	out := map[string]any{"revision": m.Revision, "enabled": m.Enabled}
	switch p := item.(type) {
	case *TerminalFilePullPolicy:
		out["platform"], out["org_node_id"], out["extensions"] = p.Platform, p.OrgNodeID, p.Extensions
		out["max_mb"], out["retention_hours"] = p.MaxMB, p.RetentionHours
	case *TerminalAppConfigProfile:
		out["platform"], out["org_node_id"] = p.Platform, p.OrgNodeID
		out["path_count"], out["service_count"] = len(p.Paths), len(p.Services)
	case *TerminalParameterDefinition:
		out["key"], out["control_type"], out["platforms"], out["min_agent_version"] = p.Key, p.ControlType, p.Platforms, p.MinAgentVersion
		out["min_value"], out["max_value"] = p.MinValue, p.MaxValue
	case *TerminalParameterTemplate:
		keys := make([]string, 0, len(p.Values))
		for k := range p.Values {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		out["keys"] = keys
	}
	return out
}

func terminalPolicySummary(action string, before, after TerminalPolicyItem) string {
	verbs := map[string]string{"create": "新增", "update": "更新", "enable": "启用", "disable": "停用", "delete": "删除"}
	item := after
	if item == nil {
		item = before
	}
	summary := verbs[action] + " · " + item.policyMeta().Name
	if before == nil || after == nil {
		return summary
	}
	fieldLabels := map[string]string{
		"name": "名称", "enabled": "启用状态", "platform": "平台", "org_node_id": "组织范围",
		"path": "目录路径", "extensions": "允许扩展名", "max_mb": "体积上限", "retention_hours": "留存时长",
		"root": "业务根目录", "paths": "配置路径", "services": "业务服务", "control_type": "配置类型",
		"default_value": "默认值", "min_value": "最小值", "max_value": "最大值", "options": "可选项",
		"platforms": "适用平台", "min_agent_version": "最低版本", "values": "模板参数",
	}
	var a, b map[string]json.RawMessage
	oldJSON, oldErr := json.Marshal(before)
	newJSON, newErr := json.Marshal(after)
	if oldErr != nil || newErr != nil || json.Unmarshal(oldJSON, &a) != nil || json.Unmarshal(newJSON, &b) != nil {
		return summary
	}
	var changed []string
	for field, label := range fieldLabels {
		if !bytes.Equal(a[field], b[field]) {
			changed = append(changed, label)
		}
	}
	slices.Sort(changed)
	if len(changed) != 0 {
		summary += " · " + strings.Join(changed, "、")
	}
	return summary
}
