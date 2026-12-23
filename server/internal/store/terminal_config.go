package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

const (
	TerminalConfigRuntimeKind  = "runtime_parameters"
	TerminalConfigBusinessKind = "business_config"
	TerminalConfigPreviewTTL   = 5 * time.Minute
	TerminalConfigRollbackTTL  = 7 * 24 * time.Hour
	TerminalConfigTargetLimit  = 50
	TerminalConfigRunTTL       = 5 * time.Minute
	FileStorageConfigPrivate   = "config_private"
)

var (
	ErrTerminalConfigInvalid   = errors.New("invalid terminal configuration deployment")
	ErrTerminalConfigNotFound  = errors.New("terminal configuration deployment not found")
	ErrTerminalConfigForbidden = errors.New("terminal configuration deployment forbidden")
	ErrTerminalConfigConflict  = errors.New("terminal configuration deployment conflict")
)

type TerminalConfigActor struct {
	UserID        string
	SessionDigest []byte
}

type TerminalConfigBinding struct {
	ProfileID       string `json:"profile_id"`
	ProfileRevision uint64 `json:"profile_revision"`
	Platform        string `json:"platform"`
	Root            string `json:"root"`
	RelativePath    string `json:"relative_path"`
	Action          string `json:"activation_mode"`
	ServiceID       string `json:"service_id,omitempty"`
}

type TerminalConfigParameter struct {
	Key                string   `json:"key"`
	DefinitionRevision uint64   `json:"definition_revision"`
	Integer            *int64   `json:"integer,omitempty"`
	Number             *float64 `json:"number,omitempty"`
	Flag               *bool    `json:"flag,omitempty"`
	Text               *string  `json:"text,omitempty"`
}

func (p TerminalConfigParameter) Wire() *v1.ParameterPatch {
	out := &v1.ParameterPatch{Key: p.Key, DefinitionRevision: p.DefinitionRevision}
	switch {
	case p.Integer != nil:
		out.Value = &v1.ParameterPatch_Integer{Integer: *p.Integer}
	case p.Number != nil:
		out.Value = &v1.ParameterPatch_Number{Number: *p.Number}
	case p.Flag != nil:
		out.Value = &v1.ParameterPatch_Flag{Flag: *p.Flag}
	case p.Text != nil:
		out.Value = &v1.ParameterPatch_Text{Text: *p.Text}
	}
	return out
}

type TerminalConfigPreviewTarget struct {
	DeviceID           string                    `json:"device_id"`
	State              string                    `json:"state"`
	Reason             string                    `json:"reason,omitempty"`
	Platform           string                    `json:"platform"`
	BaselineSHA256     []byte                    `json:"baseline_sha256,omitempty"`
	TargetSHA256       []byte                    `json:"target_sha256,omitempty"`
	Parameters         []TerminalConfigParameter `json:"parameters,omitempty"`
	BaselineParameters []TerminalConfigParameter `json:"baseline_parameters,omitempty"`
	SkippedKeys        []string                  `json:"skipped_keys,omitempty"`
	ScopeSHA256        []byte                    `json:"scope_sha256,omitempty"`
}

type TerminalConfigPreviewSpec struct {
	Kind             string                        `json:"kind"`
	TemplateID       string                        `json:"template_id,omitempty"`
	TemplateRevision uint64                        `json:"template_revision,omitempty"`
	Binding          *TerminalConfigBinding        `json:"binding,omitempty"`
	ArtifactID       string                        `json:"artifact_id,omitempty"`
	ArtifactSHA256   []byte                        `json:"artifact_sha256,omitempty"`
	Targets          []TerminalConfigPreviewTarget `json:"targets,omitempty"`
	AuthoritySHA256  []byte                        `json:"authority_sha256,omitempty"`
}

type TerminalConfigPreview struct {
	ID            string
	RequestSHA256 []byte
	Spec          TerminalConfigPreviewSpec
	ExpiresAt     time.Time
	UsedAt        *time.Time
	TaskID        string
}

type TerminalConfigConfirmInput struct {
	PreviewID      string
	PreviewSHA256  []byte
	IdempotencyKey string
	Reason         string
	// ValidateArtifact checks the bytes on disk using the artifact already
	// authorized by the confirmation transaction. It must not access the store.
	ValidateArtifact func(file *File, targetPath string) error
}

type TerminalConfigRollbackInput struct {
	TaskID            string
	DeviceID          string
	OriginalCommandID string
	IdempotencyKey    string
	Reason            string
	ExpectedVersion   uint64
	BackupSHA256      []byte
}

type TerminalConfigTask struct {
	ID           string
	ActorID      string
	Kind         string
	Reason       string
	CreatedAt    time.Time
	Spec         TerminalConfigPreviewSpec `json:"-"`
	State        string
	Counts       map[string]int
	TotalTargets int
}

type TerminalConfigTarget struct {
	TaskID            string
	DeviceID          string
	State             string
	Reason            string
	RowVersion        uint64
	UpdatedAt         time.Time
	RollbackUntil     *time.Time
	BaselineSHA256    []byte
	TargetSHA256      []byte
	BackupSHA256      []byte
	ObservedSHA256    []byte
	OriginalCommandID string
	AttemptID         string
	Phase             string
	ErrorCode         string
	CanRollback       bool
	Spec              TerminalConfigPreviewTarget `json:"-"`
}

type TerminalConfigAudit struct {
	ID          int64
	TaskID      string
	DeviceID    string
	AttemptID   string
	ActorKind   string
	ActorID     string
	Action      string
	Reason      string
	BeforeState string
	AfterState  string
	OccurredAt  time.Time
}

type TerminalConfigListQuery struct {
	Page     int
	PageSize int
	Kind     string
	State    string
}

type TerminalConfigTaskPage struct {
	Items []TerminalConfigTask
	Total int
}

type TerminalConfigTargetPage struct {
	Items []TerminalConfigTarget
	Total int
}

type TerminalConfigAuditPage struct {
	Items []TerminalConfigAudit
	Total int
}

type TerminalConfigAttempt struct {
	ID                string
	TaskID            string
	DeviceID          string
	CommandID         string
	OriginalCommandID string
	ActorID           string
	Op                string
	State             string
	Generation        string
	PhaseSeq          uint64
	TargetKey         []byte
	SessionDigest     []byte `json:"-"`
	DeadlineAt        time.Time
}

type TerminalConfigDispatch struct {
	Task    TerminalConfigTask
	Target  TerminalConfigTarget
	Attempt TerminalConfigAttempt
}

type TerminalConfigDispatchValidation func(context.Context, *sql.Tx, TerminalConfigDispatch) error

// NormalizeTerminalConfigParameterValue uses the C-5 definition's type and
// bounds before a value can be considered for the narrower device adapter.
func NormalizeTerminalConfigParameterValue(d *TerminalParameterDefinition, raw json.RawMessage) (json.RawMessage, error) {
	return normalizedParameterValue(d, raw)
}
