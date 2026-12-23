package store

import "time"

const (
	EnrollmentStatusPending  = "pending"
	EnrollmentStatusActive   = "active"
	EnrollmentStatusRejected = "rejected"
	EnrollmentStatusRevoked  = "revoked"

	EnrollmentDecisionAuto     = "auto"
	EnrollmentDecisionApproval = "approval"

	DefaultEnrollmentRetryAfterSeconds = 60
)

const (
	InstallerKeyOriginManual       = "manual"
	InstallerKeyOriginSetupSession = "setup_session"
)

type EnrollmentInstallerKey struct {
	KeyOrigin       string `json:"-"`
	ID              string
	SecretHash      string
	SecretCipher    []byte
	SecretPlaintext string
	LabelKey        string
	LabelValue      string
	BatchLabel      string
	RequireApproval bool
	MaxEnrollments  int
	EnrollCount     int
	ExpiresAt       time.Time
	Revoked         bool
	CreatedBy       string
	CreatedAt       time.Time
}

// Empty is the legacy in-memory shape used by manual fixture rows.
func (k EnrollmentInstallerKey) isManual() bool {
	return k.KeyOrigin == "" || k.KeyOrigin == InstallerKeyOriginManual
}

type EnrollmentInstallerKeyFilter struct {
	ID         string
	BatchLabel string
	LabelKey   string
	LabelValue string
	Revoked    *bool
	Limit      int
}

type EnrollmentInstallerKeyEvent struct {
	ID        int64
	KeyID     string
	Action    string
	Actor     string
	Reason    string
	CreatedAt time.Time
}

type EnrollmentRequest struct {
	DeviceID                string
	HardwareFingerprintHash string
	InstallerKeyID          string
	InstallerKeyProof       string
	Nonce                   string
	Timestamp               time.Time
	ShortCode               string
	Hostname                string
	Platform                string
	OSArch                  string
	AgentVersion            string
	ClientIP                string
}

type EnrollmentResult struct {
	Status            string
	Accepted          bool
	Message           string
	DeviceID          string
	DeviceToken       string
	RetryAfterSeconds int
}

type EnrollmentRecord struct {
	ID                      int64
	DeviceID                string
	HardwareFingerprintHash string
	InstallerKeyID          string
	Status                  string
	ShortCode               string
	Hostname                string
	Platform                string
	OSArch                  string
	AgentVersion            string
	ClientIP                string
	BatchLabel              string
	LabelKey                string
	LabelValue              string
	DeviceToken             string `json:"-"`
	DecisionMode            string
	FirstSeenAt             time.Time
	UpdatedAt               time.Time
	ApprovedAt              *time.Time
	ApprovedBy              string
	RejectedAt              *time.Time
	RejectedBy              string
	RevokedAt               *time.Time
	RevokedBy               string
	Reason                  string
	TargetOrg               *EnrollmentOrganization `json:"-"`
}

// EnrollmentOrganization records the approved ordered target path.
type EnrollmentOrganization struct {
	ProjectID string       `json:"project_id,omitempty"`
	NodeID    string       `json:"node_id,omitempty"`
	Path      []LabelValue `json:"path"`
}

type ScopedEnrollmentFilter struct {
	EnrollmentFilter
	OrgNodeID string
	Query     string
	Page      int
	PageSize  int
}

type ScopedEnrollmentRecord struct {
	EnrollmentRecord
	DeviceVisible bool
}

type ScopedEnrollmentPage struct {
	Records []ScopedEnrollmentRecord
	Total   int
	Counts  map[string]int
}

type EnrollmentFilter struct {
	// ManualOnly is used by human registration projections. Device identity
	// lookups also need active setup enrollments and leave this false.
	ManualOnly     bool
	Status         string
	DeviceID       string
	InstallerKeyID string
	BatchLabel     string
	LabelKey       string
	LabelValue     string
	Limit          int
}

type EnrollmentSelector struct {
	ShortCode      string
	DeviceIDs      []string
	InstallerKeyID string
	BatchLabel     string
	LabelKey       string
	LabelValue     string
}
