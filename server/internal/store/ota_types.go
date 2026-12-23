package store

import (
	"errors"
	"time"
)

const (
	OTAEnvironmentFixture = "fixture"
	OTAEnvironmentRelease = "release"

	OTAStage     = "STAGE"
	OTAApply     = "APPLY"
	OTAReboot    = "REBOOT"
	OTAReconcile = "RECONCILE"
	OTARecover   = "RECOVER"

	OTAVerified = "VERIFIED"
	OTAUnknown  = "UNKNOWN"
)

var (
	ErrOTAInvalid         = errors.New("invalid OTA input")
	ErrOTAForbidden       = errors.New("OTA action forbidden")
	ErrOTANotFound        = errors.New("OTA object not found")
	ErrOTAConflict        = errors.New("OTA state or version conflict")
	ErrOTAUnavailable     = errors.New("OTA trust or execution unavailable")
	ErrOTAUnauthenticated = errors.New("OTA device identity not authenticated")
	ErrOTADeviceBusy      = errors.New("device has a pending side effect")
)

// OTAProfile freezes the approved adapter and its prerequisites.
type OTAProfile struct {
	ID                                                                 string
	Revision                                                           int64
	Platform, Arch, ModelCode, HWRevision, AdapterCode, NativeRecovery string
	RequiredFreeBytes, MinReleaseSeq                                   int64
	RequiresExternalPower                                              bool
	RequiresReboot                                                     bool
	PolicyDigest                                                       [32]byte
}

type OTATrust struct {
	Environment, KeyID    string
	PublicKey             []byte
	ValidFrom, ValidUntil time.Time
	Profile               OTAProfile
}

// OTAArtifact is internal. Management handlers project explicitly approved
// metadata and the dedicated device download consumes the private fields.
type OTAArtifact struct {
	ID, Environment, KeyID, ObjectID, TargetVersion, Category string
	Profile                                                   OTAProfile
	Manifest, Signature                                       []byte
	ManifestSHA256, BlobSHA256                                [32]byte
	SizeBytes, ReleaseSequence, VerifierRevision, RowVersion  int64
	CreatedAt                                                 time.Time
	RevokedAt                                                 *time.Time
	TrustState                                                string
	CanRevoke, CanUse                                         bool
}

type OTAArtifactPublish struct {
	IdempotencyKey string
	File           File
	Artifact       OTAArtifact
}

type OTAJobInput struct {
	ArtifactID             string
	DeviceIDs              []string
	WindowStart, WindowEnd time.Time
	IANATimeZone           string
	BatchSize              int
}

type OTAJobPreview struct {
	ArtifactID                        string
	WindowStart, WindowEnd            time.Time
	IANATimeZone                      string
	BatchSize                         int
	Targets                           []OTATarget
	Excluded                          []OTAExcludedTarget
	PreviewDigest, FrozenTargetDigest [32]byte
}

type OTAExcludedTarget struct{ DeviceID, Reason string }

type OTAJob struct {
	ID, ArtifactID, Status, IANATimeZone string
	RowVersion, WindowRevision           int64
	WindowStart, WindowEnd, CreatedAt    time.Time
	TargetSetDigest                      [32]byte
	BatchSize                            int
	CanStop                              bool
	Targets                              []OTATarget
	Approvals                            []OTAApproval
}

type OTATarget struct {
	LastAuditAt                                                    *time.Time
	LastAuditReason                                                string
	RecoveryPolicy                                                 string
	DeviceID, Platform, Status, AttemptID, ObservedVersion, Reason string
	Order                                                          int
	IsCanary, RestartVerified                                      bool
	ObservedAt                                                     *time.Time
	CanApply, CanReboot, CanRecover                                bool
}

type OTAApproval struct {
	ID, JobID, AttemptID, Phase, Status string
	Revision                            int64
	ApprovedAt                          *time.Time
	ValidUntil                          time.Time
	CanApprove                          bool
}

type OTAStopInput struct {
	ExpectedJobVersion     int64
	Reason, IdempotencyKey string
}

type OTAPhaseRequest struct {
	ExpectedJobVersion                       int64
	AttemptID, Phase, Reason, IdempotencyKey string
}

type OTAApprovalInput struct {
	ExpectedJobVersion                int64
	AttemptID, Reason, IdempotencyKey string
}

type OTAActionCapabilities struct {
	CanCreate, CanPublish bool
}

// OTADevicePeer comes solely from the dedicated mTLS listener and contains
// immutable server-side peer and stream identity. Device claims cannot set it.
type OTADevicePeer struct {
	DeviceID                                     string
	TokenSHA256, CertificateSHA256, StreamSHA256 [32]byte
	LeaseEpoch                                   int64
	Fixture                                      bool
}

type OTACommand struct {
	ID, JobID, AttemptID, ArtifactID, ProfileID, Environment, Action string
	ManifestSHA256, ArtifactSHA256, TargetSetDigest, BindingSHA256   [32]byte
	PreviousCommandID                                                string
	PreviousBoot, Challenge                                          [32]byte
	ProfileRevision, WindowRevision, LeaseEpoch, ArtifactSize        int64
	WindowStart, WindowEnd                                           time.Time
}

type OTAClaim struct {
	CommandID, AttemptID, Action string
	LeaseEpoch                   int64
	BindingSHA256, Challenge     [32]byte
}

type OTAGrant struct {
	CommandID, AttemptID, Action, Serial string
	LeaseEpoch                           int64
	BindingSHA256, Challenge             [32]byte
	IssuedAt, ExpiresAt                  time.Time
}

type OTAReceipt struct {
	Command                                                   OTACommand
	Sequence                                                  int64
	Outcome, Reason                                           string
	ObservedAt                                                time.Time
	BootRef                                                   [32]byte
	SystemVersion, FirmwareVersion, OriginCommandID, ProofRef string
}

type OTAIndependentObservation struct {
	AttemptID, CommandID, ProofRef string
	ArtifactSHA256, Nonce, BootRef [32]byte
	ObservedAt                     time.Time
	Version                        string
	Healthy                        bool
}
