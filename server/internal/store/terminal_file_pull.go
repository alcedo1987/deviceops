package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

const (
	TerminalFileListingLifetime = 20 * time.Second
	TerminalFileEntryLifetime   = 2 * time.Minute
	TerminalFileJobLifetime     = 8 * time.Minute
	TerminalFileGrantLifetime   = 5 * time.Minute
	TerminalFileReadLifetime    = 2 * time.Minute
	TerminalFileMaxBytes        = 100 << 20
)

var (
	ErrTerminalFileListingNotFound     = errors.New("terminal file listing not found")
	ErrTerminalFilePullNotFound        = errors.New("terminal file pull not found")
	ErrTerminalFileListingExpired      = errors.New("terminal file listing expired")
	ErrTerminalFilePullExpired         = errors.New("terminal file pull expired")
	ErrTerminalFilePolicyChanged       = errors.New("terminal file policy revision changed")
	ErrTerminalFileEntryChanged        = errors.New("terminal file listing entries changed")
	ErrTerminalFileInvalidState        = errors.New("invalid terminal file state")
	ErrTerminalFileInvalidSelection    = errors.New("invalid terminal file selection")
	ErrTerminalFileInvalidReason       = errors.New("invalid terminal file reason")
	ErrTerminalFileInvalidTarget       = errors.New("invalid terminal file target")
	ErrTerminalFileSizeLimit           = errors.New("terminal file exceeds configured size limit")
	ErrTerminalFileSizeMismatch        = errors.New("terminal file size does not match manifest")
	ErrTerminalFileDigestMismatch      = errors.New("terminal file digest does not match manifest")
	ErrTerminalFileQuotaExceeded       = errors.New("terminal file quota exceeded")
	ErrTerminalFileIdempotencyConflict = errors.New("terminal file idempotency conflict")
	ErrInvalidUploadGrant              = errors.New("invalid terminal file upload grant")
	ErrUploadGrantUsed                 = errors.New("terminal file upload grant already used")
	ErrTerminalFileDispatchConflict    = errors.New("terminal file dispatch state conflict")
	ErrTerminalFileDispatchTarget      = errors.New("terminal file dispatch target mismatch")
)

type TerminalFileListingRequest struct {
	ActorID, DeviceID, PolicyID, Query, IdempotencyKey string
	// Preflight returns the trusted carrier readiness already evaluated by the
	// caller. Existing idempotent requests do not depend on a connected device.
	Preflight func() error
}

type TerminalFilePullRequest struct {
	ActorID, DeviceID, PolicyID, ListingID, Reason, IdempotencyKey string
	EntryIDs                                                       []string
	ZIP                                                            bool
	Preflight                                                      func() error
}

type TerminalFilePullQuery struct {
	DeviceID, OrgNodeID, Search, Stage string
	Page, PageSize                     int
}

type TerminalFileEntry struct {
	EntryID    string    `json:"entry_id"`
	Name       string    `json:"name"`
	SizeBytes  int64     `json:"size_bytes"`
	ModifiedAt time.Time `json:"modified_at"`
}

type TerminalFileListing struct {
	ListingID        string              `json:"listing_id"`
	CommandID        string              `json:"-"`
	ActorID          string              `json:"-"`
	DeviceID         string              `json:"-"`
	PolicyID         string              `json:"policy_id"`
	PolicyRevision   int64               `json:"policy_revision,string"`
	Status           string              `json:"status"`
	Query            string              `json:"-"`
	CreatedAt        time.Time           `json:"-"`
	DeadlineAt       time.Time           `json:"deadline_at"`
	ExpiresAt        time.Time           `json:"expires_at"`
	DispatchedAt     *time.Time          `json:"-"`
	StreamGeneration string              `json:"-"`
	Truncated        bool                `json:"truncated"`
	ErrorCode        string              `json:"error_code,omitempty"`
	Entries          []TerminalFileEntry `json:"entries"`
}

type TerminalFilePullJob struct {
	PullID            string              `json:"pull_id"`
	CommandID         string              `json:"-"`
	ListingID         string              `json:"-"`
	DeviceID          string              `json:"device_id"`
	DeviceName        string              `json:"device_name"`
	ActorID           string              `json:"-"`
	Actor             string              `json:"actor"`
	PolicyID          string              `json:"policy_id"`
	PolicyRevision    int64               `json:"policy_revision,string"`
	PolicyName        string              `json:"policy_display_name"`
	AuthorizedOrg     string              `json:"authorized_org,omitempty"`
	Encoding          string              `json:"encoding"`
	Reason            string              `json:"reason"`
	Stage             string              `json:"stage"`
	StageVersion      int64               `json:"stage_version,string"`
	LastReceiptSeq    int                 `json:"-"`
	ErrorCode         string              `json:"error_code,omitempty"`
	MaxBytes          int64               `json:"-"`
	ExpectedSizeBytes *int64              `json:"-"`
	ExpectedSHA256    []byte              `json:"-"`
	ArtifactSizeBytes *int64              `json:"size_bytes"`
	ArtifactSHA256    []byte              `json:"-"`
	SHA256            string              `json:"sha256,omitempty"`
	Manifest          []TerminalFileEntry `json:"-"`
	ObjectKey         string              `json:"-"`
	ObjectIdentity    string              `json:"-"`
	CreatedAt         time.Time           `json:"created_at"`
	DeadlineAt        time.Time           `json:"deadline_at"`
	RetentionHours    int                 `json:"-"`
	DispatchedAt      *time.Time          `json:"dispatched_at,omitempty"`
	PackingAt         *time.Time          `json:"packing_at,omitempty"`
	UploadingAt       *time.Time          `json:"uploading_at,omitempty"`
	ReadyAt           *time.Time          `json:"ready_at,omitempty"`
	FailedAt          *time.Time          `json:"failed_at,omitempty"`
	ExpiredAt         *time.Time          `json:"expired_at,omitempty"`
	ExpiresAt         *time.Time          `json:"expires_at,omitempty"`
	DeletedAt         *time.Time          `json:"-"`
	PreviewAllowed    bool                `json:"preview_allowed"`
	DownloadAllowed   bool                `json:"download_allowed"`
	DeleteAllowed     bool                `json:"delete_allowed"`
}

type TerminalFilePullPage struct {
	Items     []TerminalFilePullJob `json:"items"`
	Total     int                   `json:"total"`
	Page      int                   `json:"page"`
	PageSize  int                   `json:"page_size"`
	HasActive bool                  `json:"has_active"`
	ServerNow time.Time             `json:"server_now"`
}

type TerminalFileAuditEvent struct {
	EventID       int64     `json:"event_id,string"`
	OccurredAt    time.Time `json:"occurred_at"`
	Action        string    `json:"action"`
	ActorType     string    `json:"actor_type"`
	StageBefore   string    `json:"stage_before,omitempty"`
	StageAfter    string    `json:"stage_after,omitempty"`
	ReasonSummary string    `json:"reason_summary,omitempty"`
}

type TerminalFileAuditPage struct {
	Items    []TerminalFileAuditEvent `json:"items"`
	Total    int                      `json:"total"`
	Page     int                      `json:"page"`
	PageSize int                      `json:"page_size"`
}

type TerminalFileUploadRequest struct {
	PullID, DeviceID    string
	GrantDigest, SHA256 [32]byte
	SizeBytes           int64
}

type TerminalFileUploadClaim struct {
	Job                  TerminalFilePullJob
	AttemptID, ObjectKey string
	Deadline             time.Time
}

type TerminalFileReadLease struct {
	Job       TerminalFilePullJob
	AttemptID string
	ExpiresAt time.Time
}

type TerminalFileGCItem struct {
	ObjectKey, PullID, LeaseID string
	LeaseUntil                 time.Time
}

type TerminalFileReceiptValidator func(*v1.Command, *v1.TerminalFileReceipt, *v1.CommandResult) error

// TerminalFileStore owns short transactions. Callers acquire the shared
// ScopeAuthority only when rechecking a current human or device authorization;
// they release it before all network and file I/O.
type TerminalFileStore interface {
	CreateTerminalFileListing(context.Context, TerminalFileListingRequest) (TerminalFileListing, error)
	GetTerminalFileListing(ctx context.Context, actorID, deviceID, listingID string) (TerminalFileListing, error)
	CreateTerminalFilePull(context.Context, TerminalFilePullRequest) (TerminalFilePullJob, error)
	ListTerminalFilePulls(ctx context.Context, actorID string, q TerminalFilePullQuery) (TerminalFilePullPage, error)
	GetTerminalFilePull(ctx context.Context, actorID, pullID string) (TerminalFilePullJob, error)
	ListTerminalFilePullAudit(ctx context.Context, actorID, pullID string, page, pageSize int) (TerminalFileAuditPage, error)
	DeleteTerminalFilePull(ctx context.Context, actorID, pullID string) error
	ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error)
	FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID, outcome string) error
	RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte, validate TerminalFileReceiptValidator) error
	ClaimTerminalFileUpload(context.Context, TerminalFileUploadRequest) (TerminalFileUploadClaim, error)
	FinalizeTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, objectIdentity string) (TerminalFilePullJob, error)
	FailTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, reasonCode string) error
	AcquireTerminalFileRead(ctx context.Context, actorID, pullID, purpose string) (TerminalFileReadLease, error)
	FinishTerminalFileRead(ctx context.Context, attemptID, outcome string) error
	ExpireTerminalFiles(ctx context.Context, limit int) error
	LeaseTerminalFileGC(ctx context.Context, limit int, duration time.Duration) ([]TerminalFileGCItem, error)
	FinishTerminalFileGC(ctx context.Context, item TerminalFileGCItem, success bool) error
}

func terminalFileWritable(actor User) bool { return actor.Role == "admin" || actor.Role == "operator" }
func terminalFileActive(stage string) bool {
	return stage == "sent" || stage == "packing" || stage == "uploading"
}
func terminalFileValidStage(stage string) bool {
	return terminalFileActive(stage) || stage == "ready" || stage == "failed" || stage == "expired"
}

func terminalFilePolicyBytes(p *TerminalFilePullPolicy) int64 {
	return min(int64(p.MaxMB)<<20, TerminalFileMaxBytes)
}
func terminalFileSafeText(in string, max int) bool {
	return utf8.ValidString(in) && utf8.RuneCountInString(in) <= max &&
		strings.IndexFunc(in, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}
func terminalFileReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" || !terminalFileSafeText(reason, 240) {
		return "", ErrTerminalFileInvalidReason
	}
	return reason, nil
}
func terminalFileID(value string) bool { return canonicalAccountUUID(value) }

func terminalFileKey(key string, required bool) error {
	if (key == "" && required) || len(key) > 128 || strings.TrimSpace(key) != key || !terminalFileSafeText(key, 128) {
		return ErrTerminalFileInvalidTarget
	}
	return nil
}

func normalizedTerminalFilePull(req TerminalFilePullRequest) (TerminalFilePullRequest, error) {
	if !terminalFileID(req.ListingID) || !terminalFileID(req.PolicyID) || terminalFileKey(req.IdempotencyKey, true) != nil {
		return req, ErrTerminalFileInvalidTarget
	}
	var err error
	req.Reason, err = terminalFileReason(req.Reason)
	if err != nil {
		return req, err
	}
	if len(req.EntryIDs) < 1 || len(req.EntryIDs) > 50 || (len(req.EntryIDs) > 1 && !req.ZIP) {
		return req, ErrTerminalFileInvalidSelection
	}
	req.EntryIDs = slices.Clone(req.EntryIDs)
	slices.Sort(req.EntryIDs)
	for i, id := range req.EntryIDs {
		if !terminalFileID(id) || i > 0 && req.EntryIDs[i-1] == id {
			return req, ErrTerminalFileInvalidSelection
		}
	}
	return req, nil
}

func terminalFileRequestDigest(parts ...any) [32]byte {
	body, _ := json.Marshal(parts) // All parts are validated scalars or slices.
	return sha256.Sum256(body)
}

func terminalFileSelectEntries(entries []TerminalFileEntry, ids []string, maxBytes int64) ([]TerminalFileEntry, error) {
	out := make([]TerminalFileEntry, 0, len(ids))
	var total int64
	for _, id := range ids {
		i := slices.IndexFunc(entries, func(e TerminalFileEntry) bool { return e.EntryID == id })
		if i < 0 {
			return nil, ErrTerminalFileEntryChanged
		}
		entry := entries[i]
		if entry.SizeBytes < 0 || entry.SizeBytes > maxBytes-total {
			return nil, ErrTerminalFileSizeLimit
		}
		total += entry.SizeBytes
		out = append(out, entry)
	}
	return out, nil
}
