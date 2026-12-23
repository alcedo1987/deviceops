package server

import (
	"encoding/hex"
	"strconv"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func otaListPage[T, U any](rows []T, limit int, id func(T) string, convert func(T) U) ([]U, *string) {
	var cursor *string
	if len(rows) > limit {
		last := id(rows[limit-1])
		cursor = &last
		rows = rows[:limit]
	}
	out := make([]U, 0, len(rows))
	for _, row := range rows {
		out = append(out, convert(row))
	}
	return out, cursor
}

func otaNonEmpty(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func otaUTC(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	stamp := value.UTC()
	return &stamp
}

type otaArtifactView struct {
	FileID         string  `json:"file_id"`
	ManifestSHA256 *string `json:"manifest_sha256"`
	BlobSHA256     *string `json:"blob_sha256"`
	TrustState     string  `json:"trust_state"`
	RowVersion     *string `json:"row_version"`
	Platform       *string `json:"platform"`
	ModelCode      *string `json:"model_code"`
	TargetVersion  *string `json:"target_version"`
	Environment    *string `json:"environment"`
	CanRevoke      bool    `json:"can_revoke"`
	CanUse         bool    `json:"can_use"`
}

func otaViewArtifact(row store.OTAArtifact, accept bool) otaArtifactView {
	out := otaArtifactView{FileID: row.ID, Platform: otaNonEmpty(row.Profile.Platform), ModelCode: otaNonEmpty(row.Profile.ModelCode),
		TargetVersion: otaNonEmpty(row.TargetVersion), TrustState: row.TrustState}
	if row.RowVersion <= 0 || row.TrustState == "legacy_unverified" {
		out.TrustState = "legacy_unverified"
		return out
	}
	if row.RevokedAt != nil {
		out.TrustState = "revoked"
	} else if out.TrustState == "" {
		out.TrustState = "verified"
	}
	out.Environment = otaNonEmpty(row.Environment)
	out.ManifestSHA256 = otaNonEmpty(hex.EncodeToString(row.ManifestSHA256[:]))
	out.BlobSHA256 = otaNonEmpty(hex.EncodeToString(row.BlobSHA256[:]))
	out.RowVersion = otaNonEmpty(strconv.FormatInt(row.RowVersion, 10))
	out.CanUse = accept && row.CanUse && out.TrustState == "verified"
	out.CanRevoke = row.CanRevoke && (out.TrustState == "verified" || out.TrustState == "trust_unavailable")
	return out
}

type otaWindowView struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Zone        string    `json:"iana_zone"`
}

type otaJobView struct {
	otaWindowView
	JobID          string `json:"job_id"`
	FileID         string `json:"file_id"`
	RowVersion     string `json:"row_version"`
	WindowRevision string `json:"window_revision"`
	Status         string `json:"status"`
	BatchSize      int    `json:"batch_size"`
	CanStop        bool   `json:"can_stop"`
}

func otaViewJob(row store.OTAJob) otaJobView {
	return otaJobView{otaWindowView: otaWindowView{row.WindowStart.UTC(), row.WindowEnd.UTC(), row.IANATimeZone},
		JobID: row.ID, FileID: row.ArtifactID, RowVersion: strconv.FormatInt(row.RowVersion, 10),
		WindowRevision: strconv.FormatInt(row.WindowRevision, 10), BatchSize: row.BatchSize, Status: row.Status, CanStop: row.CanStop}
}

type otaTargetView struct {
	DeviceID        string     `json:"device_id"`
	Platform        string     `json:"platform"`
	Canary          bool       `json:"canary"`
	Status          *string    `json:"status"`
	AttemptID       *string    `json:"attempt_id"`
	ObservedVersion *string    `json:"observed_version"`
	ObservedAt      *time.Time `json:"observed_at"`
	RebootVerified  bool       `json:"reboot_verified"`
	RecoveryPolicy  string     `json:"recovery_policy"`
	Reason          *string    `json:"reason_code"`
	CanApply        bool       `json:"can_apply_request"`
	CanReboot       bool       `json:"can_reboot_request"`
	CanRecover      bool       `json:"can_recover_request"`
}

func otaViewTarget(row store.OTATarget, accept bool) otaTargetView {
	recovery := row.RecoveryPolicy
	if recovery == "" {
		recovery = "NONE"
	}
	return otaTargetView{DeviceID: row.DeviceID, Platform: row.Platform, Canary: row.IsCanary,
		Status: otaNonEmpty(row.Status), AttemptID: otaNonEmpty(row.AttemptID), ObservedVersion: otaNonEmpty(row.ObservedVersion),
		ObservedAt: otaUTC(row.ObservedAt), RebootVerified: row.RestartVerified, RecoveryPolicy: recovery, Reason: otaNonEmpty(row.Reason),
		CanApply: accept && row.CanApply, CanReboot: accept && row.CanReboot, CanRecover: accept && row.CanRecover}
}

type otaAuditSummary struct {
	OccurredAt time.Time `json:"occurred_at"`
	Reason     string    `json:"reason_code"`
}

type otaTargetDetailView struct {
	otaTargetView
	Audit *otaAuditSummary `json:"audit"`
}

func otaViewTargetDetail(row store.OTATarget, accept bool) otaTargetDetailView {
	out := otaTargetDetailView{otaTargetView: otaViewTarget(row, accept)}
	if row.LastAuditAt != nil && row.LastAuditReason != "" {
		out.Audit = &otaAuditSummary{OccurredAt: row.LastAuditAt.UTC(), Reason: row.LastAuditReason}
	}
	return out
}

type otaApprovalView struct {
	ID                 string     `json:"phase_id"`
	Phase              string     `json:"phase"`
	AttemptID          string     `json:"attempt_id"`
	Status             string     `json:"status"`
	Revision           string     `json:"revision"`
	ApprovedAt         *time.Time `json:"approved_at"`
	ExpiresAt          time.Time  `json:"expires_at"`
	CanApprove         bool       `json:"can_approve"`
	OperationRequestID string     `json:"operation_request_id,omitempty"`
}

func otaViewApproval(row store.OTAApproval, accept bool) otaApprovalView {
	return otaApprovalView{ID: row.ID, Phase: row.Phase, AttemptID: row.AttemptID, Status: row.Status,
		Revision: strconv.FormatInt(row.Revision, 10), ApprovedAt: otaUTC(row.ApprovedAt), ExpiresAt: row.ValidUntil.UTC(),
		CanApprove: accept && row.CanApprove}
}

type otaJobDetailView struct {
	otaJobView
	Targets   []otaTargetView   `json:"targets"`
	Approvals []otaApprovalView `json:"phase_requests"`
}

func otaViewJobDetail(row store.OTAJob, accept bool) otaJobDetailView {
	out := otaJobDetailView{otaJobView: otaViewJob(row), Targets: make([]otaTargetView, 0, len(row.Targets)),
		Approvals: make([]otaApprovalView, 0, len(row.Approvals))}
	for _, target := range row.Targets {
		out.Targets = append(out.Targets, otaViewTarget(target, accept))
	}
	for _, approval := range row.Approvals {
		out.Approvals = append(out.Approvals, otaViewApproval(approval, accept))
	}
	return out
}

type otaPreviewTargetView struct {
	DeviceID string `json:"device_id"`
	Canary   bool   `json:"canary"`
}

type otaPreviewExcludedView struct {
	DeviceID string `json:"device_id"`
	Reason   string `json:"reason_code"`
}

type otaPreviewView struct {
	otaWindowView
	FileID          string                   `json:"file_id"`
	Targets         []otaPreviewTargetView   `json:"targets"`
	Excluded        []otaPreviewExcludedView `json:"excluded"`
	PreviewDigest   string                   `json:"preview_digest"`
	TargetSetDigest string                   `json:"target_set_digest"`
	CanCreate       bool                     `json:"can_create"`
}

func otaViewExcluded(targets []store.OTAExcludedTarget) []otaPreviewExcludedView {
	out := make([]otaPreviewExcludedView, 0, len(targets))
	for _, target := range targets {
		out = append(out, otaPreviewExcludedView{DeviceID: target.DeviceID, Reason: target.Reason})
	}
	return out
}

func otaViewPreview(row store.OTAJobPreview, create bool) otaPreviewView {
	out := otaPreviewView{otaWindowView: otaWindowView{row.WindowStart.UTC(), row.WindowEnd.UTC(), row.IANATimeZone},
		FileID: row.ArtifactID, CanCreate: create && len(row.Targets) > 0,
		PreviewDigest: hex.EncodeToString(row.PreviewDigest[:]), TargetSetDigest: hex.EncodeToString(row.FrozenTargetDigest[:]),
		Targets: make([]otaPreviewTargetView, 0, len(row.Targets)), Excluded: otaViewExcluded(row.Excluded)}
	for _, target := range row.Targets {
		out.Targets = append(out.Targets, otaPreviewTargetView{DeviceID: target.DeviceID, Canary: target.IsCanary})
	}
	return out
}
