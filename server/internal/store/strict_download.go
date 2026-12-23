package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
)

const StrictDownload = "release_download_v1"
const DownloadLimit = 64 << 10

// EnableStrictDownloads is called before serving, only for the isolated listener.
func (s *PGStore) EnableStrictDownloads() { s.strictDownloads = true }

func strictPlan(row releasePlanRow) bool {
	p, f := row.plan, row.file
	return f != nil && !f.SetupOnly && f.StorageMode == "local" && f.Purpose == FilePurposeBusinessApp &&
		f.Platform == "macos" && p.UpgradeKind == FilePurposeBusinessApp && p.FileType == "system" &&
		f.FileType == "system" && strings.ToLower(filepath.Ext(f.FileName)) == ".txt" &&
		f.FileSize > 0 && f.FileSize <= DownloadLimit && p.InstallArgs == "" && p.InstallSuccessCodes == "" &&
		p.PreUninstallCommand == "" && p.PreUninstallWaitKey == "" && p.PreUninstallTimeout == 0 &&
		len(p.Batches) == 1 && !p.Batches[0].Seed && len(p.Batches[0].Members) == 1
}

func strictCapable(dev *device.Device) bool {
	features := dev.Capabilities.SupportedFeatures
	return capability.NormalizePlatform(dev.Platform) == capability.PlatformMacOS && dev.Status == device.StatusOnline &&
		slices.Contains(features, StrictDownload) && slices.Contains(features, "release_download")
}

// No URL, transport selector, path, installer or free-form field is signed.
func strictManifest(row releasePlanRow) string {
	raw, _ := json.Marshal(map[string]any{"task_id": row.plan.ID, "batch_id": row.plan.Batches[0].ID,
		"file_id": row.file.FileID, "size": row.file.FileSize, "sha256": row.file.SHA256})
	return string(raw)
}

type DownloadKey struct{ Device, Command, Task, Batch, File string }
type DownloadGrant struct {
	DownloadKey
	Size    int64
	Digest  [32]byte
	Expires int64
}
type DownloadResult struct {
	Code   string
	Size   int64
	Digest []byte
}

func (r DownloadResult) validate(g DownloadGrant) bool {
	switch r.Code {
	case "DOWNLOADED":
		return r.Size == g.Size && bytes.Equal(r.Digest, g.Digest[:])
	case "INTEGRITY_ERROR", "DESTINATION_EXISTS", "IO_ERROR", "INTERRUPTED":
		return r.Size == 0 && len(r.Digest) == 0
	}
	return false
}

// Resume an unacknowledged offer with the original ID, never a second claim.
func (s *PGStore) NextDownload(ctx context.Context, id, token string) (*DownloadGrant, error) {
	if !s.strictDownloads {
		return nil, ErrStrictCommandNotDeliverable
	}
	var command, state string
	err := s.db.QueryRowContext(ctx, `SELECT c.command_id::text,a.settlement_state
 FROM ops.commands c JOIN ops.command_authority a USING(command_id)
 JOIN ops.operation_domain_bindings b USING(command_id) JOIN ops.operation_requests r ON r.id=b.request_id
 WHERE c.device_id=$1 AND c.command_type=$2 AND a.settlement_state IN ('pending','claimed')
 AND a.expires_at>clock_timestamp() AND c.issued_at+c.timeout_seconds*interval '1 second'>clock_timestamp()
 AND r.state IN ('queued','in_progress') AND r.reason_code=''
 ORDER BY a.settlement_state='claimed' DESC,c.issued_at,c.command_id LIMIT 1`, id, StrictDownload).Scan(&command, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if state == "pending" {
		cmd, err := s.inspectDelivery(ctx, id, token, command, true, evaluateReleasePlanCommand, true)
		if err != nil || cmd == nil {
			return nil, err
		}
	}
	return s.downloadTx(ctx, DownloadKey{Device: id, Command: command}, token, false, nil)
}

func (s *PGStore) FetchDownload(ctx context.Context, k DownloadKey, token string) (*DownloadGrant, error) {
	return s.downloadTx(ctx, k, token, true, nil)
}
func (s *PGStore) ReportDownload(ctx context.Context, k DownloadKey, token string, result DownloadResult) error {
	_, err := s.downloadTx(ctx, k, token, false, &result)
	return err
}

// All transitions share the release fence, operation, device and enrollment
// locks with pause, approval revocation and the ordinary command outbox.
func (s *PGStore) downloadTx(ctx context.Context, k DownloadKey, token string, fetch bool, result *DownloadResult) (*DownloadGrant, error) {
	deny := ErrStrictCommandNotDeliverable
	if !s.strictDownloads || !operationUUID(k.Command) || k.Device == "" || token == "" {
		return nil, deny
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = lockReleaseOperationTaskForCommand(ctx, tx, k.Command); err != nil {
		return nil, err
	}
	op, err := lockBoundOperationTx(ctx, tx, "command_id", k.Command, OperationReleaseStart, OperationReleaseResume)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(op.snapshot.Spec.DeviceIDs, []string{k.Device}) {
		return nil, deny
	}
	if err = lockDeviceEffectRows(ctx, tx, []string{k.Device}, false); err != nil {
		return nil, err
	}
	if err = lockStrictEnrollment(ctx, tx, k.Device, token); err != nil {
		return nil, err
	}
	cmd, err := s.readCommandForDelivery(ctx, tx, k.Device, k.Command)
	if err != nil {
		return nil, err
	}
	if cmd.CommandType != StrictDownload {
		return nil, deny
	}
	auth, err := readSavedCommandAuthority(ctx, tx, k.Command)
	if err != nil {
		return nil, err
	}
	in, err := decodeReleaseOperationInput(op.snapshot.Spec)
	if err != nil {
		return nil, err
	}
	row, members, err := readReleasePlan(ctx, tx, op.snapshot.Spec.ObjectID, in)
	if err != nil {
		return nil, err
	}
	if !strictPlan(row) || len(members) != 1 || members[0].deviceID != k.Device ||
		cmd.PayloadJSON != strictManifest(row) || row.artifactSHA != op.snapshot.Evidence.ArtifactSHA256 {
		return nil, deny
	}
	m := members[0]
	g := &DownloadGrant{DownloadKey: DownloadKey{k.Device, k.Command, row.plan.ID, m.batchID, m.fileID},
		Size: row.file.FileSize, Digest: row.artifactSHA, Expires: min(auth.expires.UnixMilli(), cmd.IssuedAt+cmd.TimeoutSeconds*1000, op.DispatchExpiresAt.UnixMilli())}
	if (fetch || result != nil) && g.DownloadKey != k {
		return nil, deny
	}
	var message string
	if result != nil {
		if !result.validate(*g) {
			return nil, deny
		}
		message = fmt.Sprintf("%s size=%d sha256=%s", result.Code, result.Size, hex.EncodeToString(result.Digest))
		if auth.state == "settled" {
			if cmd.ResultMessage == message {
				return g, nil
			}
			return nil, deny
		}
	}
	if auth.state != "claimed" || cmd.Status != device.CommandStatusEffectUnknown || row.status != "running" ||
		m.batchStatus != "pushing" || (m.status != "ready" && m.status != "downloading") || time.Now().UnixMilli() >= g.Expires {
		return nil, deny
	}
	enrollment, err := readCommandEnrollment(ctx, tx, k.Device)
	if err != nil {
		return nil, err
	}
	allowed, err := recheckQueuedCommand(ctx, tx, *cmd, auth, enrollment)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, deny
	}
	dev, err := s.getDeviceForQuery(ctx, tx, k.Device)
	if err != nil {
		return nil, err
	}
	if err = evaluateReleasePlanCommand(dev, *cmd); err != nil {
		return nil, err
	}
	slot := releaseBatchSlot(m.batchID)
	allowed, changed, err := productionOperationReview(s).checkPermitTx(ctx, tx, &op, k.Device, slot, false, true)
	if err != nil {
		return nil, err
	}
	if !allowed {
		if changed {
			if err = advanceOperationEvents(ctx, tx); err != nil {
				return nil, err
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
		}
		return nil, deny
	}
	if fetch {
		if err = updateOperationRow(ctx, tx, `UPDATE ops.commands SET sent_at=COALESCE(sent_at,clock_timestamp()) WHERE command_id=$1`, k.Command); err != nil {
			return nil, err
		}
		if err = updateOperationRow(ctx, tx, `UPDATE delivery.release_batch_devices SET status='downloading',
  downloading_at=COALESCE(downloading_at,clock_timestamp()),updated_at=clock_timestamp()
  WHERE device_id=$1 AND batch_id=$2 AND status IN ('ready','downloading')`, k.Device, k.Batch); err != nil {
			return nil, err
		}
	} else if result != nil {
		if m.status != "downloading" || cmd.SentAt == nil {
			return nil, deny
		}
		outcome, status, deviceStatus, code := "failed", "failed", "download_failed", result.Code
		if result.Code == "DOWNLOADED" {
			outcome, status, deviceStatus, code = "succeeded", "completed", "downloaded", ""
		}
		if err = updateOperationRow(ctx, tx, `UPDATE delivery.release_batch_devices SET status=$3::varchar,downloaded_bytes=$4,error_code=NULLIF($5::varchar,''),
   downloaded_at=CASE WHEN $3='downloaded' THEN clock_timestamp() END,
   failed_at=CASE WHEN $3='download_failed' THEN clock_timestamp() END,updated_at=clock_timestamp()
   WHERE device_id=$1 AND batch_id=$2 AND status='downloading'`, k.Device, k.Batch, deviceStatus, result.Size, code); err != nil {
			return nil, err
		}
		if err = updateOperationRow(ctx, tx, `UPDATE ops.commands SET status=$2,result_message=$3,executed_at=clock_timestamp(),
   updated_at=clock_timestamp() WHERE command_id=$1 AND status='effect_unknown'`, k.Command, status, message); err != nil {
			return nil, err
		}
		if err = updateOperationRow(ctx, tx, `UPDATE ops.command_authority SET settlement_state='settled',settled_at=clock_timestamp()
   WHERE command_id=$1 AND settlement_state='claimed'`, k.Command); err != nil {
			return nil, err
		}
		changed, err = settleOperationPermitTx(ctx, tx, &op, k.Device, slot, outcome)
		if err != nil {
			return nil, err
		}
		if !changed {
			return nil, deny
		}
		if err = advanceOperationEvents(ctx, tx); err != nil {
			return nil, err
		}
	}
	if fetch || result != nil {
		if err = refreshReleaseCounts(tx, row.plan.ID, m.batchID, row.status, m.batchStatus, false); err != nil {
			return nil, err
		}
	}
	return g, tx.Commit()
}

// Pausing invalidates this single-use transfer. Keep the task paused and
// record the cancellation separately from any claim about bytes on disk.
func cancelStrictTransfer(ctx context.Context, tx *sql.Tx, op *operationRecord, row releasePlanRow) error {
	if !strictPlan(row) || op.State != operationInProgress {
		return nil
	}
	batch := row.plan.Batches[0]
	id := batch.Members[0]
	var command string
	err := tx.QueryRowContext(ctx, `SELECT c.command_id::text FROM ops.operation_domain_bindings b
 JOIN ops.commands c USING(command_id) JOIN ops.command_authority ca USING(command_id)
 WHERE b.request_id=$1 AND c.command_type=$2 AND c.device_id=$3 AND ca.settlement_state='claimed'
 AND c.status='effect_unknown' FOR UPDATE OF c,ca`, op.ID, StrictDownload, id).Scan(&command)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_batch_devices SET status='cancelled',
 error_code='RELEASE_PAUSED',updated_at=clock_timestamp()
 WHERE batch_id=$1 AND device_id=$2 AND status IN ('ready','downloading')`, batch.ID, id); err != nil {
		return err
	}
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_batches SET status='cancelled',
 updated_at=clock_timestamp() WHERE batch_id=$1 AND status='pushing'`, batch.ID); err != nil {
		return err
	}
	if err := updateOperationRow(ctx, tx, `UPDATE ops.commands SET status='rejected',result_message='RELEASE_PAUSED',
 updated_at=clock_timestamp() WHERE command_id=$1 AND status='effect_unknown'`, command); err != nil {
		return err
	}
	if err := updateOperationRow(ctx, tx, `UPDATE ops.command_authority SET settlement_state='settled',
 settled_at=clock_timestamp() WHERE command_id=$1 AND settlement_state='claimed'`, command); err != nil {
		return err
	}
	changed, err := settleOperationPermitTx(ctx, tx, op, id, releaseBatchSlot(batch.ID), "failed")
	if err != nil {
		return err
	}
	if !changed {
		return ErrOperationConflict
	}
	return refreshReleaseCounts(tx, row.plan.ID, batch.ID, "paused", "cancelled", false)
}
