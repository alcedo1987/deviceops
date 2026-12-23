//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"testing"
)

func TestStrictDownloadLifecyclePG(t *testing.T) {
	t.Setenv("CAPABILITY_ENFORCEMENT", "enforce")
	t.Setenv("CAPABILITY_MAX_AGE_SECONDS", "120")
	for _, test := range []string{"delivery", "pause", "revoke", "offline", "old", "integrity", "withdraw"} {
		t.Run(test, func(t *testing.T) {
			ctx := t.Context()
			f := newOperationLifecycleFixture(t)
			f.grant(f.maker.ActorUserID, "software artifact access", "file.read")
			s := f.review.pg
			s.EnableStrictDownloads()
			who := f.devices[0]
			var token string
			if err := f.db.QueryRowContext(ctx, "SELECT device_token FROM fleet.device_enrollments WHERE device_id=$1", who).Scan(&token); err != nil {
				t.Fatal(err)
			}
			migrationExec(t, f.db, `UPDATE fleet.devices SET platform='mac' WHERE id=$1`, who)
			cap := &device.DeviceCapability{ProtoVersion: 1, SupportedFeatures: []string{"capability_manifest_v1", "release_download", StrictDownload}}
			if test == "old" {
				cap.SupportedFeatures = cap.SupportedFeatures[:2]
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(s.RecordCommandHeartbeat(ctx, who, token, cap))
			file, task, batch := uuid.NewString(), uuid.NewString(), uuid.NewString()
			digest := sha256.Sum256([]byte("abc"))
			migrationExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,purpose,platform)
 VALUES($1,'fixture.txt',3,'system',$2,'/fixture','business_app','macos')`, file, fmt.Sprintf("%x", digest))
			migrationExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,total_batches,total_devices,upgrade_kind)
 VALUES($1,'pure download',$2,'system',1,1,'business_app')`, task, file)
			migrationExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,total_devices) VALUES($1,$2,1,1)`, task, batch)
			migrationExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id) VALUES($1,$2,$3)`, batch, who, file)
			preview, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseStart, ObjectID: task})
			must(err)
			request, err := s.SubmitOperation(ctx, f.maker, preview.Proof.Input, preview.Proof, uuid.NewString())
			must(err)
			queued, err := s.MutateOperation(ctx, f.maker, request.ID, "confirm", OperationMutation{
				ExpectedRevision: request.Revision, SnapshotSHA256: request.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "approved synthetic text"})
			must(err)
			if test == "offline" {
				migrationExec(t, f.db, `UPDATE fleet.devices SET status='offline',last_heartbeat=now()-interval '1 hour' WHERE id=$1`, who)
			}
			_, err = s.PushReleaseOperationBatch(ctx, f.maker, task, ReleasePlanPush{BatchID: batch})
			if test == "offline" || test == "old" {
				if err == nil {
					t.Fatal("unsupported delivery queued")
				}
				migrationAssert(t, f.db, "no commands", `SELECT NOT EXISTS(SELECT FROM ops.commands)`)
				return
			}
			must(err)
			if test == "withdraw" {
				_, err = s.MutateOperation(ctx, f.maker, request.ID, "withdraw", OperationMutation{ExpectedRevision: queued.Revision, SnapshotSHA256: queued.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "withdraw test"})
				must(err)
				if offer, err := s.NextDownload(ctx, who, token); err != nil || offer != nil {
					t.Fatal("withdrawn delivery")
				}
				migrationAssert(t, f.db, "cancelled", `SELECT state='cancelled' FROM ops.operation_permits WHERE request_id=$1`, request.ID)
				return
			}
			g, err := s.NextDownload(ctx, who, token)
			must(err)
			if g == nil || g.Digest != digest || g.Task != task {
				t.Fatal("offer")
			}
			k := g.DownloadKey
			for _, bad := range []DownloadKey{{who, k.Command, task, batch, uuid.NewString()}, {f.devices[1], k.Command, task, batch, file}, {who, k.Command, uuid.NewString(), batch, file}, {who, k.Command, task, uuid.NewString(), file}} {
				if _, err := s.FetchDownload(ctx, bad, token); err == nil {
					t.Fatal("foreign binding")
				}
			}
			if _, err := s.FetchDownload(ctx, k, ""); err == nil {
				t.Fatal("missing credential")
			}
			if _, err := s.InspectCommandDelivery(ctx, who, token, k.Command, true, evaluateReleasePlanCommand); err == nil {
				t.Fatal("ordinary carrier")
			}
			success := DownloadResult{"DOWNLOADED", 3, digest[:]}
			if s.ReportDownload(ctx, k, token, success) == nil {
				t.Fatal("success before fetch")
			}
			_, err = s.FetchDownload(ctx, k, token)
			must(err)
			if s.SettleAuthorizedCommand(ctx, who, token, k.Command, device.CommandStatusCompleted, "") == nil {
				t.Fatal("generic settlement")
			}
			if s.ReportDownload(ctx, k, token, DownloadResult{"DOWNLOADED", 3, make([]byte, 32)}) == nil {
				t.Fatal("false digest accepted")
			}
			switch test {
			case "pause", "revoke":
				if test == "pause" {
					must(s.PauseReleaseOperation(ctx, task, f.maker.ActorUserID))
					migrationAssert(t, f.db, "cancelled attempt", `SELECT d.status='cancelled' AND b.status='cancelled' AND t.status='paused'
       FROM delivery.release_batch_devices d JOIN delivery.release_batches b USING(batch_id)
       JOIN delivery.release_tasks t USING(task_id) WHERE d.batch_id=$1`, batch)
				} else {
					migrationExec(t, f.db, `UPDATE fleet.device_enrollments SET device_token=$2 WHERE device_id=$1`, who, uuid.NewString())
				}
				if _, err := s.FetchDownload(ctx, k, token); err == nil {
					t.Fatal("invalidated fetch")
				}
				if s.ReportDownload(ctx, k, token, success) == nil {
					t.Fatal("late success")
				}
				migrationAssert(t, f.db, "no late success", `SELECT status<>'downloaded' FROM delivery.release_batch_devices WHERE batch_id=$1`, batch)
			case "integrity":
				must(s.ReportDownload(ctx, k, token, DownloadResult{Code: "INTEGRITY_ERROR"}))
				if s.ReportDownload(ctx, k, token, success) == nil {
					t.Fatal("conflicting result accepted")
				}
			default:
				restarted := NewPGStore(s.db)
				restarted.EnableStrictDownloads()
				retry, err := restarted.NextDownload(ctx, who, token)
				must(err)
				if retry == nil || retry.DownloadKey != k {
					t.Fatal("claim not stable")
				}
				done := make(chan error, 2)
				for _, instance := range []*PGStore{s, restarted} {
					go func(p *PGStore, c context.Context) { done <- p.ReportDownload(c, k, token, success) }(instance, ctx)
				}
				first, second := <-done, <-done
				must(first)
				must(second)
				migrationAssert(t, f.db, "one settlement", `SELECT count(*)=1 FROM ops.operation_audit WHERE request_id=$1 AND event='request.settle'`, request.ID)
				if _, err := s.FetchDownload(ctx, k, token); err == nil {
					t.Fatal("post settlement download")
				}
			}
		})
	}
}
