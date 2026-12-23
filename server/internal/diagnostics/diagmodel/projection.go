package diagmodel

import (
	"context"
	"database/sql"
	"encoding/json"
)

const TTLMillis int64 = 60000

const schema = `
CREATE TABLE IF NOT EXISTS diag_stream_v1 (
 tenant text NOT NULL, device text NOT NULL, provider text NOT NULL,
 boot text NOT NULL DEFAULT '', session_id text NOT NULL DEFAULT '',
 seq bigint NOT NULL DEFAULT 0, mono bigint NOT NULL DEFAULT 0, resnapshot boolean NOT NULL DEFAULT false,
 view jsonb NOT NULL DEFAULT '{}', sampled bigint, received bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,device,provider)
);
CREATE TABLE IF NOT EXISTS diag_retired_v1 (
 tenant text NOT NULL, device text NOT NULL, provider text NOT NULL, boot text NOT NULL, session_id text NOT NULL,
 PRIMARY KEY(tenant,device,provider,boot,session_id)
);
CREATE TABLE IF NOT EXISTS diag_ledger_v1 (
 tenant text NOT NULL, device text NOT NULL, provider text NOT NULL, boot text NOT NULL, session_id text NOT NULL,
 seq bigint NOT NULL, operation text NOT NULL, digest text NOT NULL, received bigint NOT NULL,
 PRIMARY KEY(tenant,device,provider,boot,session_id,seq)
);
CREATE TABLE IF NOT EXISTS diag_conflict_v1 (
 tenant text NOT NULL, device text NOT NULL, provider text NOT NULL, boot text NOT NULL, session_id text NOT NULL,
 seq bigint NOT NULL, digest text NOT NULL, received bigint NOT NULL,
 PRIMARY KEY(tenant,device,provider,boot,session_id,seq,digest)
);`

func Migrate(ctx context.Context, db *sql.DB) error {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(572152364)"); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, schema); e != nil {
		return e
	}
	return tx.Commit()
}

type SampleStamp struct {
	Sampled  *int64 `json:"sampledUnixMs,omitempty"`
	Received int64  `json:"receivedUnixMs"`
}

func (s *SampleStamp) Fresh(now int64) bool {
	return s != nil && s.Sampled != nil && *s.Sampled > 0 && *s.Sampled <= now && *s.Sampled > now-TTLMillis && s.Received <= now && s.Received > now-TTLMillis
}

type Origins struct {
	Network     Origin            `json:"network"`
	Snapshot    Origin            `json:"snapshot"`
	Capability  Origin            `json:"capability"`
	Peripherals map[string]Origin `json:"peripherals"`
}

type StreamView struct {
	Planning       *Origins                   `json:"Origins,omitempty"`
	NetworkTime    *SampleStamp               `json:"networkTime,omitempty"`
	PeripheralTime *SampleStamp               `json:"peripheralTime,omitempty"`
	Capability     json.RawMessage            `json:"capability,omitempty"`
	Snapshot       json.RawMessage            `json:"snapshot,omitempty"`
	Peripherals    map[string]json.RawMessage `json:"peripherals,omitempty"`
	Network        json.RawMessage            `json:"network,omitempty"`
}
