package tasks

import (
	"context"
	"database/sql"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
)

type PersistentSnapshot struct {
	Epoch string            `json:"epoch"`
	Turn  int64             `json:"turn"`
	Facts map[string]string `json:"facts"`
}

type SnapshotComparison struct {
	Matching bool `json:"matching"`
	Missing  int  `json:"missing"`
	Changed  int  `json:"changed"`
	Extra    int  `json:"extra"`
	Writable bool `json:"writable"`
}

func ComparePersistentSnapshots(witness, candidate PersistentSnapshot) SnapshotComparison {
	var c SnapshotComparison
	for k, expected := range witness.Facts {
		v, ok := candidate.Facts[k]
		if !ok {
			c.Missing++
		} else if v != expected {
			c.Changed++
		}
	}
	for k := range candidate.Facts {
		if _, ok := witness.Facts[k]; !ok {
			c.Extra++
		}
	}
	c.Matching = witness.Epoch != "" && witness.Epoch == candidate.Epoch && witness.Turn == candidate.Turn &&
		c.Missing == 0 && c.Changed == 0 && c.Extra == 0
	return c
}

// ReadPersistentSnapshot uses a repeatable, read-only transaction. Comparing a
// restored copy can never create or authorize a writer witness.
func ReadPersistentSnapshot(ctx context.Context, root string) (PersistentSnapshot, error) {
	db, err := labrecovery.Open(ctx, root)
	if err != nil {
		return PersistentSnapshot{}, err
	}
	defer db.Close()
	return persistentSnapshot(ctx, db)
}

func persistentSnapshot(ctx context.Context, db *sql.DB) (PersistentSnapshot, error) {
	s := PersistentSnapshot{Facts: map[string]string{}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	var safe bool
	if err = tx.QueryRowContext(ctx, `SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
		AND current_setting('transaction_read_only')='on'`).Scan(&safe); err != nil || !safe {
		return s, ErrAuthority
	}
	if err = tx.QueryRowContext(ctx, `SELECT epoch,turn FROM p104_authority WHERE singleton`).Scan(&s.Epoch, &s.Turn); err != nil {
		return s, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT jsonb_build_array('snapshot',tenant,id)::text,jsonb_build_array(total,encode(digest,'hex'))::text FROM s4_snapshot
		UNION ALL SELECT jsonb_build_array('parent',tenant,id)::text,jsonb_build_array(ver,cursor,cancel_ver,encode(request_hash,'hex'))::text FROM s4_parent
		UNION ALL SELECT jsonb_build_array('operation',tenant,id)::text,jsonb_build_array(generation,state,fence,attempt,claim,claim_fence,claimed_at,last_seq,held,quarantined)::text FROM s4_op
		UNION ALL SELECT jsonb_build_array('event',tenant,operation,generation,kind,ordinal)::text,
			jsonb_build_array(encode(digest,'hex'),fence,first_at)::text FROM p104_event
		UNION ALL SELECT jsonb_build_array('receipt',id,seq)::text,jsonb_build_array(encode(sha256(wire),'hex'),first_at)::text FROM s4_report
		UNION ALL SELECT jsonb_build_array('checkpoint',operation)::text,jsonb_build_array(generation,epoch,fence,revision,encode(event_digest,'hex'))::text FROM p104_checkpoint
		UNION ALL SELECT jsonb_build_array('stop',tenant)::text,first_at::text FROM p104_stop
		UNION ALL SELECT jsonb_build_array('offer-queue',id)::text,published::text FROM s4_outbox
		LIMIT 1000001`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err = rows.Scan(&key, &value); err != nil {
			return s, err
		}
		s.Facts[key] = value
		if len(s.Facts) > 1000000 {
			return s, ErrInvalid
		}
	}
	if err = rows.Err(); err != nil {
		return s, err
	}
	return s, tx.Commit()
}
