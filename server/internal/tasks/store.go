// Package tasks implements the opt-in, synthetic-profile Slice 4 ledger.
package tasks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"time"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"google.golang.org/protobuf/proto"
)

//go:embed schema.sql
var schema string

const Profile = "local-proof"
const DevicePrefix = "s4-lab-"

var action = sha256.Sum256([]byte("slice4:local-proof:v1"))

func ActionDigest() []byte { return append([]byte(nil), action[:]...) }

var (
	ErrInvalid  = errors.New("invalid task contract")
	ErrScope    = errors.New("task scope denied")
	ErrConflict = errors.New("idempotency conflict")
	ErrClosed   = errors.New("task dispatch closed")
	ErrStale    = errors.New("worker lease stale")
	ErrBudget   = errors.New("resource or concurrency budget exhausted")
	ErrBackoff  = errors.New("offer backoff or retry limit")
	ErrIdle     = errors.New("no eligible operation")
)
var token = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)
var labDevice = regexp.MustCompile(`^s4-lab-[a-z0-9-]{1,64}$`)

const (
	waiting   = 2
	active    = 3
	succeeded = 4
	failed    = 5
	cancelled = 6
	excluded  = 7
	unknown   = 8
)

type Limits struct {
	Global, Tenant int
	OfflineMS      int64
}
type Store struct {
	db             *sql.DB
	limits         Limits
	profile        string
	action         [32]byte
	enrollment     string
	recoveryDevice string
	recoveryBound  bool
	fault          func(string) error // deterministic fault injection in the host tests
	observeLock    func(time.Duration)
	persistence    *persistence
}

func NewStore(db *sql.DB, limits Limits) (*Store, error) {
	if db == nil || limits.Global < 1 || limits.Tenant < 1 || limits.Tenant > limits.Global || limits.OfflineMS < 1 || limits.OfflineMS > 60000 {
		return nil, ErrInvalid
	}
	return &Store{db: db, limits: limits, profile: Profile, action: action}, nil
}
func (s *Store) Migrate(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx, _ int64) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO s4_profile(singleton, profile, enrollment)
			SELECT true,$1,$2 WHERE $1=$3 OR NOT EXISTS (SELECT 1 FROM s4_parent)
			ON CONFLICT DO NOTHING`, s.profile, s.enrollment, Profile); err != nil {
			return err
		}
		var profile, enrollment string
		if err := tx.QueryRowContext(ctx, "SELECT profile,enrollment FROM s4_profile WHERE singleton").Scan(&profile, &enrollment); err != nil {
			return err
		}
		if profile != s.profile || enrollment != s.enrollment {
			return ErrScope
		}
		return nil
	})
}
func (s *Store) write(ctx context.Context, fn func(*sql.Tx, int64) error) error {
	return s.writePool(ctx, s.db, fn)
}
func (s *Store) writePool(ctx context.Context, db *sql.DB, fn func(*sql.Tx, int64) error) error {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	// One transaction lock fixes acquisition order across parent, quota and resource changes.
	mark := time.Now()
	var now int64
	// MATERIALIZED fixes the order: capture database time after acquiring the lock.
	if e = tx.QueryRowContext(ctx, `WITH locked AS MATERIALIZED (SELECT pg_advisory_xact_lock(41600402))
        SELECT floor(extract(epoch from clock_timestamp())*1000)::bigint FROM locked`).Scan(&now); e != nil {
		return e
	}
	if s.observeLock != nil {
		s.observeLock(time.Since(mark))
	}
	if s.recoveryBound {
		if e = labrecovery.RequireBoundary(ctx, tx); e != nil {
			return e
		}
	}
	if s.persistence != nil {
		if e = s.guardWriter(ctx, tx, now); e != nil {
			return e
		}
	}
	if e = fn(tx, now); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) point(name string) error {
	if s.fault != nil {
		return s.fault(name)
	}
	return nil
}
func identity(fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		h.Write(size[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}
func validGeneration(v uint64) bool { return v > 0 && v <= math.MaxInt64 }
func (s *Store) SetDevice(ctx context.Context, tenant, device string, generation uint64, capable bool) error {
	if !token.MatchString(tenant) || !labDevice.MatchString(device) || !validGeneration(generation) {
		return ErrInvalid
	}
	return s.write(ctx, func(tx *sql.Tx, _ int64) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO s4_device VALUES($1,$2,$3,$4)
    ON CONFLICT(tenant,device) DO UPDATE SET generation=EXCLUDED.generation,capable=EXCLUDED.capable`, tenant, device, generation, capable)
		return e
	})
}

type targetRow struct {
	Ordinal    int    `json:"ordinal"`
	Device     string `json:"device"`
	Resource   string `json:"resource"`
	Generation uint64 `json:"generation"`
	Site       string `json:"site"`
	Partition  string `json:"partition_id"`
	Action     uint32 `json:"action"`
}

func snapshotRows(targets []*t.FrozenTarget) ([]targetRow, error) {
	if len(targets) > 100000 {
		return nil, ErrInvalid
	}
	rows := make([]targetRow, 0, len(targets))
	for _, v := range targets {
		if v == nil || !labDevice.MatchString(v.DeviceId) || !token.MatchString(v.ResourceId) || !validGeneration(v.Generation) ||
			!token.MatchString(v.SiteId) || !token.MatchString(v.PartitionId) {
			return nil, ErrInvalid
		}
		rows = append(rows, targetRow{Device: v.DeviceId, Resource: v.ResourceId, Generation: v.Generation, Site: v.SiteId, Partition: v.PartitionId, Action: v.ActionOrdinal})
	}
	cmp := func(a, b targetRow) int {
		if c := bytes.Compare([]byte(a.Device), []byte(b.Device)); c != 0 {
			return c
		}
		if c := bytes.Compare([]byte(a.Resource), []byte(b.Resource)); c != 0 {
			return c
		}
		if a.Generation < b.Generation {
			return -1
		}
		if a.Generation > b.Generation {
			return 1
		}
		if a.Action < b.Action {
			return -1
		}
		if a.Action > b.Action {
			return 1
		}
		return 0
	}
	slices.SortFunc(rows, cmp)
	result := rows[:0]
	for _, r := range rows {
		if n := len(result); n > 0 && cmp(result[n-1], r) == 0 {
			if result[n-1].Site != r.Site || result[n-1].Partition != r.Partition {
				return nil, ErrConflict
			}
			continue
		}
		r.Ordinal = len(result)
		result = append(result, r)
	}
	return result, nil
}
func (s *Store) Freeze(ctx context.Context, tenant, id string, targets []*t.FrozenTarget) ([]byte, error) {
	if !token.MatchString(tenant) || !token.MatchString(id) {
		return nil, ErrInvalid
	}
	rows, e := snapshotRows(targets)
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(rows)
	if e != nil {
		return nil, e
	}
	hash := sha256.Sum256(raw)
	e = s.write(ctx, func(tx *sql.Tx, _ int64) error {
		var old []byte
		err := tx.QueryRowContext(ctx, "SELECT digest FROM s4_snapshot WHERE tenant=$1 AND id=$2", tenant, id).Scan(&old)
		if err == nil {
			if bytes.Equal(old, hash[:]) {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO s4_snapshot VALUES($1,$2,$3,$4)", tenant, id, hash[:], len(rows)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO s4_target SELECT $1,$2,r.* FROM jsonb_to_recordset($3::jsonb)
    AS r(ordinal integer,device text,resource text,generation bigint,site text,partition_id text,action bigint)`, tenant, id, string(raw))
		return err
	})
	return hash[:], e
}
func (s *Store) Submit(ctx context.Context, tenant string, req *t.SubmitPlanRequest) (*t.TaskView, error) {
	if req == nil || req.SchemaMajor != 1 || !token.MatchString(tenant) || !token.MatchString(req.RequestKey) || !token.MatchString(req.SnapshotId) ||
		len(req.SnapshotSha256) != 32 || req.ActionProfile != s.profile || req.ActionRevision != 1 || !bytes.Equal(req.ActionSha256, s.action[:]) {
		return nil, ErrInvalid
	}
	b := req.Budget
	if b == nil || b.MaxTargets < 1 || b.MaxTargets > 100000 || b.MaxActive < 1 || b.MaxActive > uint32(s.limits.Tenant) || b.MaxActive > b.MaxTargets ||
		b.MaxActivePerSite < 1 || b.MaxActivePerSite > b.MaxActive || b.MaxActivePerPartition < 1 || b.MaxActivePerPartition > b.MaxActive ||
		b.MaxDispatchAttemptsPerOperation < 1 || b.MaxDispatchAttemptsPerOperation > 3 {
		return nil, ErrInvalid
	}
	raw, e := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(raw)
	id := identity("slice4/parent/v1", tenant, req.RequestKey)
	e = s.write(ctx, func(tx *sql.Tx, now int64) error {
		var hash []byte
		err := tx.QueryRowContext(ctx, "SELECT request_hash FROM s4_parent WHERE tenant=$1 AND request=$2", tenant, req.RequestKey).Scan(&hash)
		if err == nil {
			if bytes.Equal(hash, sum[:]) {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var count int
		err = tx.QueryRowContext(ctx, "SELECT digest,total FROM s4_snapshot WHERE tenant=$1 AND id=$2", tenant, req.SnapshotId).Scan(&hash, &count)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrScope
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(hash, req.SnapshotSha256) || count > int(b.MaxTargets) || req.DeadlineUnixMs <= now {
			return ErrInvalid
		}
		threshold := count
		switch req.Completion {
		case t.CompletionPolicy_COMPLETION_POLICY_ALL:
			if req.RequiredSuccesses != nil {
				return ErrInvalid
			}
		case t.CompletionPolicy_COMPLETION_POLICY_AT_LEAST:
			if req.RequiredSuccesses == nil || req.GetRequiredSuccesses() == 0 || req.GetRequiredSuccesses() > uint32(count) {
				return ErrInvalid
			}
			threshold = int(req.GetRequiredSuccesses())
		default:
			return ErrInvalid
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO s4_parent(tenant,id,request,request_hash,snapshot,total,policy,threshold,deadline,max_active,max_site,max_partition,max_attempts)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, tenant, id, req.RequestKey, sum[:], req.SnapshotId, count, req.Completion, threshold,
			req.DeadlineUnixMs, b.MaxActive, b.MaxActivePerSite, b.MaxActivePerPartition, b.MaxDispatchAttemptsPerOperation)
		return err
	})
	if e != nil {
		return nil, e
	}
	return s.View(ctx, tenant, &t.TaskRef{ParentId: id, PlanVersion: 1})
}

type expansionRow struct {
	targetRow
	Child string `json:"child"`
	ID    string `json:"id"`
	State int    `json:"state"`
}

func (s *Store) Expand(ctx context.Context, tenant, id string, size int) (int, error) {
	if size < 1 || size > 256 {
		return 0, ErrInvalid
	}
	var count int
	e := s.write(ctx, func(tx *sql.Tx, now int64) error {
		var snap string
		var cursor, total int
		var deadline int64
		var stop sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT snapshot,cursor,total,deadline,cancel_ver FROM s4_parent WHERE tenant=$1 AND id=$2`, tenant, id).Scan(&snap, &cursor, &total, &deadline, &stop)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrScope
		}
		if err != nil {
			return err
		}
		if stop.Valid || now >= deadline {
			return ErrClosed
		}
		if cursor == total {
			return nil
		}
		if s.persistence != nil {
			if err := s.persistentStopped(ctx, tx, tenant); err != nil {
				return err
			}
			var depth, own int
			if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER(WHERE o.tenant=$1)
				FROM s4_outbox q JOIN s4_op o ON o.id=q.id`, tenant).Scan(&depth, &own); err != nil {
				return err
			}
			limit := s.persistence.witness.QueueLimit
			// Leave room for another tenant's first page under a sustained flood.
			tenantLimit := limit - min(256, limit/2)
			size = min(size, limit-depth, tenantLimit-own)
			if size < 1 {
				return ErrBackpressure
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT x.ordinal,x.device,x.resource,x.generation,x.site,x.partition_id,x.action,
    COALESCE(d.capable AND d.generation=x.generation,false) FROM s4_target x LEFT JOIN s4_device d USING(tenant,device)
    WHERE x.tenant=$1 AND x.snapshot=$2 AND x.ordinal>=$3 ORDER BY x.ordinal LIMIT $4`, tenant, snap, cursor, size)
		if err != nil {
			return err
		}
		defer rows.Close()
		ops := []expansionRow{}
		for rows.Next() {
			var x expansionRow
			var eligible bool
			if err = rows.Scan(&x.Ordinal, &x.Device, &x.Resource, &x.Generation, &x.Site, &x.Partition, &x.Action, &eligible); err != nil {
				return err
			}
			if x.Ordinal != cursor+len(ops) {
				return ErrConflict
			}
			fields := []string{tenant, id, "1", x.Device, x.Resource, strconv.FormatUint(x.Generation, 10), strconv.FormatUint(uint64(x.Action), 10)}
			x.Child = identity(append([]string{"slice4/child/v1"}, fields...)...)
			x.ID = identity(append([]string{"slice4/operation/v1"}, fields...)...)
			x.State = waiting
			if !eligible {
				x.State = excluded
			}
			ops = append(ops, x)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if len(ops) == 0 {
			return ErrConflict
		}
		raw, err := json.Marshal(ops)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO s4_op(tenant,parent,ordinal,child,id,device,resource,generation,site,partition_id,action,state,enqueued_at)
    SELECT $1,$2,r.*,$3 FROM jsonb_to_recordset($4::jsonb)
    AS r(ordinal integer,child text,id text,device text,resource text,generation bigint,site text,partition_id text,action bigint,state smallint)`, tenant, id, now, string(raw))
		if err != nil {
			return err
		}
		if err = s.point("after-child"); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO s4_outbox(id) SELECT id FROM s4_op WHERE tenant=$1 AND parent=$2 AND ordinal>=$3 AND ordinal<$4 AND state=2", tenant, id, cursor, cursor+len(ops)); err != nil {
			return err
		}
		if s.persistence != nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO p104_event
				SELECT tenant,id,generation,'wake',1,sha256(convert_to(id,'UTF8')),0,$5
				FROM s4_op WHERE tenant=$1 AND parent=$2 AND ordinal>=$3 AND ordinal<$4 AND state=2`,
				tenant, id, cursor, cursor+len(ops), now)
			if err != nil {
				return err
			}
		}
		if err = s.point("after-outbox"); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE s4_parent SET cursor=$3,ver=ver+1 WHERE tenant=$1 AND id=$2", tenant, id, cursor+len(ops))
		if err != nil {
			return err
		}
		if err = s.point("after-cursor"); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO s4_lane(tenant,site) SELECT DISTINCT tenant,site FROM s4_op
    WHERE tenant=$1 AND parent=$2 AND ordinal>=$3 AND ordinal<$4 AND state=2 ON CONFLICT DO NOTHING`, tenant, id, cursor, cursor+len(ops)); err != nil {
			return err
		}
		count = len(ops)
		return nil
	})
	if e != nil {
		return 0, e
	}
	if e = s.point("after-commit"); e != nil {
		return 0, e
	}
	return count, nil
}

func refOK(ref *t.TaskRef) bool {
	return ref != nil && ref.PlanVersion == 1 && token.MatchString(ref.ParentId)
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func view(ctx context.Context, q queryer, tenant, id string) (*t.TaskView, error) {
	v := &t.TaskView{Task: &t.TaskRef{ParentId: id, PlanVersion: 1}, Counts: &t.TaskCounts{}}
	c := v.Counts
	var total, cursor, threshold, holds, outbox uint64
	var cancel sql.NullInt64
	e := q.QueryRowContext(ctx, `SELECT p.total,p.cursor,p.ver,p.cancel_ver,p.threshold,
  count(*) FILTER (WHERE state=2),count(*) FILTER (WHERE state=3),count(*) FILTER (WHERE state=4),
  count(*) FILTER (WHERE state=5),count(*) FILTER (WHERE state=6),count(*) FILTER (WHERE state=7),
  count(*) FILTER (WHERE state=8),count(*) FILTER (WHERE held),count(q.id)
  FROM s4_parent p LEFT JOIN s4_op o ON o.tenant=p.tenant AND o.parent=p.id LEFT JOIN s4_outbox q ON q.id=o.id
  WHERE p.tenant=$1 AND p.id=$2 GROUP BY p.tenant,p.id`, tenant, id).Scan(&total, &cursor, &v.ViewVersion, &cancel, &threshold,
		&c.Waiting, &c.Active, &c.Succeeded, &c.Failed, &c.Cancelled, &c.Excluded, &c.Unknown, &holds, &outbox)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrScope
	}
	if e != nil {
		return nil, e
	}
	c.Total = &total
	c.Unexpanded = total - cursor
	if cancel.Valid {
		cv := uint64(cancel.Int64)
		v.CancelVersion = &cv
		c.Cancelled += c.Unexpanded
		c.Unexpanded = 0
	}
	if c.Unexpanded+c.Waiting+c.Active+c.Succeeded+c.Failed+c.Cancelled+c.Excluded+c.Unknown != total {
		return nil, fmt.Errorf("task accounting drift")
	}
	switch {
	case c.Unknown > 0:
		v.State = t.ParentState_PARENT_STATE_BLOCKED
	case cancel.Valid && (c.Active > 0 || c.Waiting > 0):
		v.State = t.ParentState_PARENT_STATE_CANCELLING
	case cancel.Valid:
		v.State = t.ParentState_PARENT_STATE_CANCELLED
	case c.Unexpanded+c.Waiting+c.Active > 0:
		v.State = t.ParentState_PARENT_STATE_RUNNING
	case c.Succeeded == total:
		v.State = t.ParentState_PARENT_STATE_SUCCEEDED
	case c.Succeeded >= threshold:
		v.State = t.ParentState_PARENT_STATE_PARTIAL
	default:
		v.State = t.ParentState_PARENT_STATE_FAILED
	}
	v.DispatchClosed = cancel.Valid || c.Unexpanded+c.Waiting == 0
	v.CleanupComplete = v.DispatchClosed && c.Active+c.Unknown+c.Waiting+c.Unexpanded+holds+outbox == 0
	return v, nil
}
func (s *Store) View(ctx context.Context, tenant string, ref *t.TaskRef) (*t.TaskView, error) {
	if !refOK(ref) {
		return nil, ErrInvalid
	}
	return view(ctx, s.db, tenant, ref.ParentId)
}
func (s *Store) Cancel(ctx context.Context, tenant string, r *t.CancelRequest) (*t.TaskView, error) {
	if r == nil || !refOK(r.Task) || !token.MatchString(r.RequestKey) {
		return nil, ErrInvalid
	}
	if s.persistence != nil {
		return s.cancelPersistent(ctx, tenant, r)
	}
	id := r.Task.ParentId
	var result *t.TaskView
	e := s.write(ctx, func(tx *sql.Tx, _ int64) error {
		v, e := view(ctx, tx, tenant, id)
		if e != nil {
			return e
		}
		if v.CancelVersion != nil || v.CleanupComplete {
			result = v
			return nil
		}
		if _, e = tx.ExecContext(ctx, "UPDATE s4_parent SET ver=ver+1,cancel_ver=ver+1,cancel_key=$3 WHERE tenant=$1 AND id=$2", tenant, id, r.RequestKey); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE s4_op SET state=6,held=false,permit_until=0 WHERE tenant=$1 AND parent=$2 AND state=2 AND claim=''", tenant, id); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM s4_outbox q USING s4_op o WHERE q.id=o.id AND o.tenant=$1 AND o.parent=$2 AND o.state=6", tenant, id); e != nil {
			return e
		}
		result, e = view(ctx, tx, tenant, id)
		return e
	})
	return result, e
}
