package shadowoncall

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"

	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const Flag = contract.Flag

const schema = `
CREATE SCHEMA IF NOT EXISTS shadow_oncall;
CREATE TABLE IF NOT EXISTS shadow_oncall.authority(
    singleton bool PRIMARY KEY CHECK(singleton), enabled bool NOT NULL, expires timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS shadow_oncall.scopes(
    id text PRIMARY KEY, label_key text NOT NULL, label_value text NOT NULL,
    revision int NOT NULL CHECK(revision>0), current_tick bigint NOT NULL, projection jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS shadow_oncall.checkpoints(
    scope text REFERENCES shadow_oncall.scopes, revision int NOT NULL, tick bigint NOT NULL, digest text NOT NULL,
    PRIMARY KEY(scope, revision, tick)
);
CREATE TABLE IF NOT EXISTS shadow_oncall.signals(
    scope text REFERENCES shadow_oncall.scopes, target text NOT NULL, generation int NOT NULL,
    source text NOT NULL, source_key text NOT NULL, source_revision int NOT NULL,
    observed_tick bigint NOT NULL, first_tick bigint NOT NULL, claim text NOT NULL, usable bool NOT NULL,
    PRIMARY KEY(scope,target,generation,source,source_key,source_revision)
);
CREATE INDEX IF NOT EXISTS shadow_inspect_lookup ON shadow_oncall.signals(scope,target,generation,source,observed_tick);
CREATE TABLE IF NOT EXISTS shadow_oncall.inspect_receipts(
    scope text REFERENCES shadow_oncall.scopes, target text NOT NULL, generation int NOT NULL,
    revision int NOT NULL, tick bigint NOT NULL, profile text NOT NULL CHECK(profile='diagnostic_projection'),
    PRIMARY KEY(scope,target,generation,revision,tick,profile)
);`

type Store struct{ db *sql.DB }

func FlagOn() bool { return contract.FlagOn() }

func Open(ctx context.Context, root string) (*Store, error) {
	if !FlagOn() {
		return nil, ErrHidden
	}
	db, err := labrecovery.Open(ctx, root)
	if err != nil {
		return nil, err
	}
	var private bool
	err = db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND current_setting('fsync')='on'`).Scan(&private)
	if err != nil || !private {
		db.Close()
		return nil, ErrHidden
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Init(ctx context.Context, bindings []Binding) error {
	if !FlagOn() || len(bindings) == 0 || len(bindings) > 8 {
		return ErrInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO shadow_oncall.authority VALUES(true,true,clock_timestamp()+interval '24 hours')`); err != nil {
		return err
	}
	for _, b := range bindings {
		p, e := New(b, 1)
		if e != nil {
			return e
		}
		contents, e := json.Marshal(p)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO shadow_oncall.scopes VALUES($1,$2,$3,1,-1,$4::jsonb)`,
			b.Scope, b.LabelKey, b.LabelValue, string(contents)); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func (s *Store) Pause(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE shadow_oncall.authority SET enabled=false WHERE singleton`)
	return err
}

func (s *Store) Enabled(ctx context.Context) bool {
	if s == nil || !FlagOn() {
		return false
	}
	var enabled bool
	err := s.db.QueryRowContext(ctx, `SELECT enabled AND expires>clock_timestamp() FROM shadow_oncall.authority WHERE singleton`).Scan(&enabled)
	return err == nil && enabled
}

func gate(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var end time.Time
	if !FlagOn() {
		return end, ErrHidden
	}
	err := tx.QueryRowContext(ctx, `SELECT expires FROM shadow_oncall.authority
		WHERE singleton AND enabled AND expires>clock_timestamp() FOR SHARE`).Scan(&end)
	return end, hideMissing(err)
}

func hideMissing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHidden
	}
	return err
}

func readProjection(ctx context.Context, tx *sql.Tx, scope string, write bool) (*Projector, error) {
	lock := " FOR SHARE"
	if write {
		lock = " FOR UPDATE"
	}
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT projection FROM shadow_oncall.scopes WHERE id=$1`+lock, scope).Scan(&raw)
	if err != nil {
		return nil, hideMissing(err)
	}
	var p Projector
	if err = json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if !p.Binding.valid() || p.Binding.Scope != scope {
		return nil, ErrHidden
	}
	return &p, nil
}

// Apply commits the normalized observations, projection, and input cursor
// together. A retransmitted batch can only acknowledge its original digest.
func (s *Store) Apply(ctx context.Context, scope string, b Batch) error {
	if !ValidScope(scope) || len(b.Observations) > 512 || b.Tick < 0 {
		return ErrInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	end, err := gate(ctx, tx)
	if err != nil {
		return err
	}
	p, err := readProjection(ctx, tx, scope, true)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if b.Tick <= p.Tick {
		var prior string
		err = tx.QueryRowContext(ctx, `SELECT digest FROM shadow_oncall.checkpoints
			WHERE scope=$1 AND revision=$2 AND tick=$3`, scope, p.Revision, b.Tick).Scan(&prior)
		if err == nil && prior == digest {
			return nil
		}
		return ErrInput
	}
	if b.Tick != p.Tick+1 {
		return ErrInput
	}
	generations := map[string]int{}
	for _, t := range p.Binding.Targets {
		generations[t.Ref] = t.Generation
	}
	for _, o := range b.Observations {
		if !validObservation(o, b.Tick) || o.Scope != scope || generations[o.Target] == 0 {
			return ErrInput
		}
	}
	// On replay a previously committed key has the original content. Feed it
	// back to the projector to distinguish an exact repeat from a conflict.
	processed := map[string]bool{}
	for _, o := range b.Observations {
		if o.Generation != generations[o.Target] || o.Source == "recovery" {
			continue
		}
		key := observationKey(o)
		if processed[key] {
			continue
		}
		processed[key] = true
		var at, first int64
		var claim string
		err = tx.QueryRowContext(ctx, `SELECT observed_tick,first_tick,claim FROM shadow_oncall.signals
			WHERE scope=$1 AND target=$2 AND generation=$3 AND source=$4 AND source_key=$5 AND source_revision=$6`,
			scope, o.Target, o.Generation, o.Source, o.Key, o.Revision).Scan(&at, &first, &claim)
		switch {
		case err == nil:
			original := o
			original.Observed, original.Received, original.Kind = at, first, claim
			// Pin the old digest through this evaluation. Its original tick
			// remains in PostgreSQL for audit and the next replay.
			original.Received = b.Tick
			p.Seen[key] = original
		case errors.Is(err, sql.ErrNoRows):
			if _, err = tx.ExecContext(ctx, `INSERT INTO shadow_oncall.signals VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				scope, o.Target, o.Generation, o.Source, o.Key, o.Revision, o.Observed, o.Received, o.Kind, !b.CollectorGap && o.Received-o.Observed <= 1); err != nil {
				return err
			}
		default:
			return err
		}
	}
	var readErr error
	read := func(request InspectRequest) ([]Evidence, error) {
		if !FlagOn() || !time.Now().Before(end) || request.Scope != scope || generations[request.Target.Ref] != request.Target.Generation {
			return nil, ErrHidden
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ev, err := readInspect(rctx, tx, p.Revision, request)
		if err != nil {
			readErr = err
		}
		return ev, err
	}
	if err = p.Step(b, read); err != nil {
		return err
	}
	if readErr != nil {
		return readErr
	}
	projected, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO shadow_oncall.checkpoints VALUES($1,$2,$3,$4)`, scope, p.Revision, b.Tick, digest); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE shadow_oncall.scopes SET current_tick=$2,projection=$3::jsonb WHERE id=$1`,
		scope, b.Tick, string(projected)); err != nil {
		return err
	}
	if !FlagOn() || !time.Now().Before(end) {
		return ErrHidden
	}
	return tx.Commit()
}

func readInspect(ctx context.Context, tx *sql.Tx, revision int, q InspectRequest) ([]Evidence, error) {
	// This reads only a committed, allowlisted diagnostic projection and
	// cannot call a device, planner, or approval endpoint.
	rows, err := tx.QueryContext(ctx, `SELECT observed_tick,first_tick FROM shadow_oncall.signals
		WHERE scope=$1 AND target=$2 AND generation=$3 AND source='diagnostic'
		    AND usable AND first_tick < $4 AND first_tick-observed_tick<=1 AND observed_tick BETWEEN $4-1 AND $4
		ORDER BY observed_tick DESC,source_key LIMIT 16`, q.Scope, q.Target.Ref, q.Target.Generation, q.Tick)
	if err != nil {
		return nil, err
	}
	var proof []Evidence
	for rows.Next() {
		e := Evidence{Source: "diagnostic", Freshness: "fresh", Claim: "projection_read"}
		var received int64
		if err = rows.Scan(&e.Tick, &received); err != nil {
			rows.Close()
			return nil, err
		}
		e.Received = &received
		proof = append(proof, e)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO shadow_oncall.inspect_receipts VALUES($1,$2,$3,$4,$5,'diagnostic_projection')
		ON CONFLICT DO NOTHING`, q.Scope, q.Target.Ref, q.Target.Generation, revision, q.Tick); err != nil {
		return nil, err
	}
	return proof, nil
}

type Query = contract.Query

func ValidScope(scope string) bool { return contract.ValidScope(scope) }
func ValidID(id string) bool       { return contract.ValidID(id) }

func (s *Store) Read(ctx context.Context, q Query, send func(any, time.Time) error) error {
	if !digestID.MatchString(q.Credential) || !FlagOn() ||
		q.ID != "" && (!ValidID(q.ID) || !ValidScope(q.Scope) || q.Revision < 1) {
		return ErrHidden
	}
	var readErr error
	err := store.WithPGScopeAuthority(ctx, s.db, false, func() { readErr = s.ReadUnderScope(ctx, q, send) })
	return errors.Join(err, readErr)
}

// ReadUnderScope is for gateways that already hold the P0-01 read lock.
func (s *Store) ReadUnderScope(ctx context.Context, q Query, send func(any, time.Time) error) error {
	if !digestID.MatchString(q.Credential) || !FlagOn() ||
		q.ID != "" && (!ValidID(q.ID) || !ValidScope(q.Scope) || q.Revision < 1) {
		return ErrHidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	deadline, err := gate(ctx, tx)
	if err != nil {
		return err
	}
	var user, mode string
	var sessionEnd time.Time
	err = tx.QueryRowContext(ctx, `SELECT u.id,u.scope_mode,t.expires_at FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.credential_version=1 AND t.share_scope IS NULL AND t.expires_at>clock_timestamp()
		AND u.principal_kind='human' AND u.role IN ('viewer','operator','admin') FOR SHARE OF t,u`, q.Credential).Scan(&user, &mode, &sessionEnd)
	if err != nil {
		return hideMissing(err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT projection FROM shadow_oncall.scopes s WHERE ($3='' OR s.id=$3)
		AND ($2='global' OR EXISTS(SELECT FROM iam.user_label_grants g WHERE g.user_id=$1 AND g.key=s.label_key
		    AND (g.value='' OR g.value=s.label_value))) ORDER BY id LIMIT 8 FOR SHARE`, user, mode, q.Scope)
	if err != nil {
		return err
	}
	out := List{Boards: []Board{}}
	var detail *Episode
	for rows.Next() {
		var raw []byte
		var p Projector
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
		if err = json.Unmarshal(raw, &p); err != nil {
			rows.Close()
			return err
		}
		board := p.Board(q.ID != "")
		if q.ID == "" {
			out.Boards = append(out.Boards, board)
			continue
		}
		for _, ep := range board.Episodes {
			if ep.ID == q.ID && ep.Revision == q.Revision {
				detail = &ep
				break
			}
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	if sessionEnd.Before(deadline) {
		deadline = sessionEnd
	}
	if !FlagOn() || ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrHidden
	}
	if q.ID != "" {
		if detail == nil {
			return ErrHidden
		}
		return send(detail, deadline)
	}
	if len(out.Boards) == 0 {
		return ErrHidden
	}
	return send(out, deadline)
}
