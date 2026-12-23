package protectedhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync"

	c "github.com/QF1987/deviceops-protected-proto/contract"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	_ "github.com/lib/pq"
)

var (
	ErrUnknown  = errors.New("COMMIT_OR_TRANSPORT_UNKNOWN_HOLD")
	ErrConflict = errors.New("CLAIM_OR_HEAD_CONFLICT")
	ErrStopped  = errors.New("FIRST_STOP_LATCHED")
)

type Head = wire.Head
type core struct {
	mu       sync.Mutex
	db       *sql.DB
	a        *c.Authority
	schema   string
	disabled bool
	permit   ed25519.PrivateKey
}
type Store struct{ p *core }
type Operation struct {
	p  *core
	id string
}
type Original struct {
	Operation               string
	G, Wire, Permit, Result []byte
	Claimed, Stopped        bool
	Phase                   string
}

func id() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func u(v uint64) string                 { return strconv.FormatUint(v, 10) }
func table(p *core, name string) string { return `"` + p.schema + `".` + name }
func Open(ctx context.Context, db *sql.DB, a *c.Authority, permit ed25519.PrivateKey) (*Store, error) {
	if db == nil || a == nil || a.Check(true) != nil || len(permit) != 64 || !bytes.Equal(permit.Public().(ed25519.PublicKey), a.Profile().HostPermitKey) {
		return nil, c.ErrClosed
	}
	var name string
	var local bool
	if e := db.QueryRowContext(ctx, "SELECT current_database(),inet_server_addr() IS NULL OR inet_server_addr() IN ('127.0.0.1'::inet,'::1'::inet)").Scan(&name, &local); e != nil || name != "deviceops_rs4_dev" || !local {
		return nil, c.ErrClosed
	}
	p := &core{db: db, a: a, schema: a.Profile().Schema, permit: append([]byte(nil), permit...)}
	ddl := `CREATE SCHEMA IF NOT EXISTS "` + p.schema + `";
 CREATE TABLE IF NOT EXISTS ` + table(p, "meta") + `(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),generation text NOT NULL,profile_hash text NOT NULL,version numeric(20,0) NOT NULL CHECK(version>0 AND version<=18446744073709551615),revision numeric(20,0) NOT NULL CHECK(revision>0 AND revision<=18446744073709551615),epoch numeric(20,0) NOT NULL CHECK(epoch>0 AND epoch<=18446744073709551615),normal_budget integer NOT NULL CHECK(normal_budget>=0),risk_budget integer NOT NULL CHECK(risk_budget>=0),scope_reads integer NOT NULL CHECK(scope_reads>=0));
 CREATE TABLE IF NOT EXISTS ` + table(p, "operations") + `(id text PRIMARY KEY,target_key text NOT NULL UNIQUE,pek text NOT NULL UNIQUE,phase text NOT NULL,definition bytea NOT NULL,dispatch_claimed boolean NOT NULL DEFAULT false,reads_left integer NOT NULL CHECK(reads_left>=0));
 CREATE TABLE IF NOT EXISTS ` + table(p, "outboxes") + `(op text PRIMARY KEY REFERENCES ` + table(p, "operations") + `(id),g bytea NOT NULL UNIQUE,wire bytea NOT NULL,permit bytea NOT NULL);
 CREATE TABLE IF NOT EXISTS ` + table(p, "stops") + `(op text PRIMARY KEY REFERENCES ` + table(p, "operations") + `(id),reason text NOT NULL);
 CREATE TABLE IF NOT EXISTS ` + table(p, "results") + `(op text PRIMARY KEY REFERENCES ` + table(p, "operations") + `(id),original bytea NOT NULL);
 CREATE TABLE IF NOT EXISTS ` + table(p, "safety_slots") + `(op text NOT NULL REFERENCES ` + table(p, "operations") + `(id),kind text NOT NULL,payload bytea,PRIMARY KEY(op,kind));
 CREATE OR REPLACE FUNCTION "` + p.schema + `".immutable_original() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'immutable original'; END $$;
 DROP TRIGGER IF EXISTS immutable_outbox ON ` + table(p, "outboxes") + `;CREATE TRIGGER immutable_outbox BEFORE UPDATE OR DELETE ON ` + table(p, "outboxes") + ` FOR EACH ROW EXECUTE FUNCTION "` + p.schema + `".immutable_original();
 DROP TRIGGER IF EXISTS immutable_stop ON ` + table(p, "stops") + `;CREATE TRIGGER immutable_stop BEFORE UPDATE OR DELETE ON ` + table(p, "stops") + ` FOR EACH ROW EXECUTE FUNCTION "` + p.schema + `".immutable_original();
 DROP TRIGGER IF EXISTS immutable_result ON ` + table(p, "results") + `;CREATE TRIGGER immutable_result BEFORE UPDATE OR DELETE ON ` + table(p, "results") + ` FOR EACH ROW EXECUTE FUNCTION "` + p.schema + `".immutable_original();`
	if _, e := db.ExecContext(ctx, ddl); e != nil {
		return nil, e
	}
	profile := a.Profile()
	h := profile.Binding.Head
	r, e := db.ExecContext(ctx, "INSERT INTO "+table(p, "meta")+" VALUES(true,$1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING", h.StoreGeneration, c.SHA(c.Canonical(profile)), u(h.Version), u(h.AuthorityRevision), u(h.OwnerEpoch), int(profile.NormalBudget), int(profile.RiskBudget), int(profile.QueryBudget))
	if e != nil {
		return nil, e
	}
	n, e := r.RowsAffected()
	if e != nil {
		return nil, e
	}
	var stored string
	if e = p.db.QueryRowContext(ctx, "SELECT profile_hash FROM "+table(p, "meta")+" WHERE singleton").Scan(&stored); e != nil || stored != c.SHA(c.Canonical(profile)) {
		return nil, c.ErrBinding
	}
	p.disabled = n == 0
	return &Store{p}, nil
}
func scanHead(row interface{ Scan(...any) error }) (Head, int, int, error) {
	var h Head
	var v, r, e string
	var n, k int
	err := row.Scan(&h.StoreGeneration, &v, &r, &e, &n, &k)
	if err != nil {
		return h, 0, 0, err
	}
	var x error
	if h.Version, x = strconv.ParseUint(v, 10, 64); x != nil {
		return h, 0, 0, x
	}
	if h.AuthorityRevision, x = strconv.ParseUint(r, 10, 64); x != nil {
		return h, 0, 0, x
	}
	if h.OwnerEpoch, x = strconv.ParseUint(e, 10, 64); x != nil {
		return h, 0, 0, x
	}
	return h, n, k, nil
}
func headSQL(p *core) string {
	return "SELECT generation,version::text,revision::text,epoch::text,normal_budget,risk_budget FROM " + table(p, "meta") + " WHERE singleton"
}
func (s *Store) Head(ctx context.Context) (Head, error) {
	if s == nil || s.p == nil || s.p.a.Check(false) != nil {
		return Head{}, c.ErrClosed
	}
	p := s.p
	h, _, _, e := scanHead(p.db.QueryRowContext(ctx, "UPDATE "+table(p, "meta")+" SET scope_reads=scope_reads-1,version=version+1 WHERE singleton AND scope_reads>0 AND version<18446744073709551615 RETURNING generation,version::text,revision::text,epoch::text,normal_budget,risk_budget"))
	if e != nil {
		return Head{}, fmt.Errorf("%w: read debit outcome", ErrUnknown)
	}
	if p.a.Check(false) != nil {
		return Head{}, c.ErrRevoked
	}
	return h, nil
}
func (s *Store) transaction(ctx context.Context, expected *Head, normal, risk bool, f func(*sql.Tx, Head) error) error {
	if s == nil || s.p == nil {
		return c.ErrClosed
	}
	p := s.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disabled {
		return c.ErrClosed
	}
	if normal && p.a.Check(true) != nil {
		return c.ErrClosed
	}
	tx, e := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SET LOCAL synchronous_commit=on"); e != nil {
		return e
	}
	h, n, k, e := scanHead(tx.QueryRowContext(ctx, headSQL(p)+" FOR UPDATE"))
	if e != nil {
		return e
	}
	if expected != nil && *expected != h {
		return ErrConflict
	}
	if h.Version == math.MaxUint64 || normal && n == 0 || risk && k == 0 {
		return ErrConflict
	}
	if e = f(tx, h); e != nil {
		return e
	}
	if normal {
		n--
	}
	if risk {
		k--
	}
	if _, e = tx.ExecContext(ctx, "UPDATE "+table(p, "meta")+" SET version=$1,normal_budget=$2,risk_budget=$3 WHERE singleton", u(h.Version+1), n, k); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		p.disabled = true
		return fmt.Errorf("%w: %v", ErrUnknown, e)
	}
	return nil
}

// H1 atomically claims both logical target and physical PEK and reserves safety slots.
func (s *Store) H1(ctx context.Context, expected Head) (Operation, error) {
	if s == nil || s.p == nil {
		return Operation{}, c.ErrClosed
	}
	p := s.p
	op := id()
	d := p.a.Profile().Binding
	target := string(c.Canonical([]string{d.Tenant, d.Device}))
	e := s.transaction(ctx, &expected, true, false, func(tx *sql.Tx, h Head) error {
		if _, e := tx.ExecContext(ctx, "INSERT INTO "+table(p, "operations")+"(id,target_key,pek,phase,definition,reads_left) VALUES($1,$2,$3,'CLAIMED',$4,$5)", op, target, d.PEK, d.Definition, int(p.a.Profile().QueryBudget)); e != nil {
			return ErrConflict
		}
		for _, kind := range []string{"STOP", "SOURCE_OBSERVED", "FORMAL_RESULT"} {
			if _, e := tx.ExecContext(ctx, "INSERT INTO "+table(p, "safety_slots")+" VALUES($1,$2,NULL)", op, kind); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return Operation{}, e
	}
	return Operation{p, op}, nil
}
func (s *Store) valid(o Operation) bool { return s != nil && s.p != nil && o.p == s.p && o.id != "" }

// H2 commits immutable G/wire/permit and risk debit in the same PostgreSQL transaction.
func (s *Store) H2(ctx context.Context, o Operation, expected Head) (Original, error) {
	if !s.valid(o) {
		return Original{}, c.ErrBinding
	}
	p := s.p
	var out Original
	e := s.transaction(ctx, &expected, true, true, func(tx *sql.Tx, h Head) error {
		var phase string
		var stopped bool
		if e := tx.QueryRowContext(ctx, "SELECT phase,EXISTS(SELECT 1 FROM "+table(p, "stops")+" WHERE op=$1) FROM "+table(p, "operations")+" WHERE id=$1", o.id).Scan(&phase, &stopped); e != nil {
			return e
		}
		if phase != "CLAIMED" || stopped {
			return ErrStopped
		}
		lo, hi, e := p.a.Interval()
		if e != nil || lo < 0 {
			return c.ErrTime
		}
		profile := p.a.Profile()
		until := profile.UntilMS
		if hi <= math.MaxInt64-60000 && hi+60000 < until {
			until = hi + 60000
		}
		b := c.NewIntent(profile.Binding, h, o.id, uint64(lo), uint64(until))
		raw, e := wire.Encode(wire.Frame{Version: 1, ContractRoot: wire.ContractRoot(), Kind: wire.Outbox, MessageID: o.id, Binding: b, EventTick: uint64(lo), Fence: 1})
		if e != nil {
			return e
		}
		sig := ed25519.Sign(p.permit, raw)
		if _, e = tx.ExecContext(ctx, "INSERT INTO "+table(p, "outboxes")+" VALUES($1,$2,$3,$4)", o.id, b.G[:], raw, sig); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE "+table(p, "operations")+" SET phase='PERMITTED' WHERE id=$1", o.id); e != nil {
			return e
		}
		out = Original{Operation: o.id, G: append([]byte(nil), b.G[:]...), Wire: raw, Permit: sig, Phase: "PERMITTED"}
		return nil
	})
	if e != nil {
		return Original{}, e
	}
	return out, nil
}

// H3 is persistent once; loss of its response never creates another dispatch.
func (s *Store) H3(ctx context.Context, o Operation) (Original, error) {
	if !s.valid(o) {
		return Original{}, c.ErrBinding
	}
	p := s.p
	e := s.transaction(ctx, nil, true, false, func(tx *sql.Tx, h Head) error {
		r, e := tx.ExecContext(ctx, "UPDATE "+table(p, "operations")+" SET dispatch_claimed=true,phase='DISPATCHED' WHERE id=$1 AND phase='PERMITTED' AND NOT dispatch_claimed AND NOT EXISTS(SELECT 1 FROM "+table(p, "stops")+" WHERE op=$1)", o.id)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e != nil || n != 1 {
			return c.ErrReplay
		}
		return nil
	})
	if e != nil {
		return Original{}, e
	}
	r, e := s.Original(ctx, o.id)
	if e != nil {
		return Original{}, fmt.Errorf("%w: dispatch committed but reply unavailable", ErrUnknown)
	}
	return r, nil
}
func (s *Store) Stop(ctx context.Context, o Operation, reason string) error {
	if !s.valid(o) || reason == "" || len(reason) > 256 {
		return c.ErrBinding
	}
	p := s.p
	return s.transaction(ctx, nil, false, false, func(tx *sql.Tx, h Head) error {
		r, e := tx.ExecContext(ctx, "INSERT INTO "+table(p, "stops")+" VALUES($1,$2) ON CONFLICT DO NOTHING", o.id, reason)
		if e != nil {
			return e
		}
		n, _ := r.RowsAffected()
		if n == 0 {
			return c.ErrReplay
		}
		_, e = tx.ExecContext(ctx, "UPDATE "+table(p, "safety_slots")+" SET payload=$2 WHERE op=$1 AND kind='STOP' AND payload IS NULL", o.id, []byte(reason))
		return e
	})
}
func (s *Store) Original(ctx context.Context, op string) (Original, error) {
	if s == nil || s.p == nil || s.p.a.Check(false) != nil {
		return Original{}, c.ErrClosed
	}
	p := s.p
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, e := p.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if e != nil {
		return Original{}, e
	}
	defer tx.Rollback()
	h, _, _, e := scanHead(tx.QueryRowContext(ctx, headSQL(p)+" FOR UPDATE"))
	if e != nil || h.Version == math.MaxUint64 {
		return Original{}, ErrConflict
	}
	var hash string
	if e = tx.QueryRowContext(ctx, "SELECT profile_hash FROM "+table(p, "meta")+" WHERE singleton").Scan(&hash); e != nil || hash != c.SHA(c.Canonical(p.a.Profile())) {
		return Original{}, c.ErrBinding
	}
	var r Original
	var target, pek string
	var def []byte
	r.Operation = op
	e = tx.QueryRowContext(ctx, "SELECT o.phase,o.dispatch_claimed,EXISTS(SELECT 1 FROM "+table(p, "stops")+" WHERE op=o.id),b.g,b.wire,b.permit,o.target_key,o.pek,o.definition FROM "+table(p, "operations")+" o JOIN "+table(p, "outboxes")+" b ON b.op=o.id WHERE o.id=$1", op).Scan(&r.Phase, &r.Claimed, &r.Stopped, &r.G, &r.Wire, &r.Permit, &target, &pek, &def)
	if e != nil {
		return r, e
	}
	binding := p.a.Profile().Binding
	if target != string(c.Canonical([]string{binding.Tenant, binding.Device})) || pek != binding.PEK || !bytes.Equal(def, binding.Definition) {
		return Original{}, c.ErrBinding
	}
	count, e := tx.ExecContext(ctx, "UPDATE "+table(p, "operations")+" SET reads_left=reads_left-1 WHERE id=$1 AND reads_left>0", op)
	if e != nil {
		return Original{}, e
	}
	n, _ := count.RowsAffected()
	if n != 1 {
		return Original{}, c.ErrClosed
	}
	e = tx.QueryRowContext(ctx, "SELECT original FROM "+table(p, "results")+" WHERE op=$1", op).Scan(&r.Result)
	if e != nil && e != sql.ErrNoRows {
		return Original{}, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE "+table(p, "meta")+" SET version=$1 WHERE singleton", u(h.Version+1)); e != nil {
		return Original{}, e
	}
	if e = tx.Commit(); e != nil {
		p.disabled = true
		return Original{}, ErrUnknown
	}
	if p.a.Check(false) != nil {
		return Original{}, c.ErrRevoked
	}
	return r, nil
}

// settle is deliberately private; only the live actual-join runner may call it.
func (s *Store) settle(ctx context.Context, o Operation, proof joinedProof) error {
	if !s.valid(o) || !proof.valid {
		return c.ErrBinding
	}
	p := s.p
	return s.transaction(ctx, nil, false, false, func(tx *sql.Tx, h Head) error {
		if _, e := tx.ExecContext(ctx, "INSERT INTO "+table(p, "results")+" VALUES($1,$2)", o.id, proof.raw); e != nil {
			return c.ErrReplay
		}
		_, e := tx.ExecContext(ctx, "UPDATE "+table(p, "safety_slots")+" SET payload=$2 WHERE op=$1 AND kind='FORMAL_RESULT' AND payload IS NULL", o.id, proof.raw)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "UPDATE "+table(p, "operations")+" SET phase='SETTLED' WHERE id=$1", o.id)
		return e
	})
}

type joinedProof struct {
	valid bool
	raw   []byte
}
