package releasereview

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"time"

	"github.com/lib/pq"
)

//go:embed schema.sql
var schema string

type Store struct{ db *sql.DB }

func New(db *sql.DB) *Store { return &Store{db} }

func (s *Store) Migrate(ctx context.Context) error {
	var safe bool
	err := s.db.QueryRowContext(ctx, `SELECT current_database()='deviceops_e2e'
		AND current_user='deviceops_lab_app' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
		AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("private release review authority required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(572152367)`); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	return tx.Commit()
}

type Query = contract.Query

type Index struct {
	Catalog []CatalogEntry `json:"catalog"`
	Plans   []Reference    `json:"plans"`
}

// Read holds scope row and session locks until the response is handed to the
// transport. Writers of withdrawals or floor take the scope row exclusively.
func (s *Store) Read(ctx context.Context, q Query, respond func(any, time.Time) error) error {
	if !ValidSHA(q.Credential) || (q.Kind != "index" && !q.Reference.Valid()) {
		return ErrHidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id, role, mode string
	var until, now time.Time
	err = tx.QueryRowContext(ctx, `SELECT u.id,u.role,u.scope_mode,t.expires_at,clock_timestamp()
		FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.credential_version=1 AND t.share_scope IS NULL
		AND t.expires_at>clock_timestamp() AND u.principal_kind='human'
		AND u.role IN ('viewer','operator','admin') FOR SHARE OF t,u`, q.Credential).Scan(&id, &role, &mode, &until, &now)
	if err != nil {
		return hiddenIfMissing(err)
	}
	originalAllowed := role == "operator" || role == "admin"
	if q.Original && !originalAllowed {
		return ErrHidden
	}
	scopes, err := visibleScopes(ctx, tx, id, mode)
	if err != nil {
		return err
	}
	if len(scopes) == 0 {
		return ErrHidden
	}
	deadline := until
	var response any
	switch q.Kind {
	case "index":
		index := Index{Catalog: []CatalogEntry{}, Plans: []Reference{}}
		for _, scope := range scopes {
			entries, err := catalogFor(ctx, tx, scope, now, originalAllowed)
			if err != nil {
				return err
			}
			for _, e := range entries {
				index.Catalog = append(index.Catalog, e)
				deadline = earliest(deadline, e.ExpiresAt)
			}
			refs, err := planRefs(ctx, tx, scope, id, mode, entries)
			if err != nil {
				return err
			}
			index.Plans = append(index.Plans, refs...)
		}
		response = index
	case "catalog", "plan":
		for _, scope := range scopes {
			value, expires, err := readObject(ctx, tx, q, scope, now, id, mode, originalAllowed)
			if errors.Is(err, ErrHidden) {
				continue
			}
			if err != nil {
				return err
			}
			response = value
			deadline = earliest(deadline, expires)
			break
		}
	default:
		return ErrHidden
	}
	if response == nil {
		return ErrHidden
	}
	return respond(response, deadline)
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func hiddenIfMissing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrHidden
	}
	return err
}

type authority struct {
	root
	ID       string
	Floor    int64
	FloorSHA string
}

const scopeColumns = `id,environment,tenant,track,profile,key_id,publisher,edge,observer,
	valid_from,valid_until,label_key,label_value,floor,floor_sha`

func (a *authority) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&a.ID, &a.Scope.Environment, &a.Scope.Tenant, &a.Scope.Track, &a.Scope.Profile, &a.KeyID,
		&a.Public, &a.Edge, &a.Observer, &a.NotBefore, &a.ExpiresAt, &a.LabelKey, &a.LabelValue, &a.Floor, &a.FloorSHA)
}

func visibleScopes(ctx context.Context, tx *sql.Tx, subject, mode string) ([]authority, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+scopeColumns+` FROM release_review.scopes s
		WHERE $2='global' OR EXISTS(SELECT FROM iam.user_label_grants g
			WHERE g.user_id=$1 AND g.key=s.label_key AND (g.value='' OR g.value=s.label_value))
		ORDER BY id LIMIT 9 FOR SHARE`, subject, mode)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var scopes []authority
	for rows.Next() {
		var s authority
		if err = s.scan(rows); err != nil {
			return nil, err
		}
		scopes = append(scopes, s)
	}
	if len(scopes) > 8 {
		return nil, errors.New("release review scope limit exceeded")
	}
	return scopes, rows.Err()
}

func revoked(ctx context.Context, tx *sql.Tx, s authority, kind, sha string) (bool, error) {
	var hidden bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM release_review.withdrawals
		WHERE scope_id=$1 AND ((kind=$2 AND ref=$3) OR (kind='key' AND ref=$4)))`,
		s.ID, kind, sha, s.KeyID).Scan(&hidden)
	return hidden, err
}

func allowedAtFloor(o original, scope authority) bool {
	return o.Sequence > scope.Floor || o.Sequence == scope.Floor && scope.FloorSHA == o.SHA
}

func catalogEntry(ctx context.Context, tx *sql.Tx, s authority, now time.Time, o original, canOriginal bool) (CatalogEntry, error) {
	if !allowedAtFloor(o, s) {
		return CatalogEntry{}, ErrHidden
	}
	entry, err := verifyManifest(o, s.root, now)
	if err != nil {
		return CatalogEntry{}, err
	}
	hidden, err := revoked(ctx, tx, s, "manifest", o.SHA)
	if err != nil {
		return CatalogEntry{}, err
	}
	if hidden {
		return CatalogEntry{}, ErrHidden
	}
	entry.Floor = s.Floor
	entry.CanReadOriginal = canOriginal
	entry.State = "VERIFIED_CANDIDATE"
	if o.Sequence == s.Floor {
		entry.State = "AT_FLOOR"
	}
	return entry, nil
}

func scanOriginal(scanner interface{ Scan(...any) error }) (original, error) {
	var v original
	err := scanner.Scan(&v.ID, &v.Revision, &v.SHA, &v.Sequence, &v.Raw, &v.Signature)
	return v, hiddenIfMissing(err)
}

func catalogFor(ctx context.Context, tx *sql.Tx, s authority, now time.Time, canOriginal bool) ([]CatalogEntry, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,revision,sha,sequence,original,signature FROM release_review.catalog c
		WHERE scope_id=$1 AND sequence>=$2 AND NOT EXISTS(
			SELECT FROM release_review.catalog n WHERE n.scope_id=c.scope_id AND n.id=c.id AND n.revision>c.revision) ORDER BY sequence DESC,id,revision DESC LIMIT 33`, s.ID, s.Floor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var candidates []original
	for rows.Next() {
		o, err := scanOriginal(rows)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(candidates) > 32 {
		return nil, errors.New("release review catalog limit exceeded")
	}
	var entries []CatalogEntry
	for _, o := range candidates {
		e, err := catalogEntry(ctx, tx, s, now, o, canOriginal)
		if errors.Is(err, ErrHidden) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func scanPlan(scanner interface{ Scan(...any) error }) (original, []byte, error) {
	var o original
	var ledger []byte
	err := scanner.Scan(&o.ID, &o.Revision, &o.SHA, &o.Raw, &o.Signature, &ledger)
	return o, ledger, hiddenIfMissing(err)
}

func planRefs(ctx context.Context, tx *sql.Tx, s authority, subject, mode string, entries []CatalogEntry) ([]Reference, error) {
	if len(entries) < 2 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,revision,sha,original,envelope,'[]'::jsonb FROM release_review.plans p
		WHERE scope_id=$1 AND NOT EXISTS(SELECT FROM release_review.plans n WHERE n.scope_id=p.scope_id AND n.id=p.id AND n.revision>p.revision)
		ORDER BY id LIMIT 17`, s.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var plans []original
	for rows.Next() {
		o, _, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		plans = append(plans, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(plans) > 16 {
		return nil, errors.New("release review plan limit exceeded")
	}
	var refs []Reference
	for _, o := range plans {
		p, err := planGate(ctx, tx, s, o, subject, mode, entries)
		if errors.Is(err, ErrHidden) {
			continue
		}
		if err != nil {
			return nil, err
		}
		refs = append(refs, Reference{p.ID, p.Revision, o.SHA})
	}
	return refs, nil
}

func planGate(ctx context.Context, tx *sql.Tx, s authority, o original, subject, mode string, entries []CatalogEntry) (batchPlan, error) {
	p, err := readPlan(o, s.root)
	if err != nil {
		return p, err
	}
	forward, back := lockedPair(p, entries)
	if forward.SHA == "" || back.SHA == "" || forward.Sequence != s.Floor || back.Sequence <= s.Floor {
		return p, ErrHidden
	}
	hidden, err := revoked(ctx, tx, s, "plan", o.SHA)
	if err != nil {
		return p, err
	}
	if hidden {
		return p, ErrHidden
	}
	if mode == "global" {
		return p, nil
	}
	var targets []string
	for _, b := range p.Batches {
		for _, t := range b.Targets {
			targets = append(targets, t.ID)
		}
	}
	var count int
	err = tx.QueryRowContext(ctx, `SELECT count(DISTINCT l.device_id) FROM fleet.device_labels l
		WHERE l.device_id=ANY($2) AND l.key=$3 AND l.value=$4 AND EXISTS(
		SELECT FROM iam.user_label_grants g WHERE g.user_id=$1 AND g.key=l.key AND (g.value='' OR g.value=l.value))`,
		subject, pq.Array(targets), s.LabelKey, s.LabelValue).Scan(&count)
	if err != nil {
		return p, err
	}
	if count != len(targets) {
		return p, ErrHidden
	}
	return p, nil
}

func lockedPair(p batchPlan, entries []CatalogEntry) (forward, back CatalogEntry) {
	for _, e := range entries {
		if e.SHA == p.Release && e.Role == "forward" {
			forward = e
		}
		if e.SHA == p.Rollback && e.Role == "rollback" {
			back = e
		}
	}
	return
}

func lookupCatalog(ctx context.Context, tx *sql.Tx, scope string, ref Reference) (original, error) {
	return scanOriginal(tx.QueryRowContext(ctx, `SELECT id,revision,sha,sequence,original,signature FROM release_review.catalog c
		WHERE scope_id=$1 AND id=$2 AND revision=$3 AND sha=$4 AND NOT EXISTS(
			SELECT FROM release_review.catalog n WHERE n.scope_id=c.scope_id AND n.id=c.id AND n.revision>c.revision)`,
		scope, ref.ID, ref.Revision, ref.SHA))
}

func readObject(ctx context.Context, tx *sql.Tx, q Query, s authority, now time.Time, subject, mode string, canOriginal bool) (any, time.Time, error) {
	if q.Kind == "catalog" {
		o, err := lookupCatalog(ctx, tx, s.ID, q.Reference)
		if err != nil {
			return nil, time.Time{}, err
		}
		e, err := catalogEntry(ctx, tx, s, now, o, canOriginal)
		if err != nil {
			return nil, time.Time{}, err
		}
		if q.Original {
			return o.Raw, e.ExpiresAt, nil
		}
		return e, e.ExpiresAt, nil
	}
	o, ledger, err := scanPlan(tx.QueryRowContext(ctx, `SELECT id,revision,sha,original,envelope,operations FROM release_review.plans p
		WHERE scope_id=$1 AND id=$2 AND revision=$3 AND sha=$4
		AND NOT EXISTS(SELECT FROM release_review.plans n WHERE n.scope_id=p.scope_id AND n.id=p.id AND n.revision>p.revision)`, s.ID, q.ID, q.Revision, q.SHA))
	if err != nil {
		return nil, time.Time{}, err
	}
	entries, err := catalogFor(ctx, tx, s, now, canOriginal)
	if err != nil {
		return nil, time.Time{}, err
	}
	p, err := planGate(ctx, tx, s, o, subject, mode, entries)
	if err != nil {
		return nil, time.Time{}, err
	}
	forward, back := lockedPair(p, entries)
	expires := earliest(forward.ExpiresAt, back.ExpiresAt)
	if q.Original {
		return o.Raw, expires, nil
	}
	var ops []operation
	if len(ledger) > 524288 || json.Unmarshal(ledger, &ops) != nil || len(ops) > 256 {
		return nil, time.Time{}, ErrHidden
	}
	batches := project(p, o.SHA, ops, s.root, now)
	state := "VERIFIED"
	for _, b := range batches {
		if b.State == "HOLD" {
			state = "HOLD"
			break
		}
		if b.State != "VERIFIED" {
			state = "PENDING"
		}
	}
	return PlanView{Reference: o.Reference, Scope: s.Scope, Catalog: forward, Rollback: back, Batches: batches,
		State: state, CanReadOriginal: canOriginal, SingleTarget: planSingleTarget(p)}, expires, nil
}

// AdvanceFloor is for the private authority, not the HTTP process' routes.
// A same-sequence write is idempotent only for the same original.
func (s *Store) AdvanceFloor(ctx context.Context, scope string, ref Reference) error {
	if !ref.Valid() {
		return ErrHidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var a authority
	if err = a.scan(tx.QueryRowContext(ctx, `SELECT `+scopeColumns+` FROM release_review.scopes WHERE id=$1 FOR UPDATE`, scope)); err != nil {
		return hiddenIfMissing(err)
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	o, err := lookupCatalog(ctx, tx, scope, ref)
	if err != nil {
		return err
	}
	if _, err = catalogEntry(ctx, tx, a, now, o, false); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE release_review.scopes SET floor=$2,floor_sha=$3 WHERE id=$1`, scope, o.Sequence, o.SHA); err != nil {
		return err
	}
	return tx.Commit()
}

// Withdraw records an irreversible tombstone and waits for in-flight readers.
func (s *Store) Withdraw(ctx context.Context, scope, kind, ref string) error {
	if !((kind == "manifest" || kind == "plan") && ValidSHA(ref) || kind == "key" && ValidID(ref)) {
		return ErrHidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id string
	if err = tx.QueryRowContext(ctx, `SELECT id FROM release_review.scopes WHERE id=$1 FOR UPDATE`, scope).Scan(&id); err != nil {
		return hiddenIfMissing(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO release_review.withdrawals(scope_id,kind,ref) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, scope, kind, ref); err != nil {
		return err
	}
	return tx.Commit()
}
