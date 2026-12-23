// Package scopedcases stores and projects case advice for the private recovery lab.
package scopedcases

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/scopedcases"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed schema.sql
var schema string

var (
	ErrDenied   = contract.ErrDenied
	ErrMissing  = contract.ErrMissing
	ErrVersion  = contract.ErrVersion
	ErrInvalid  = contract.ErrInvalid
	ErrRevision = contract.ErrRevision
)

const (
	Browser = contract.Browser
	Service = contract.Service
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var termList = regexp.MustCompile(`^[a-z0-9]+( [a-z0-9]+){0,11}$`)
var sha256hex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var osPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)
var hintPattern = regexp.MustCompile(`^(INSPECT|CHECK_[A-Z_]{1,30})$`)

type Store struct{ db *sql.DB }

func New(db *sql.DB) *Store { return &Store{db: db} }

func (s *Store) Migrate(ctx context.Context) error {
	var safe bool
	err := s.db.QueryRowContext(ctx, `SELECT current_database()='deviceops_e2e' AND current_user='deviceops_lab_app'
        AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
        AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil {
		return err
	}
	if !safe {
		return ErrDenied
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(572152366)"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	return tx.Commit()
}

type Source struct {
	Namespace, ID, SHA string
	Expires            time.Time
}

type Draft struct {
	Namespace, ID, LabelKey, LabelValue                                       string
	Revision                                                                  int64
	Profile, OSMin, OSMax, Capability                                         string
	RuntimeMin, RuntimeMax                                                    int
	Terms, Title, Evidence, Basis, Limitation, Counterexample, Expected, Hint string
	SourceID, SourceSHA                                                       string
	Expires                                                                   time.Time
}

type Target struct {
	ID, Namespace, LabelKey, LabelValue, Profile, OS, Capability string
}

func osNumber(raw string) (int64, bool) {
	if !osPattern.MatchString(raw) {
		return 0, false
	}
	var n int64
	for _, part := range strings.Split(raw, ".") {
		x, _ := strconv.ParseInt(part, 10, 64)
		n = n*1000 + x
	}
	return n, true
}

func safeText(s string, max int) bool {
	if s == "" || len([]rune(s)) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return false
		}
	}
	return true
}

func (d Draft) valid() (int64, int64, bool) {
	lo, a := osNumber(d.OSMin)
	hi, b := osNumber(d.OSMax)
	valid := a && b && lo <= hi && d.Revision > 0 && d.RuntimeMin > 0 && d.RuntimeMin <= d.RuntimeMax &&
		identifier.MatchString(d.Namespace) && identifier.MatchString(d.ID) && identifier.MatchString(d.LabelKey) &&
		identifier.MatchString(d.LabelValue) && identifier.MatchString(d.Profile) &&
		(d.Capability == "" || identifier.MatchString(d.Capability)) && termList.MatchString(d.Terms) && len(d.Terms) <= 160 &&
		identifier.MatchString(d.SourceID) && sha256hex.MatchString(d.SourceSHA) && hintPattern.MatchString(d.Hint) &&
		(d.Evidence == "isolated-loop" || d.Evidence == "fixture") && safeText(d.Title, 70) && safeText(d.Basis, 110) &&
		safeText(d.Limitation, 110) && safeText(d.Counterexample, 110) && safeText(d.Expected, 90) && !d.Expires.IsZero()
	return lo, hi, valid
}

func (s *Store) edit(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT revision FROM recovery_cases.gate WHERE singleton FOR UPDATE"); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE recovery_cases.gate SET revision=revision+1 WHERE singleton"); err != nil {
		return err
	}
	return tx.Commit()
}

// Grant and BindTarget are called only by the private lab catalog operator.
func (s *Store) Grant(ctx context.Context, subject, namespace, purpose string, enabled bool) error {
	if !identifier.MatchString(subject) || !identifier.MatchString(namespace) {
		return ErrInvalid
	}
	switch purpose {
	case Browser, Service, "publish", "review", "withdraw":
	default:
		return ErrInvalid
	}
	return s.edit(ctx, func(tx *sql.Tx) error {
		if enabled {
			_, err := tx.ExecContext(ctx, "INSERT INTO recovery_cases.access VALUES($1,$2,$3) ON CONFLICT DO NOTHING", subject, namespace, purpose)
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM recovery_cases.access WHERE subject=$1 AND namespace=$2 AND purpose=$3", subject, namespace, purpose)
		return err
	})
}

func (s *Store) BindTarget(ctx context.Context, t Target) error {
	_, validOS := osNumber(t.OS)
	if !validOS || !identifier.MatchString(t.Namespace) || !identifier.MatchString(t.LabelKey) ||
		!identifier.MatchString(t.LabelValue) || t.Profile != "macos-arm64" || !identifier.MatchString(t.Capability) {
		return ErrInvalid
	}
	return s.edit(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO recovery_cases.targets
			SELECT e.device_id,$2,$3,$4,$5,$6,$7,encode(sha256(convert_to(e.device_token,'UTF8')),'hex')
			FROM fleet.device_enrollments e JOIN public.s4_profile p ON p.singleton AND p.enrollment=e.device_id AND p.profile='lab-demo-recovery'
			JOIN fleet.device_labels l ON l.device_id=e.device_id AND l.key=$3 AND l.value=$4
			WHERE e.device_id=$1 AND e.status='active' AND e.platform='mac' AND nullif(e.device_token,'') IS NOT NULL
			ON CONFLICT(target) DO UPDATE SET namespace=excluded.namespace,label_key=excluded.label_key,
				label_value=excluded.label_value,profile=excluded.profile,os=excluded.os,capability=excluded.capability,enrollment_sha=excluded.enrollment_sha`,
			t.ID, t.Namespace, t.LabelKey, t.LabelValue, t.Profile, t.OS, t.Capability)
		return changed(result, err, ErrDenied)
	})
}

func (s *Store) PutSource(ctx context.Context, source Source) error {
	if !identifier.MatchString(source.Namespace) || !identifier.MatchString(source.ID) ||
		!sha256hex.MatchString(source.SHA) || !source.Expires.After(time.Now()) {
		return ErrInvalid
	}
	return s.edit(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO recovery_cases.sources(namespace,id,sha,expires_at) VALUES($1,$2,$3,$4)
			ON CONFLICT DO NOTHING`, source.Namespace, source.ID, source.SHA, source.Expires)
		return err
	})
}

func (s *Store) RetireSource(ctx context.Context, source Source, actor string) error {
	return s.edit(ctx, func(tx *sql.Tx) error {
		if err := checkEditor(ctx, tx, actor, source.Namespace, "withdraw"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE recovery_cases.sources SET retired=true WHERE namespace=$1 AND id=$2 AND sha=$3", source.Namespace, source.ID, source.SHA)
		return err
	})
}

func checkEditor(ctx context.Context, tx *sql.Tx, subject, namespace, purpose string) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM recovery_cases.access a JOIN iam.users u ON u.id=a.subject
		WHERE a.subject=$1 AND a.namespace=$2 AND a.purpose=$3 AND u.principal_kind='human' AND u.role IN ('operator','admin'))`, subject, namespace, purpose).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

func changed(result sql.Result, err error, missing error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return missing
	}
	return nil
}

func (s *Store) Publish(ctx context.Context, d Draft, publisher, reviewer string) error {
	lo, hi, ok := d.valid()
	if !ok || publisher == reviewer {
		return ErrInvalid
	}
	return s.edit(ctx, func(tx *sql.Tx) error {
		if err := checkEditor(ctx, tx, publisher, d.Namespace, "publish"); err != nil {
			return err
		}
		if err := checkEditor(ctx, tx, reviewer, d.Namespace, "review"); err != nil {
			return err
		}
		var current int64
		err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT revision FROM recovery_cases.heads WHERE namespace=$1 AND id=$2),0)`, d.Namespace, d.ID).Scan(&current)
		if err != nil {
			return err
		}
		if d.Revision != current+1 {
			return ErrRevision
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO recovery_cases.items(namespace,id,revision,label_key,label_value,profile,os_min,os_max,version_text,
			runtime_min,runtime_max,capability,terms,title,evidence,basis,limitation,counterexample,expected,hint,source_id,source_sha,expires_at,publisher,reviewer)
			SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25
			FROM recovery_cases.sources WHERE namespace=$1 AND id=$21 AND sha=$22 AND NOT retired AND expires_at>clock_timestamp()
				AND $23::timestamptz>clock_timestamp()`,
			d.Namespace, d.ID, d.Revision, d.LabelKey, d.LabelValue, d.Profile, lo, hi, fmt.Sprintf("%s–%s", d.OSMin, d.OSMax),
			d.RuntimeMin, d.RuntimeMax, d.Capability, d.Terms, d.Title, d.Evidence, d.Basis, d.Limitation, d.Counterexample, d.Expected, d.Hint,
			d.SourceID, d.SourceSHA, d.Expires, publisher, reviewer)
		if err = changed(result, err, ErrInvalid); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_cases.heads VALUES($1,$2,$3,false)
			ON CONFLICT(namespace,id) DO UPDATE SET revision=excluded.revision,withdrawn=false`, d.Namespace, d.ID, d.Revision)
		return err
	})
}

func (s *Store) Withdraw(ctx context.Context, namespace, id string, revision int64, actor string) error {
	return s.edit(ctx, func(tx *sql.Tx) error {
		if err := checkEditor(ctx, tx, actor, namespace, "withdraw"); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_cases.heads SET withdrawn=true WHERE namespace=$1 AND id=$2 AND revision=$3`, namespace, id, revision)
		if err = changed(result, err, ErrRevision); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_cases.tombstones(namespace,id,revision,mutation_revision,actor)
			SELECT $1,$2,$3,revision+1,$4 FROM recovery_cases.gate WHERE singleton ON CONFLICT DO NOTHING`, namespace, id, revision, actor)
		return err
	})
}

// EditorSession resolves a non-share human login for the private operator
// command. The command holds the Scope lock until its edit finishes.
func (s *Store) EditorSession(ctx context.Context, credential string) (string, time.Time, error) {
	var id string
	var expiry time.Time
	if !sha256hex.MatchString(credential) {
		return id, expiry, ErrDenied
	}
	err := s.db.QueryRowContext(ctx, `SELECT u.id,t.expires_at FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
        WHERE t.token_hash=$1 AND t.share_scope IS NULL AND t.credential_version=1 AND t.expires_at>clock_timestamp()
        AND u.principal_kind='human' AND u.role IN ('operator','admin')`, credential).Scan(&id, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, ErrDenied
	}
	return id, expiry, err
}
