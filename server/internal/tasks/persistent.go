package tasks

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
)

//go:embed persistent.sql
var persistenceSchema string

const persistentProfile = "worker-local-proof"

var (
	ErrBackpressure = errors.New("worker backpressure")
	ErrAuthority    = errors.New("private worker authority unavailable")
)

type authorityWitness struct {
	Epoch      string    `json:"epoch"`
	OID        int64     `json:"oid"`
	Boot       time.Time `json:"boot"`
	QueueLimit int       `json:"queueLimit"`
}

type persistence struct {
	witness authorityWitness
	control *sql.DB
}

const privateDatabase = `SELECT oid::bigint,pg_postmaster_start_time() FROM pg_database
	WHERE datname=current_database() AND inet_server_addr() IS NULL
	AND current_setting('listen_addresses')='' AND current_setting('fsync')='on'
	AND current_setting('synchronous_commit')='on'`

// OpenPersistent opens the isolated synthetic task profile. Genesis is an
// explicit new-lab operation. A snapshot cannot supply its own writer witness.
func OpenPersistent(ctx context.Context, root string, initialize bool, queueLimit int) (*Store, error) {
	if queueLimit < 1 || queueLimit > 100000 {
		return nil, ErrInvalid
	}
	db, err := labrecovery.Open(ctx, root)
	if err != nil {
		return nil, err
	}
	control, err := labrecovery.Open(ctx, root)
	if err != nil {
		db.Close()
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			db.Close()
			control.Close()
		}
	}()
	db.SetMaxOpenConns(12)
	control.SetMaxOpenConns(4)
	s, err := NewStore(db, Limits{Global: 64, Tenant: 32, OfflineMS: 60000})
	if err != nil {
		return nil, err
	}
	s.profile = persistentProfile
	path := filepath.Join(root, "worker-authority.json")
	var expected authorityWitness
	if initialize {
		expected, err = genesis(ctx, s, path, queueLimit)
	} else {
		expected, err = readWriterWitness(path)
	}
	if err != nil || expected.QueueLimit != queueLimit {
		return nil, ErrAuthority
	}
	s.persistence = &persistence{witness: expected, control: control}
	if err = s.write(ctx, func(*sql.Tx, int64) error { return nil }); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func genesis(ctx context.Context, s *Store, path string, limit int) (authorityWitness, error) {
	var w authorityWitness
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return w, ErrAuthority
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return w, err
	}
	w.Epoch, w.QueueLimit = hex.EncodeToString(id[:]), limit
	err := s.write(ctx, func(tx *sql.Tx, _ int64) error {
		var fresh bool
		if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_class c
			JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
			AND (left(c.relname,3)='s4_' OR left(c.relname,5)='p104_'))`).Scan(&fresh); err != nil || !fresh {
			return ErrAuthority
		}
		if err := tx.QueryRowContext(ctx, privateDatabase).Scan(&w.OID, &w.Boot); err != nil {
			return ErrAuthority
		}
		if _, err := tx.ExecContext(ctx, schema+persistenceSchema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO s4_profile VALUES(true,$1,'')`, persistentProfile); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO p104_authority(singleton,epoch,database_oid,boot,queue_limit)
			VALUES(true,$1,$2,$3,$4)`, w.Epoch, w.OID, w.Boot, w.QueueLimit)
		return err
	})
	if err != nil {
		return w, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return w, err
	}
	defer f.Close()
	if err = json.NewEncoder(f).Encode(w); err != nil {
		return w, err
	}
	if err = f.Sync(); err != nil {
		return w, err
	}
	if err = f.Close(); err != nil {
		return w, err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return w, err
	}
	defer dir.Close()
	return w, dir.Sync()
}

func readWriterWitness(path string) (authorityWitness, error) {
	var w authorityWitness
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return w, ErrAuthority
	}
	f, err := os.Open(path)
	if err != nil {
		return w, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1024))
	d.DisallowUnknownFields()
	if err = d.Decode(&w); err != nil {
		return w, err
	}
	if d.Decode(new(any)) != io.EOF || len(w.Epoch) != 32 || w.OID <= 0 || w.Boot.IsZero() {
		return w, ErrAuthority
	}
	return w, nil
}

func (s *Store) ClosePersistent() error {
	if s.persistence == nil {
		return ErrAuthority
	}
	return errors.Join(s.db.Close(), s.persistence.control.Close())
}

func (s *Store) guardWriter(ctx context.Context, tx *sql.Tx, now int64) error {
	w := s.persistence.witness
	tag, err := tx.ExecContext(ctx, `WITH current_db AS (`+privateDatabase+`)
		UPDATE p104_authority SET last_ms=$5 FROM current_db d
		WHERE singleton AND epoch=$1 AND database_oid=$2 AND boot=$3 AND queue_limit=$4
		AND d.oid=database_oid AND d.pg_postmaster_start_time=boot AND last_ms<=$5`, w.Epoch, w.OID, w.Boot, w.QueueLimit, now)
	if err != nil {
		return errors.Join(ErrAuthority, err)
	}
	if n, err := tag.RowsAffected(); err != nil || n != 1 {
		return ErrAuthority
	}
	return nil
}

func (s *Store) controlWrite(ctx context.Context, fn func(*sql.Tx, int64) error) error {
	if s.persistence == nil {
		return s.write(ctx, fn)
	}
	return s.writePool(ctx, s.persistence.control, fn)
}

func (s *Store) persistentStopped(ctx context.Context, tx *sql.Tx, tenant string) error {
	if s.persistence == nil {
		return nil
	}
	var stopped bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM p104_stop WHERE tenant=$1)`, tenant).Scan(&stopped); err != nil {
		return err
	}
	if stopped {
		return ErrClosed
	}
	return nil
}

func (s *Store) StopPersistent(ctx context.Context, tenant string) (int64, error) {
	if s.persistence == nil || !token.MatchString(tenant) {
		return 0, ErrScope
	}
	var first int64
	err := s.controlWrite(ctx, func(tx *sql.Tx, now int64) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO p104_stop VALUES($1,$2) ON CONFLICT DO NOTHING`, tenant, now); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT first_at FROM p104_stop WHERE tenant=$1`, tenant).Scan(&first)
	})
	return first, err
}
