//go:build rs4dev

package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	owned "github.com/QF1987/device-agent/protectedtransport/internal/ownedproc"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"google.golang.org/protobuf/proto"
	"io"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const engine = "AD5_GO_SQLITE_WITNESS_V1"

func sum(b []byte) []byte { v := sha256.Sum256(b); return v[:] }
func require(b bool, s string) error {
	if !b {
		return errors.New(s)
	}
	return nil
}
func dsn(path string) string {
	p := filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p}
	return u.String() + "?mode=rw&_txlock=immediate"
}
func openDB(path string, fresh bool) (*sql.DB, error) {
	f, e := os.Lstat(path)
	if e != nil || !f.Mode().IsRegular() {
		return nil, errors.New("existing regular witness required")
	}
	d, e := sql.Open("sqlite", dsn(path))
	if e != nil {
		return nil, e
	}
	d.SetMaxOpenConns(1)
	if !fresh {
		var storedEngine, journal string
		if e = d.QueryRow("SELECT engine FROM identity WHERE id=1").Scan(&storedEngine); e != nil || storedEngine != engine {
			d.Close()
			return nil, errors.New("existing native engine mismatch; no migration")
		}
		if e = d.QueryRow("PRAGMA journal_mode").Scan(&journal); e != nil || journal != "wal" {
			d.Close()
			return nil, errors.New("existing journal mode mismatch; no conversion")
		}
	}

	fail := func(err error) (*sql.DB, error) { d.Close(); return nil, err }
	queries := []string{"PRAGMA synchronous=FULL", "PRAGMA fullfsync=ON", "PRAGMA checkpoint_fullfsync=ON", "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=2000"}
	if fresh {
		queries = append([]string{"PRAGMA journal_mode=WAL"}, queries...)
	}
	for _, q := range queries {
		if _, e = d.Exec(q); e != nil {
			return fail(e)
		}
	}
	var journal string
	var syncMode int
	if d.QueryRow("PRAGMA journal_mode").Scan(&journal) != nil || d.QueryRow("PRAGMA synchronous").Scan(&syncMode) != nil || journal != "wal" || syncMode != 2 {
		return fail(errors.New("WAL/FULL required"))
	}
	if e = recordPlatformPragmas(d, path); e != nil {
		return fail(e)
	}
	return d, nil
}

// Provision is only callable in a development-tagged executable. Existing stores
// are never migrated, cleared, re-provisioned or given a fresh activation.
func provision(c *pb.WorkerBootstrap) error {
	if !development || c.ParentPid != int64(os.Getppid()) || len(c.BindingDigest) != 32 || len(c.ActivationToken) != 64 {
		return errors.New("provision grant")
	}
	if e := preparePrivate(c.DatabasePath); e != nil {
		return e
	}
	f, e := os.OpenFile(c.DatabasePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	e = f.Sync()
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	d, e := openDB(c.DatabasePath, true)
	if e != nil {
		return e
	}
	defer d.Close()
	_, e = d.Exec(`BEGIN IMMEDIATE;
 CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK(id=1),engine TEXT NOT NULL,profile BLOB NOT NULL,activation BLOB NOT NULL,consumed INTEGER NOT NULL);
 CREATE TABLE original(id INTEGER PRIMARY KEY CHECK(id=1),g BLOB NOT NULL UNIQUE,wire BLOB NOT NULL,phase TEXT NOT NULL,seq INTEGER NOT NULL,boundary INTEGER NOT NULL,cut INTEGER NOT NULL,sinks INTEGER NOT NULL);
 CREATE TRIGGER immutable_g BEFORE UPDATE OF g,wire ON original BEGIN SELECT RAISE(ABORT,'immutable original');END;
 CREATE TRIGGER immutable_original_delete BEFORE DELETE ON original BEGIN SELECT RAISE(ABORT,'immutable original');END;
 CREATE TRIGGER immutable_identity BEFORE UPDATE OF engine,profile,activation ON identity BEGIN SELECT RAISE(ABORT,'immutable identity');END;
 CREATE TRIGGER one_activation BEFORE UPDATE OF consumed ON identity WHEN OLD.consumed!=0 OR NEW.consumed!=1 BEGIN SELECT RAISE(ABORT,'one-use activation');END;
 CREATE TRIGGER immutable_identity_delete BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT,'immutable identity');END;
 CREATE TABLE receipts(g BLOB PRIMARY KEY REFERENCES original(g),receipt BLOB NOT NULL);
 CREATE TRIGGER immutable_receipt_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'immutable receipt');END;
 CREATE TRIGGER immutable_receipt_delete BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT,'immutable receipt');END;
 COMMIT;`)
	if e != nil {
		return e
	}
	_, e = d.Exec("INSERT INTO identity VALUES(1,?,?,?,0)", engine, c.BindingDigest, sum([]byte(c.ActivationToken)))
	if e != nil {
		return e
	}
	return syncPrivateParent(c.DatabasePath)
}

type app struct {
	in, out  *os.File
	group    *owned.Group
	waitOnce sync.Once
	waitErr  error
}

func (a *app) wait() error { a.waitOnce.Do(func() { a.waitErr = a.group.Wait() }); return a.waitErr }
func (a *app) closeInput() {
	if a != nil && a.in != nil {
		a.in.Close()
	}
}

type worker struct {
	seen                                                                [1025]bool
	mu                                                                  sync.Mutex
	cv                                                                  *sync.Cond
	db                                                                  *sql.DB
	cfg                                                                 *pb.WorkerBootstrap
	disabled, inbox, prepared, entered, canceled, cut, observed, sealed bool
	holdPrepare, holdAfter, holdHelper                                  bool
	g, raw                                                              []byte
	seq, boundary, cutSeq, sinks                                        uint64
	member                                                              [3]chan struct{}
	done                                                                [3]bool
	created                                                             bool
	sourceEnded, appReady                                               chan struct{}
	app                                                                 *app
}

func newWorker(c *pb.WorkerBootstrap) (*worker, error) {
	if c.ParentPid != int64(os.Getppid()) || len(c.Nonce) != 64 || len(c.BindingDigest) != 32 || c.DatabasePath == "" {
		return nil, errors.New("bootstrap binding")
	}
	if e := checkPrivate(c.DatabasePath); e != nil {
		return nil, e
	}
	d, e := openDB(c.DatabasePath, false)
	if e != nil {
		return nil, e
	}
	w := &worker{db: d, cfg: proto.Clone(c).(*pb.WorkerBootstrap), disabled: true, holdPrepare: c.HoldPrepare, holdAfter: c.HoldAfterBoundary, holdHelper: c.HoldHelper, sourceEnded: make(chan struct{}), appReady: make(chan struct{})}
	w.cv = sync.NewCond(&w.mu)
	for i := range w.member {
		w.member[i] = make(chan struct{})
	}
	var activeTx *sql.Tx
	fail := func(e error) (*worker, error) {
		if activeTx != nil {
			activeTx.Rollback()
		}
		d.Close()
		return nil, e
	}
	tx, e := d.Begin()
	if e != nil {
		return fail(e)
	}
	activeTx = tx
	defer tx.Rollback()
	var kind string
	var profile, activation []byte
	var consumed int
	if e = tx.QueryRow("SELECT engine,profile,activation,consumed FROM identity WHERE id=1").Scan(&kind, &profile, &activation, &consumed); e != nil || kind != engine || !bytes.Equal(profile, c.BindingDigest) {
		return fail(errors.New("native witness identity/schema mismatch"))
	}
	activate := development && consumed == 0 && len(c.ActivationToken) == 64 && bytes.Equal(activation, sum([]byte(c.ActivationToken)))
	if activate {
		q, e := tx.Exec("UPDATE identity SET consumed=1 WHERE id=1 AND consumed=0")
		if e != nil {
			return fail(e)
		}
		n, e := q.RowsAffected()
		if e != nil || n != 1 {
			return fail(errors.New("activation replay"))
		}
	}
	if e = tx.Commit(); e != nil {
		return fail(e)
	}
	w.disabled = !activate
	var phase string
	e = d.QueryRow("SELECT g,wire,phase,seq,boundary,cut,sinks FROM original WHERE id=1").Scan(&w.g, &w.raw, &phase, &w.seq, &w.boundary, &w.cutSeq, &w.sinks)
	if e == nil {
		w.disabled = true
		w.inbox = true
	} else if e != sql.ErrNoRows {
		return fail(e)
	}
	return w, nil
}
func (w *worker) save(phase string) error {
	if w.seq >= 32 {
		return errors.New("journal capacity")
	}
	next := w.seq + 1
	tx, e := w.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`INSERT INTO original VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET phase=excluded.phase,seq=excluded.seq,boundary=excluded.boundary,cut=excluded.cut,sinks=excluded.sinks`, w.g, w.raw, phase, next, w.boundary, w.cutSeq, w.sinks)
	if e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	w.seq = next
	return nil
}
func (w *worker) disable() { w.mu.Lock(); w.disabled = true; w.cv.Broadcast(); w.mu.Unlock() }
func (w *worker) launch() {
	w.created = true
	for i := 0; i < 3; i++ {
		n := i
		go func() {
			defer func() {
				if recover() != nil {
					w.disable()
				}
				w.mu.Lock()
				w.done[n] = true
				if n == 1 {
					close(w.sourceEnded)
				}
				close(w.member[n])
				w.cv.Broadcast()
				w.mu.Unlock()
			}()
			var e error
			switch n {
			case 0:
				e = w.prepare()
			case 1:
				e = w.source()
			case 2:
				e = w.helper()
			}
			if e != nil {
				w.disable()
			}
		}()
	}
}
func (w *worker) prepare() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.holdPrepare && !w.canceled && !w.disabled {
		w.cv.Wait()
	}
	w.prepared = true
	return nil
}
func (w *worker) source() error {
	w.mu.Lock()
	for !w.entered && !w.canceled && !w.cut && !w.disabled {
		w.cv.Wait()
	}
	if !w.entered || w.disabled {
		w.mu.Unlock()
		return nil
	}
	for w.holdAfter && !w.disabled {
		w.cv.Wait()
	}
	if w.disabled {
		w.mu.Unlock()
		return nil
	}
	w.mu.Unlock()
	// Inner app inherits the worker's Unix group. On Windows the existing outer
	// Job and a new nested Job both contain it; neither permits breakaway.
	if e := checkImage(w.cfg.ExecutablePath, w.cfg.ExecutableSha256); e != nil {
		return e
	}
	ir, iw, e := owned.PrivatePipe(true)
	if e != nil {
		return e
	}
	or, ow, e := owned.PrivatePipe(false)
	if e != nil {
		ir.Close()
		iw.Close()
		return e
	}
	cmd := exec.Command(w.cfg.ExecutablePath)
	cmd.Stdin = ir
	cmd.Stdout = ow
	cmd.Stderr = ow
	g, e := owned.StartApp(cmd)
	ir.Close()
	ow.Close()
	if e != nil {
		iw.Close()
		or.Close()
		return e
	}
	a := &app{in: iw, out: or, group: g}
	defer func() { a.closeInput(); a.wait() }()
	w.mu.Lock()
	w.app = a
	w.sinks = 1
	close(w.appReady)
	e = w.save("MUTATION_STARTED")
	w.cv.Broadcast()
	w.mu.Unlock()
	if e != nil {
		return e
	}
	// Post-spawn image drift is UNKNOWN, never a restart or a successful R.
	if e = checkImage(w.cfg.ExecutablePath, w.cfg.ExecutableSha256); e != nil {
		return e
	}
	if e = iw.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
		return e
	}
	if n, e := iw.Write([]byte("START\n")); e != nil || n != 6 {
		return errors.New("startup delivery UNKNOWN")
	}
	a.closeInput()
	if e = a.wait(); e != nil {
		return e
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.observed = true
	return w.save("SOURCE_OBSERVED")
}
func (w *worker) helper() error {
	select {
	case <-w.appReady:
	case <-w.sourceEnded:
		select {
		case <-w.appReady:
		default:
			return nil
		}
	}
	w.mu.Lock()
	a := w.app
	w.mu.Unlock()
	if a == nil {
		return errors.New("app missing")
	}
	defer a.out.Close()
	data, e := io.ReadAll(io.LimitReader(a.out, 8193))
	if e != nil || len(data) > 8192 || string(data) != "RS4_OWNED_STARTED\n" {
		return errors.New("source output UNKNOWN")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.holdHelper && !w.disabled {
		w.cv.Wait()
	}
	return nil
}
func (w *worker) snapshot() *pb.Snapshot {
	s := &pb.Snapshot{G: append([]byte(nil), w.g...), OriginalInbox: w.inbox, CurrentEffect: "UNKNOWN", BoundarySequence: w.boundary, CutSequence: w.cutSeq, SinkCalls: w.sinks}
	switch {
	case w.disabled:
		s.Stage = pb.Stage_START_DISABLED
	case w.sealed:
		s.Stage = pb.Stage_RESULT_RECORDED
	case w.observed:
		s.Stage = pb.Stage_SOURCE_OBSERVED
	case w.entered:
		s.Stage = pb.Stage_BOUNDARY_ENTERED
	case w.cut:
		s.Stage = pb.Stage_CUT_RECORDED
	case w.inbox:
		s.Stage = pb.Stage_INBOX_ARMED
	}
	for i, n := range []string{"PREPARE", "BROKER_SOURCE", "BROKER_HELPER"} {
		s.Members = append(s.Members, &pb.Member{Name: n, Returned: w.created && w.done[i]})
	}
	return s
}
func (w *worker) handle(r *pb.WorkerRequest) *pb.WorkerReply {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := &pb.WorkerReply{Id: r.Id, Pid: int64(os.Getpid())}
	reply := func(e error) *pb.WorkerReply {
		if e != nil {
			out.Error = e.Error()
		}
		out.Snapshot = w.snapshot()
		return out
	}
	if r.Nonce != w.cfg.Nonce || r.Id == 0 || r.Id > 1024 || w.seen[r.Id] || len(r.ProtoReflect().GetUnknown()) != 0 {
		return reply(errors.New("IPC binding/replay"))
	}
	w.seen[r.Id] = true
	if r.Control == "query" {
		return reply(nil)
	}
	if w.disabled {
		return reply(errors.New("START_DISABLED"))
	}
	save := func(phase string) *pb.WorkerReply {
		e := w.save(phase)
		if e != nil {
			w.disabled = true
			w.canceled = true
			w.cv.Broadcast()
		}
		return reply(e)
	}
	switch r.Control {
	case "arm":
		if w.inbox || w.cut || w.canceled {
			return reply(errors.New("REPLAY"))
		}
		f, e := wire.Decode(r.CanonicalWire)
		if e != nil || f.Kind != wire.Outbox || len(r.G) != 32 || !bytes.Equal(f.Binding.G[:], r.G) || !bytes.Equal(sum(r.OriginalIntent), r.G) || !bytes.Equal(r.BindingDigest, w.cfg.BindingDigest) {
			return reply(errors.New("original binding"))
		}
		w.g = append([]byte(nil), r.G...)
		w.raw = append([]byte(nil), r.CanonicalWire...)
		w.inbox = true
		out := save("B1_INBOX")
		if !w.disabled {
			w.launch()
		}
		return out
	case "enter":
		if !w.inbox || !bytes.Equal(r.G, w.g) || !w.done[0] || w.entered || w.cut || w.canceled {
			return reply(errors.New("ENTRY_REJECTED"))
		}
		w.entered = true
		w.boundary = w.seq + 1
		out := save("B2_BOUNDARY")
		w.cv.Broadcast()
		return out
	case "cut", "cancel":
		if !w.inbox || !bytes.Equal(r.G, w.g) {
			return reply(errors.New("original required"))
		}
		if r.Control == "cut" {
			if w.cut {
				return reply(errors.New("REPLAY"))
			}
			w.cut = true
			w.cutSeq = w.seq + 1
			out := save("B4_CUT")
			w.cv.Broadcast()
			return out
		}
		w.canceled = true
		out := save("CANCEL_ACK_NOT_JOIN")
		w.cv.Broadcast()
		return out
	case "record":
		if !bytes.Equal(r.G, w.g) || w.sealed || !w.observed || !w.done[0] || !w.done[1] || !w.done[2] {
			return reply(errors.New("ACTUAL_JOIN_PENDING_OR_REPLAY"))
		}
		// Channels are closed only after the three original function bodies returned.
		for _, done := range w.member {
			select {
			case <-done:
			default:
				return reply(errors.New("ACTUAL_JOIN_PENDING"))
			}
		}
		out := save("B3_RESULT_RECORDED")
		if !w.disabled {
			w.sealed = true
		}
		out.Snapshot = w.snapshot()
		return out
	case "persist-receipt":
		if !w.sealed || !bytes.Equal(r.G, w.g) || len(r.OriginalIntent) == 0 || len(r.OriginalIntent) > 131072 {
			return reply(errors.New("receipt original required"))
		}
		// Original signed Broker snapshot is immutable, transactionally durable. No
		// Windows directory-fsync claim or recovered DATA is used as a live join.
		_, e := w.db.Exec("INSERT INTO receipts VALUES(?,?)", w.g, r.OriginalIntent)
		if e != nil {
			w.disabled = true
		}
		return reply(e)
	case "fail-write":
		if !development {
			return reply(errors.New("unsupported"))
		}
		_, e := w.db.Exec("PRAGMA query_only=ON")
		return reply(e)
	case "release-prepare", "release-after", "release-helper":
		if !development {
			return reply(errors.New("unsupported"))
		}
		if r.Control == "release-prepare" {
			w.holdPrepare = false
		}
		if r.Control == "release-after" {
			w.holdAfter = false
		}
		if r.Control == "release-helper" {
			w.holdHelper = false
		}
		w.cv.Broadcast()
		return reply(nil)
	default:
		return reply(errors.New("unknown control"))
	}
}
func (w *worker) close() {
	w.mu.Lock()
	w.canceled = true
	w.holdPrepare = false
	w.holdAfter = false
	w.holdHelper = false
	w.cv.Broadcast()
	created := w.created
	w.mu.Unlock()
	if created {
		for _, ch := range w.member {
			<-ch
		}
	}
	w.db.Close()
}
func readFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > 131072 {
		return nil, errors.New("IPC size")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
func send(v proto.Message) error {
	b, e := proto.MarshalOptions{Deterministic: true}.Marshal(v)
	if e != nil {
		return e
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	all := append(h[:], b...)
	for len(all) > 0 {
		n, e := os.Stdout.Write(all)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		all = all[n:]
	}
	return nil
}
func serve() error {
	b, e := readFrame(os.Stdin)
	if e != nil {
		return e
	}
	c := new(pb.WorkerBootstrap)
	if proto.Unmarshal(b, c) != nil || len(c.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("bootstrap decode")
	}
	if len(os.Args) == 2 && os.Args[1] == "--provision" {
		return provision(c)
	}
	if len(os.Args) != 1 {
		return errors.New("arguments")
	}
	w, e := newWorker(c)
	if e != nil {
		return e
	}
	defer w.close()
	w.mu.Lock()
	hello := &pb.WorkerReply{Pid: int64(os.Getpid()), Snapshot: w.snapshot()}
	w.mu.Unlock()
	if e = send(hello); e != nil {
		return e
	}
	for {
		b, e = readFrame(os.Stdin)
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		r := new(pb.WorkerRequest)
		if proto.Unmarshal(b, r) != nil {
			return errors.New("request decode")
		}
		if e = send(w.handle(r)); e != nil {
			return e
		}
	}
}
