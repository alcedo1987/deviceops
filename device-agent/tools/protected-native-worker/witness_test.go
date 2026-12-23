//go:build rs4dev

package main

import (
	"bytes"
	"database/sql"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixture(t *testing.T) *pb.WorkerBootstrap {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return &pb.WorkerBootstrap{Nonce: string(bytes.Repeat([]byte("a"), 64)), ParentPid: int64(os.Getppid()), DatabasePath: filepath.Join(dir, "witness.sqlite"), BindingDigest: bytes.Repeat([]byte{2}, 32), ActivationToken: string(bytes.Repeat([]byte("b"), 64))}
}
func TestNativeProvisionWALFullRestartAndImmutableIdentity(t *testing.T) {
	c := fixture(t)
	if e := provision(c); e != nil {
		t.Fatal(e)
	}
	if e := provision(c); e == nil {
		t.Fatal("reprovision")
	}
	w, e := newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	if w.disabled {
		t.Fatal("fresh activation")
	}
	var mode string
	var full, fs int
	if e = w.db.QueryRow("PRAGMA journal_mode").Scan(&mode); e != nil {
		t.Fatal(e)
	}
	w.db.QueryRow("PRAGMA synchronous").Scan(&full)
	w.db.QueryRow("PRAGMA fullfsync").Scan(&fs)
	if mode != "wal" || full != 2 || fs != 1 {
		t.Fatal("durability config", mode, full, fs)
	}
	for _, q := range []string{"UPDATE identity SET consumed=0", "UPDATE identity SET profile=x'00'", "DELETE FROM identity"} {
		if _, e = w.db.Exec(q); e == nil {
			t.Fatal("mutable identity", q)
		}
	}
	w.close()
	w, e = newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	if !w.disabled {
		t.Fatal("restart enabled")
	}
}
func TestOutOfOrderIDsAllowedDuplicateRejected(t *testing.T) {
	c := fixture(t)
	if e := provision(c); e != nil {
		t.Fatal(e)
	}
	w, e := newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	for _, id := range []uint64{2, 1, 1024} {
		s := w.handle(&pb.WorkerRequest{Id: id, Nonce: c.Nonce, Control: "query"})
		if s.Error != "" {
			t.Fatal("correlation is not order", s.Error)
		}
	}
	for _, id := range []uint64{1, 1024, 0, 1025, ^uint64(0)} {
		s := w.handle(&pb.WorkerRequest{Id: id, Nonce: c.Nonce, Control: "query"})
		if s.Error == "" {
			t.Fatal("replay/capacity", id)
		}
	}
}
func TestNativeInboxCutOrderActualReturnsAndImmutableG(t *testing.T) {
	c := fixture(t)
	c.HoldPrepare = true
	if e := provision(c); e != nil {
		t.Fatal(e)
	}
	w, e := newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	b := localtest.Binding("rs4_0123456789abcdef", 1)
	raw, e := wire.Encode(wire.Frame{Version: 1, ContractRoot: wire.ContractRoot(), Kind: wire.Outbox, MessageID: "fixture", Binding: b, EventTick: 10, Fence: 1})
	if e != nil {
		t.Fatal(e)
	}
	arm := w.handle(&pb.WorkerRequest{Id: 1, Nonce: c.Nonce, Control: "arm", G: b.G[:], OriginalIntent: b.OriginalIntent, CanonicalWire: raw, BindingDigest: c.BindingDigest})
	if arm.Error != "" {
		t.Fatal(arm.Error)
	}
	cut := w.handle(&pb.WorkerRequest{Id: 3, Nonce: c.Nonce, Control: "cut", G: b.G[:]})
	if cut.Error != "" {
		t.Fatal(cut.Error)
	}
	late := w.handle(&pb.WorkerRequest{Id: 2, Nonce: c.Nonce, Control: "enter", G: b.G[:]})
	if late.Error == "" || late.Snapshot.BoundarySequence != 0 {
		t.Fatal("late Entry")
	}
	w.handle(&pb.WorkerRequest{Id: 5, Nonce: c.Nonce, Control: "release-prepare"})
	for _, done := range w.member {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("original task not returned")
		}
	}
	r := w.handle(&pb.WorkerRequest{Id: 4, Nonce: c.Nonce, Control: "record", G: b.G[:]})
	if r.Error == "" {
		t.Fatal("Cut-only work manufactured R")
	}
	if _, e = w.db.Exec("UPDATE original SET g=x'00'"); e == nil {
		t.Fatal("G mutable")
	}
	if _, e = w.db.Exec("DELETE FROM original"); e == nil {
		t.Fatal("original deleted")
	}
}
func TestOldSchemaRejectedWithoutConversion(t *testing.T) {
	c := fixture(t)
	if e := os.WriteFile(c.DatabasePath, nil, 0600); e != nil {
		t.Fatal(e)
	}
	d, e := sql.Open("sqlite", dsn(c.DatabasePath))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.Exec("CREATE TABLE identity(id INTEGER PRIMARY KEY,profile BLOB);INSERT INTO identity VALUES(1,x'ff')"); e != nil {
		t.Fatal(e)
	}
	d.Close()
	done := make(chan error, 1)
	go func() { _, e := newWorker(c); done <- e }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("foreign format opened")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("foreign schema cleanup hung")
	}
	d, e = sql.Open("sqlite", dsn(c.DatabasePath))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	var raw []byte
	if e = d.QueryRow("SELECT profile FROM identity WHERE id=1").Scan(&raw); e != nil || !bytes.Equal(raw, []byte{255}) {
		t.Fatal("old data changed")
	}
	var mode string
	d.QueryRow("PRAGMA journal_mode").Scan(&mode)
	if mode != "delete" {
		t.Fatal("old journal converted", mode)
	}
}

func TestReceiptStorageImmutableAndReopenDoesNotGrantJoin(t *testing.T) {
	c := fixture(t)
	if e := provision(c); e != nil {
		t.Fatal(e)
	}
	w, e := newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	g := bytes.Repeat([]byte{3}, 32)
	w.g = g
	w.raw = []byte("original fixture bytes")
	w.mu.Lock()
	e = w.save("B1_INBOX")
	w.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	receipt := []byte("STORAGE_ONLY_NOT_A_SIGNED_LIVE_PROOF")
	if _, e = w.db.Exec("INSERT INTO receipts VALUES(?,?)", g, receipt); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{"UPDATE receipts SET receipt=x'00'", "DELETE FROM receipts"} {
		if _, e = w.db.Exec(q); e == nil {
			t.Fatal("receipt mutable", q)
		}
	}
	if _, e = w.db.Exec("INSERT INTO receipts VALUES(?,?)", g, []byte("new")); e == nil {
		t.Fatal("receipt overwritten")
	}
	w.close()
	w, e = newWorker(c)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	var got []byte
	if e = w.db.QueryRow("SELECT receipt FROM receipts WHERE g=?", g).Scan(&got); e != nil || !bytes.Equal(got, receipt) {
		t.Fatal("original bytes lost")
	}
	if !w.disabled || w.observed || w.sealed {
		t.Fatal("stored DATA manufactured live join")
	}
}
