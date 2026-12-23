//go:build rs4dev && ad5platform

package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	sqlite "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 {
		return errors.New("explicit test DB path")
	}
	p := os.Args[1]
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(p)}
	if runtime.GOOS == "windows" {
		u.Path = "/" + u.Path
	}
	d, e := sql.Open("sqlite", u.String()+"?mode=rw")
	if e != nil {
		return e
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	var journal, engine, check string
	var consumed, originalCount, receiptCount int
	if e = d.QueryRow("PRAGMA journal_mode").Scan(&journal); e != nil {
		return e
	}
	if e = d.QueryRow("PRAGMA integrity_check").Scan(&check); e != nil {
		return e
	}
	if e = d.QueryRow("SELECT engine,consumed FROM identity WHERE id=1").Scan(&engine, &consumed); e != nil {
		return e
	}
	if engine != "AD5_GO_SQLITE_WITNESS_V1" || consumed != 1 || journal != "wal" || check != "ok" {
		return errors.New("native durable identity/engine/WAL")
	}
	if e = d.QueryRow("SELECT count(*) FROM original").Scan(&originalCount); e != nil {
		return e
	}
	if e = d.QueryRow("SELECT count(*) FROM receipts").Scan(&receiptCount); e != nil {
		return e
	}
	result := map[string]any{"engine": engine, "journal": journal, "integrity": check, "consumed": consumed, "originalCount": originalCount, "receiptCount": receiptCount, "OS": runtime.GOOS, "arch": runtime.GOARCH, "actualProcessExitPrecondition": "external named owner Wait receipt required; this audit does not prove process exit"}
	if originalCount == 1 {
		var before, after []byte
		var sinks, boundary, cut int
		var phase string
		if e = d.QueryRow("SELECT g,phase,sinks,boundary,cut FROM original").Scan(&before, &phase, &sinks, &boundary, &cut); e != nil {
			return e
		}
		tx, e := d.Begin()
		if e != nil {
			return e
		}
		_, denied := tx.Exec("UPDATE original SET g=zeroblob(32)")
		if e = tx.Rollback(); e != nil {
			return e
		}
		if !immutableTrigger(denied, "immutable original") {
			return errors.New("G was mutable")
		}
		if e = d.QueryRow("SELECT g FROM original").Scan(&after); e != nil || !bytes.Equal(before, after) {
			return errors.New("original G changed")
		}
		result["immutableG"] = true
		result["phase"] = phase
		result["sinkCalls"] = sinks
		result["boundary"] = boundary
		result["cut"] = cut
		h := sha256.Sum256(before)
		result["gSHA256"] = hex.EncodeToString(h[:])
	}
	if receiptCount > 0 {
		var before, after []byte
		if e = d.QueryRow("SELECT receipt FROM receipts LIMIT 1").Scan(&before); e != nil {
			return e
		}
		tx, e := d.Begin()
		if e != nil {
			return e
		}
		_, denied := tx.Exec("UPDATE receipts SET receipt=x'00'")
		if e = tx.Rollback(); e != nil {
			return e
		}
		if !immutableTrigger(denied, "immutable receipt") {
			return errors.New("receipt was mutable")
		}
		if e = d.QueryRow("SELECT receipt FROM receipts LIMIT 1").Scan(&after); e != nil || !bytes.Equal(before, after) {
			return errors.New("receipt changed")
		}
		result["immutableReceipt"] = true
		h := sha256.Sum256(before)
		result["receiptSHA256"] = hex.EncodeToString(h[:])
	}
	result["status"] = "PASS"
	return json.NewEncoder(os.Stdout).Encode(result)
}

// Only the immutable trigger, never BUSY/LOCKED/IOERR/READONLY, proves rejection.
func immutableTrigger(err error, message string) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code() == 1811 && strings.Contains(se.Error(), message)
}
