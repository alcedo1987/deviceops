//go:build rs4dev && ad5platform

package androidbridge

import (
	"bytes"
	"database/sql"
	"errors"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	sqlite "modernc.org/sqlite"
	"path/filepath"
	"strings"
)

// Diagnostic DATA only. A final audit needs the separate actual Binder/native Close receipt.
func auditPlatform(root string) any {
	v, e := readPlatformAudit(root)
	if e != nil {
		return map[string]any{"status": "ERROR", "error": e.Error()}
	}
	return v
}
func readPlatformAudit(root string) (map[string]any, error) {
	d, e := sql.Open("sqlite", "file:"+filepath.Join(root, "store", "witness.sqlite")+"?mode=rw")
	if e != nil {
		return nil, e
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	var engine, integrity, journal string
	var consumed, n, r int
	if e = d.QueryRow("SELECT engine,consumed FROM identity WHERE id=1").Scan(&engine, &consumed); e != nil {
		return nil, e
	}
	if e = d.QueryRow("PRAGMA integrity_check").Scan(&integrity); e != nil {
		return nil, e
	}
	if e = d.QueryRow("PRAGMA journal_mode").Scan(&journal); e != nil {
		return nil, e
	}
	if e = d.QueryRow("SELECT count(*) FROM original").Scan(&n); e != nil {
		return nil, e
	}
	if e = d.QueryRow("SELECT count(*) FROM receipts").Scan(&r); e != nil {
		return nil, e
	}
	if engine != "AD5_GO_SQLITE_WITNESS_V1" || consumed != 1 || integrity != "ok" || journal != "wal" || n < 0 || n > 1 || r < 0 || r > 1 || r > n {
		return nil, errors.New("S2 witness identity/count/integrity")
	}
	v := map[string]any{"engine": engine, "consumed": consumed, "originalCount": n, "receiptCount": r, "integrity": integrity, "journal": journal, "actualOwnerWaitRequiredForFinalAudit": true}
	if n == 1 {
		var g, b []byte
		var phase string
		var sinks, boundary, cut int
		if e = d.QueryRow("SELECT g,phase,sinks,boundary,cut FROM original").Scan(&g, &phase, &sinks, &boundary, &cut); e != nil {
			return nil, e
		}
		if len(g) != 32 || sinks < 0 || sinks > 1 || boundary < 0 || cut < 0 {
			return nil, errors.New("S2 original invariant")
		}
		v["G"] = g
		v["phase"] = phase
		v["sinkCalls"] = sinks
		v["boundary"] = boundary
		v["cut"] = cut
		tx, e := d.Begin()
		if e != nil {
			return nil, e
		}
		_, deny := tx.Exec("UPDATE original SET g=zeroblob(32)")
		if e = tx.Rollback(); e != nil {
			return nil, e
		}
		if !immutableTrigger(deny, "immutable original") {
			return nil, errors.New("S2 mutable G")
		}
		if e = d.QueryRow("SELECT g FROM original").Scan(&b); e != nil {
			return nil, e
		}
		if !bytes.Equal(g, b) {
			return nil, errors.New("S2 G changed")
		}
		v["immutableG"] = true
	}
	if r == 1 {
		var orig, after []byte
		if e = d.QueryRow("SELECT receipt FROM receipts LIMIT 1").Scan(&orig); e != nil {
			return nil, e
		}
		if len(orig) == 0 {
			return nil, errors.New("empty receipt")
		}
		tx, e := d.Begin()
		if e != nil {
			return nil, e
		}
		_, deny := tx.Exec("UPDATE receipts SET receipt=x'00'")
		if e = tx.Rollback(); e != nil {
			return nil, e
		}
		if !immutableTrigger(deny, "immutable receipt") {
			return nil, errors.New("mutable receipt")
		}
		if e = d.QueryRow("SELECT receipt FROM receipts LIMIT 1").Scan(&after); e != nil {
			return nil, e
		}
		if !bytes.Equal(orig, after) {
			return nil, errors.New("receipt changed")
		}
		v["immutableReceipt"] = true
		v["receiptSHA256"] = c.SHA(orig)
	}
	v["status"] = "PASS"
	return v, nil
}

// Only the immutable trigger, never BUSY/LOCKED/IOERR/READONLY, proves rejection.
func immutableTrigger(err error, message string) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code() == 1811 && strings.Contains(se.Error(), message)
}
