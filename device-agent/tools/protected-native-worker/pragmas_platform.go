//go:build rs4dev && ad5platform

package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"runtime"
)

// Read the actual live native DB connection after required initialization. Test
// log only; no stdout framing, live authority, receipt or production side channel.
func recordPlatformPragmas(d *sql.DB, path string) error {
	x := map[string]any{"OS": runtime.GOOS, "arch": runtime.GOARCH, "PID": os.Getpid(), "connection": "actual openDB connection before newWorker/Entry", "noPowerLossGuarantee": true}
	var version string
	if e := d.QueryRow("SELECT sqlite_version()").Scan(&version); e != nil {
		return e
	}
	x["SQLiteVersion"] = version
	for _, p := range []string{"journal_mode", "synchronous", "fullfsync", "checkpoint_fullfsync", "foreign_keys", "busy_timeout", "locking_mode"} {
		var v any
		if e := d.QueryRow("PRAGMA " + p).Scan(&v); e != nil {
			return e
		}
		x[p] = v
	}
	raw, e := json.Marshal(x)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path+".s2-pragmas.json", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return e
	}
	e = f.Sync()
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
