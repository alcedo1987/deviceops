//go:build rs4dev && ad5platform

package androidbridge

import (
	"bytes"
	"database/sql"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func auditFixture(t *testing.T) (string, *sql.DB) {
	t.Helper()
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "store"), 0700); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", "file:"+filepath.Join(root, "store/witness.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	var mode string
	if e = db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); e != nil || mode != "wal" {
		t.Fatal(e, mode)
	}
	for _, q := range []string{"CREATE TABLE identity(id INTEGER PRIMARY KEY,engine TEXT,consumed INTEGER)", "INSERT INTO identity VALUES(1,'AD5_GO_SQLITE_WITNESS_V1',1)", "CREATE TABLE original(g BLOB,phase TEXT,sinks INTEGER,boundary INTEGER,cut INTEGER)", "CREATE TABLE receipts(receipt BLOB)", "CREATE TRIGGER immutable_g BEFORE UPDATE ON original BEGIN SELECT RAISE(ABORT,'immutable original'); END", "CREATE TRIGGER immutable_receipt BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'immutable receipt'); END"} {
		if _, e = db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec("INSERT INTO original VALUES(?,'B3_RESULT_RECORDED',1,2,0)", bytes.Repeat([]byte{4}, 32)); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO receipts VALUES(?)", []byte{8, 1, 2}); e != nil {
		t.Fatal(e)
	}
	return root, db
}
func TestReviewerPlatformAuditPositiveAndRollbackConservation(t *testing.T) {
	root, db := auditFixture(t)
	v, e := readPlatformAudit(root)
	if e != nil {
		t.Fatal(e)
	}
	if v["status"] != "PASS" || v["immutableG"] != true || v["immutableReceipt"] != true || v["actualOwnerWaitRequiredForFinalAudit"] != true {
		t.Fatal(v)
	}
	var g, r []byte
	if e = db.QueryRow("SELECT g FROM original").Scan(&g); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow("SELECT receipt FROM receipts").Scan(&r); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(g, bytes.Repeat([]byte{4}, 32)) || !bytes.Equal(r, []byte{8, 1, 2}) || v["receiptSHA256"] != c.SHA(r) {
		t.Fatal("audit mutated original or wrong digest", v)
	}
	t.Log("diagnostic immutable probes roll back; no authority/formal-R constructed")
}
func TestReviewerMalformedPlatformAuditNeverPasses(t *testing.T) {
	cases := []struct{ name, sql string }{
		{"missing-original", "DROP TABLE original"}, {"missing-receipts", "DROP TABLE receipts"}, {"missing-identity", "DROP TABLE identity"}, {"bad-engine", "UPDATE identity SET engine='FOREIGN'"}, {"unconsumed-identity", "UPDATE identity SET consumed=0"},
		{"two-originals", "INSERT INTO original SELECT * FROM original"}, {"two-receipts", "INSERT INTO receipts SELECT * FROM receipts"}, {"receipt-without-original", "DELETE FROM original"},
		{"short-G", "DROP TRIGGER immutable_g; UPDATE original SET g=x'01'; CREATE TRIGGER immutable_g BEFORE UPDATE ON original BEGIN SELECT RAISE(ABORT,'immutable original'); END"},
		{"excess-effects", "DROP TRIGGER immutable_g; UPDATE original SET sinks=2; CREATE TRIGGER immutable_g BEFORE UPDATE ON original BEGIN SELECT RAISE(ABORT,'immutable original'); END"},
		{"negative-boundary", "DROP TRIGGER immutable_g; UPDATE original SET boundary=-1; CREATE TRIGGER immutable_g BEFORE UPDATE ON original BEGIN SELECT RAISE(ABORT,'immutable original'); END"},
		{"invalid-scan-type", "DROP TRIGGER immutable_g; UPDATE original SET cut='not-an-integer'; CREATE TRIGGER immutable_g BEFORE UPDATE ON original BEGIN SELECT RAISE(ABORT,'immutable original'); END"},
		{"empty-receipt", "DROP TRIGGER immutable_receipt; UPDATE receipts SET receipt=x''; CREATE TRIGGER immutable_receipt BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'immutable receipt'); END"},
		{"null-receipt", "DROP TRIGGER immutable_receipt; UPDATE receipts SET receipt=NULL; CREATE TRIGGER immutable_receipt BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT,'immutable receipt'); END"},
		{"mutable-G", "DROP TRIGGER immutable_g"}, {"mutable-receipt", "DROP TRIGGER immutable_receipt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, db := auditFixture(t)
			if _, e := db.Exec(tc.sql); e != nil {
				t.Fatal("fixture", e)
			}
			v, e := readPlatformAudit(root)
			if e == nil || v != nil {
				t.Fatalf("malformed audit passed v=%v error=%v", v, e)
			}
			wrapped := auditPlatform(root).(map[string]any)
			if wrapped["status"] != "ERROR" || strings.TrimSpace(wrapped["error"].(string)) == "" {
				t.Fatal("wrapper suppressed failure", wrapped)
			}
			if tc.name == "mutable-G" {
				var g []byte
				if e = db.QueryRow("SELECT g FROM original").Scan(&g); e != nil || !bytes.Equal(g, bytes.Repeat([]byte{4}, 32)) {
					t.Fatal("rollback failed", e, g)
				}
			}
			if tc.name == "mutable-receipt" {
				var r []byte
				if e = db.QueryRow("SELECT receipt FROM receipts").Scan(&r); e != nil || !bytes.Equal(r, []byte{8, 1, 2}) {
					t.Fatal("rollback failed", e, r)
				}
			}
			t.Log("explicit ERROR; diagnostic failure cannot become zero-count/nil-receipt PASS", e)
		})
	}
}
func TestReviewerAuditMissingOrCorruptWitnessNeverCreatesAuthority(t *testing.T) {
	for _, bad := range []bool{false, true} {
		name := "missing"
		if bad {
			name = "corrupt"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Mkdir(filepath.Join(root, "store"), 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(root, "store/witness.sqlite")
			if bad {
				if e := os.WriteFile(path, []byte("not a SQLite witness"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			v := auditPlatform(root).(map[string]any)
			if v["status"] != "ERROR" {
				t.Fatal(v)
			}
			if !bad {
				if _, e := os.Stat(path); !os.IsNotExist(e) {
					t.Fatal("mode=rw created missing witness", e)
				}
			}
		})
	}
}
func TestReviewerBusyMutableWitnessCannotProveImmutability(t *testing.T) {
	root, db := auditFixture(t)
	if _, e := db.Exec("DROP TRIGGER immutable_g; DROP TRIGGER immutable_receipt"); e != nil {
		t.Fatal(e)
	}
	tx, e := db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.Exec("UPDATE identity SET consumed=1 WHERE id=1"); e != nil {
		t.Fatal(e)
	}
	// A different live writer owns the WAL write lock. Read audit remains allowed.
	v, e := readPlatformAudit(root)
	if e == nil {
		t.Fatalf("contention on mutable tables misclassified as immutable PASS: %+v", v)
	}
	t.Log("contention is ERROR/UNKNOWN, never proof that immutable constraints fired", e)
}
