//go:build integration

package server

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Only test data. An explicitly supplied file must satisfy the same pin as
// the local copy. Never fall back to another schema on an error.
type legacyFixture struct {
	env, path, digest string
}

const preBatch = "../store/testdata/pre_batch0/"

var (
	phase1Fixture = legacyFixture{
		"DEVICEOPS_W1A_ACCOUNT_SECURITY_BASELINE_GO", "testdata/legacy/a257fe44/schema.go",
		"3a2e30b183558dce86cd4941d36410328bf4e8ac14566c7d4d79a0e6717d26c7",
	}
	wave1aFixture = legacyFixture{
		"DEVICEOPS_W1B_TERMINAL_POLICY_W1A_SCHEMA_GO", "testdata/legacy/8b65e3e7/schema.go",
		"376df3dd4bd9f233a28b8bf9082dfd89e3e47c16a8a63c92b2850a60e9959bc2",
	}
	jarvisFixture = legacyFixture{
		"", preBatch + "jarvis_schema.sql",
		"6e3670c46685278cfaef8bcda47a237d76c7c86c5591de9b261a10c67b6f751f",
	}
	accountFixture = legacyFixture{
		"DEVICEOPS_W1B_TERMINAL_POLICY_W1A_ACCOUNT_SCHEMA_SQL", preBatch + "account_security_schema.sql",
		"def4e1c4665632ce18ddec195a8f4b81aed6e8ea785b274dbc1f15035fd5e0a7",
	}
	policyFixture = legacyFixture{
		"DEVICEOPS_W1D_W1B_POLICY_SQL", preBatch + "terminal_policy_schema.sql",
		"53f205cd8c9a2e2087710d6cd99c79003fb0ede246e54908e422049ae7e5356e",
	}
)

func (f legacyFixture) read() ([]byte, error) {
	path := f.path
	if f.env != "" && os.Getenv(f.env) != "" {
		path = os.Getenv(f.env)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("need historical fixture %s (SHA-256 %s): %w", f.path, f.digest, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != f.digest {
		return nil, fmt.Errorf("historical fixture hash mismatch for %s", f.path)
	}
	return data, nil
}

func (f legacyFixture) mustRead(t *testing.T) []byte {
	t.Helper()
	data, err := f.read()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Parse exactly one string constant without compiling or executing old code.
func legacyCore(t *testing.T, f legacyFixture) string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), f.path, f.mustRead(t), parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var core string
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			v := spec.(*ast.ValueSpec)
			if len(v.Names) != 1 || v.Names[0].Name != "schemaSQL" || len(v.Values) != 1 {
				continue
			}
			lit, ok := v.Values[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING || core != "" {
				t.Fatal("expected a single historical schemaSQL string literal")
			}
			core, err = strconv.Unquote(lit.Value)
			if err != nil || core == "" {
				t.Fatal("invalid historical schemaSQL")
			}
		}
	}
	if core == "" {
		t.Fatal("missing historical schemaSQL")
	}
	return core + string(jarvisFixture.mustRead(t))
}

func w1aPGBaselineSQL(t *testing.T) string {
	t.Helper()
	t.Logf("historical baseline %s", w1aPGBaseline)
	return legacyCore(t, phase1Fixture)
}

func c5PGWave1aBaseline(t *testing.T) string {
	t.Helper()
	return legacyCore(t, wave1aFixture) + string(accountFixture.mustRead(t))
}

// No PostgreSQL, Git history or operator-provided fixture paths needed.
func TestLegacyFixturePins(t *testing.T) {
	for _, f := range []legacyFixture{phase1Fixture, wave1aFixture, jarvisFixture, accountFixture, policyFixture} {
		if f.env != "" {
			t.Setenv(f.env, "")
		}
		f.mustRead(t)
	}
	for _, f := range []legacyFixture{phase1Fixture, wave1aFixture} {
		legacyCore(t, f)
	}
	bad := filepath.Join(t.TempDir(), "wrong")
	if err := os.WriteFile(bad, []byte("wrong fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []legacyFixture{phase1Fixture, wave1aFixture, accountFixture, policyFixture} {
		for _, path := range []string{bad, bad + ".missing"} {
			t.Setenv(f.env, path)
			if _, err := f.read(); err == nil {
				t.Fatalf("accepted wrong or missing input for %s", f.path)
			}
		}
	}
}
