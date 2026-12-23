package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readVersionedDDL(t *testing.T, files ...string) string {
	t.Helper()
	var statements []string
	for _, file := range files {
		content, err := os.ReadFile(filepath.Join("migrations", file))
		if err != nil {
			t.Fatal(err)
		}
		statements = append(statements, string(content))
	}
	return strings.Join(strings.Fields(strings.Join(statements, "\n")), " ")
}
