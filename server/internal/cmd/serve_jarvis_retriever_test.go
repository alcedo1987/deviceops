package cmd

import (
	"context"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/server"
)

func TestConfigureJarvisRetrieverDiagnosesLexicalFallback(t *testing.T) {
	for _, tc := range []struct{ name, setting, detail string }{
		{"disabled", "0", "embedding_disabled"},
		{"invalid configuration", "invalid", "configuration_failed"},
		{"index initialization canceled", "1", "configuration_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED", tc.setting)
			t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_BASE_URL", "http://127.0.0.1:1/v1")
			t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_MODEL", "synthetic-embedding")
			t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_API_KEY", "")
			ctx, cancel := context.WithCancel(t.Context())
			cancel() // Even valid startup configuration never reaches its endpoint.
			srv := new(server.Server)
			configureJarvisRetriever(ctx, srv)
			retriever, ok := srv.JarvisRetriever().(interface {
				SearchWithDiagnostics(context.Context, string, []jarvisquery.CatalogEntry) ([]jarvisquery.Match, jarvisquery.RetrievalDiagnostics, error)
			})
			if !ok {
				t.Fatal("lexical fallback lost diagnostics")
			}
			catalog := []jarvisquery.CatalogEntry{{ID: jarvisquery.DatasetDevices, Version: jarvisquery.DatasetVersion, Terms: []string{"设备"}}}
			matches, diag, err := retriever.SearchWithDiagnostics(t.Context(), "设备", catalog)
			if err != nil || diag.Code != "bm25_only" || diag.Detail != tc.detail || diag.EmbeddingCalled || len(matches) != 1 {
				t.Fatalf("unexpected lexical fallback: %+v %+v %v", matches, diag, err)
			}
		})
	}
}
