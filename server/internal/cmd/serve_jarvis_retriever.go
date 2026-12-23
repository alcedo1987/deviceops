package cmd

import (
	"context"
	"log"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/server"
)

func configureJarvisRetriever(ctx context.Context, srv *server.Server) {
	embedder, err := jarvisquery.OpenAIEmbedderFromEnv()
	if err != nil {
		log.Print("JARVIS_EMBEDDING_CONFIGURATION_UNAVAILABLE")
		srv.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("configuration_failed"))
		return
	}
	if embedder == nil {
		srv.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("embedding_disabled"))
		return
	}
	// Precompute static capability descriptions only. Each caller still
	// passes its authorization-specific catalog to Search.
	scope := jarvisquery.Scope{Global: true}
	catalog := jarvisquery.AuthorizedCatalog(scope, true, true)
	for _, entry := range jarvisquery.ConsoleCatalog(scope, false, true, true) {
		if entry.ID != jarvisquery.DatasetDevices {
			catalog = append(catalog, entry)
		}
	}
	retriever, err := jarvisquery.NewHybridRetriever(ctx, embedder, catalog)
	if err != nil {
		log.Print("JARVIS_EMBEDDING_INDEX_UNAVAILABLE")
		srv.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("configuration_failed"))
		return
	}
	srv.EnableJarvisRetriever(retriever)
}
