package server

import "github.com/QF1987/terminal-agent-go/internal/jarvisquery"

// EnableJarvisRetriever installs or hot-swaps the shared retrieval backend.
func (srv *Server) EnableJarvisRetriever(retriever jarvisquery.Retriever) {
	srv.jarvisRuntimeMu.Lock()
	srv.jarvisRetriever = retriever
	srv.jarvisRuntimeMu.Unlock()
}

func (srv *Server) JarvisRetriever() jarvisquery.Retriever {
	srv.jarvisRuntimeMu.RLock()
	r := srv.jarvisRetriever
	srv.jarvisRuntimeMu.RUnlock()
	if r != nil {
		return r
	}
	return jarvisquery.BM25{}
}
