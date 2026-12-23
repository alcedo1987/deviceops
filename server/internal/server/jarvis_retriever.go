package server

import "github.com/QF1987/terminal-agent-go/internal/jarvisquery"

// EnableJarvisRetriever installs the shared retrieval backend before routes
// start serving. The default is the pure Go lexical retriever.
func (srv *Server) EnableJarvisRetriever(retriever jarvisquery.Retriever) {
	srv.jarvisRetriever = retriever
}

func (srv *Server) JarvisRetriever() jarvisquery.Retriever {
	if srv.jarvisRetriever != nil {
		return srv.jarvisRetriever
	}
	return jarvisquery.BM25{}
}
