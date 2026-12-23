package jarvisquery

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	maxEmbeddingDimension = 4096
	maxEmbeddingEntries   = 128
	maxEmbeddingText      = 4096
	semanticMatchFloor    = 0.60
	rrfRankConstant       = 60
	embeddingInitTimeout  = 3 * time.Second
	embeddingQueryTimeout = 180 * time.Millisecond
)

var errInvalidEmbedding = errors.New("invalid catalog embedding")

// Embedder returns one vector per input, in input order, from a single model.
type Embedder interface {
	Embed(context.Context, []string) ([][]float64, error)
}

type EmbedderFunc func(context.Context, []string) ([][]float64, error)

func (f EmbedderFunc) Embed(ctx context.Context, input []string) ([][]float64, error) {
	return f(ctx, input)
}

type catalogVectorKey struct {
	id      string
	version int
	text    string
}

func embeddingCatalogKey(entry CatalogEntry) catalogVectorKey {
	text := entry.Description
	if len(entry.Examples) != 0 {
		text += "\n" + strings.Join(entry.Examples, "\n")
	}
	if text == "" {
		text = strings.Join(entry.Terms, " ")
	}
	return catalogVectorKey{entry.ID, entry.Version, text}
}

// HybridRetriever fuses BM25 and cosine rankings using Reciprocal Rank
// Fusion. It builds a fixed in-memory index of catalog descriptions once.
// Request catalog entries remain the authority for all ranking and results.
type HybridRetriever struct {
	embedder  Embedder
	vectors   map[catalogVectorKey][]float64
	dimension int
}

// RetrievalDiagnostics describes the actual retrieval call without retaining
// the query, matches, vectors, provider error, or authorization scope.
type RetrievalDiagnostics struct {
	Code, Detail    string
	LatencyMS       int
	EmbeddingMS     int
	EmbeddingCalled bool
}

type diagnosticRetriever interface {
	SearchWithDiagnostics(context.Context, string, []CatalogEntry) ([]Match, RetrievalDiagnostics, error)
}

type lexicalFallbackRetriever struct{ reason string }

// NewBM25FallbackRetriever preserves lexical behavior when initializing
// embedding failed or embedding was disabled at startup.
func NewBM25FallbackRetriever(reason string) Retriever {
	if !slices.Contains([]string{"embedding_disabled", "configuration_failed"}, reason) {
		reason = "embedding_disabled"
	}
	return lexicalFallbackRetriever{reason: reason}
}

func (r lexicalFallbackRetriever) Search(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, error) {
	return (BM25{}).Search(ctx, query, catalog)
}

func (r lexicalFallbackRetriever) SearchWithDiagnostics(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, RetrievalDiagnostics, error) {
	started := time.Now()
	matches, err := r.Search(ctx, query, catalog)
	if ctx.Err() != nil {
		return matches, RetrievalDiagnostics{Code: "canceled", LatencyMS: int(time.Since(started).Milliseconds())}, err
	}
	return matches, RetrievalDiagnostics{Code: "bm25_only", Detail: r.reason, LatencyMS: int(time.Since(started).Milliseconds())}, err
}

type observedRetriever struct {
	retriever   Retriever
	observation *ObservationV1
}

func (r observedRetriever) Search(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, error) {
	if r.observation == nil {
		return r.retriever.Search(ctx, query, catalog)
	}
	var matches []Match
	var diag RetrievalDiagnostics
	var err error
	if source, ok := r.retriever.(diagnosticRetriever); ok {
		matches, diag, err = source.SearchWithDiagnostics(ctx, query, catalog)
	} else {
		started := time.Now()
		matches, err = r.retriever.Search(ctx, query, catalog)
		diag = RetrievalDiagnostics{Code: "bm25_only", Detail: "legacy_retriever", LatencyMS: int(time.Since(started).Milliseconds())}
		if ctx.Err() != nil {
			diag.Code, diag.Detail = "canceled", ""
		}
	}
	// Preserve the first actual retrieval decision if the planner subsequently
	// takes its lexical/rule fallback. Total timings include both calls.
	o := r.observation
	if o.RetrievalCode == "not_requested" {
		if validObservationRetrieval(diag.Code, diag.Detail) {
			o.RetrievalCode, o.RetrievalDetail = diag.Code, diag.Detail
		} else {
			// Make the optional observation fail validation without retaining
			// the malformed code or detail supplied by an adapter.
			o.RetrievalCode = "invalid_diagnostic"
		}
	}
	o.RetrievalMS += diag.LatencyMS
	o.EmbeddingMS += diag.EmbeddingMS
	o.EmbeddingCalled = o.EmbeddingCalled || diag.EmbeddingCalled
	return matches, err
}

func NewHybridRetriever(ctx context.Context, embedder Embedder, catalog []CatalogEntry) (*HybridRetriever, error) {
	h := &HybridRetriever{embedder: embedder}
	if embedder == nil || len(catalog) == 0 {
		return h, nil
	}
	if len(catalog) > maxEmbeddingEntries {
		return nil, errInvalidEmbedding
	}
	keys := make([]catalogVectorKey, 0, len(catalog))
	input := make([]string, 0, len(catalog))
	for _, entry := range catalog {
		key := embeddingCatalogKey(entry)
		if key.id == "" || key.version <= 0 || key.text == "" || len(key.text) > maxEmbeddingText || slices.Contains(keys, key) {
			return nil, errInvalidEmbedding
		}
		keys = append(keys, key)
		input = append(input, key.text)
	}
	call, cancel := context.WithTimeout(ctx, embeddingInitTimeout)
	defer cancel()
	embeddings, err := embedder.Embed(call, input)
	if call.Err() != nil {
		return nil, call.Err()
	}
	if err != nil {
		return nil, embeddingTransportError(ctx, err)
	}
	if len(embeddings) != len(keys) {
		return nil, errInvalidEmbedding
	}
	h.dimension = len(embeddings[0])
	h.vectors = make(map[catalogVectorKey][]float64, len(keys))
	for i, key := range keys {
		v, ok := normalizedEmbedding(embeddings[i], h.dimension)
		if !ok {
			return nil, errInvalidEmbedding
		}
		h.vectors[key] = v
	}
	return h, nil
}

func (h *HybridRetriever) Search(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, error) {
	matches, _, err := h.SearchWithDiagnostics(ctx, query, catalog)
	return matches, err
}

func (h *HybridRetriever) SearchWithDiagnostics(ctx context.Context, query string, catalog []CatalogEntry) (matches []Match, diagnostic RetrievalDiagnostics, resultErr error) {
	started := time.Now()
	defer func() { diagnostic.LatencyMS = int(time.Since(started).Milliseconds()) }()
	lexical, err := (BM25{}).Search(ctx, query, catalog)
	query = strings.TrimSpace(query)
	switch {
	case err != nil:
		return lexical, RetrievalDiagnostics{Code: "canceled"}, err
	case h.embedder == nil:
		return lexical, RetrievalDiagnostics{Code: "bm25_only", Detail: "embedding_disabled"}, nil
	case len(h.vectors) == 0:
		return lexical, RetrievalDiagnostics{Code: "bm25_only", Detail: "no_authorized_index"}, nil
	case query == "" || len(query) > maxEmbeddingText:
		return lexical, RetrievalDiagnostics{Code: "bm25_only", Detail: "input_out_of_bounds"}, nil
	}

	// Match against the request's authorized projection, including its
	// Field and Action slices. The startup index contains only vectors.
	known := make([]CatalogEntry, 0, len(catalog))
	for _, entry := range catalog {
		if _, ok := h.vectors[embeddingCatalogKey(entry)]; ok {
			known = append(known, entry)
		}
	}
	if len(known) == 0 {
		return lexical, RetrievalDiagnostics{Code: "bm25_only", Detail: "no_authorized_index"}, nil
	}

	call, cancel := context.WithTimeout(ctx, embeddingQueryTimeout)
	defer cancel()
	embeddingStarted := time.Now()
	raw, err := h.embedder.Embed(call, []string{query})
	diagnostic.EmbeddingCalled = true
	diagnostic.EmbeddingMS = int(time.Since(embeddingStarted).Milliseconds())
	if ctx.Err() != nil {
		diagnostic.Code = "canceled"
		return nil, diagnostic, ctx.Err()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(call.Err(), context.DeadlineExceeded):
		diagnostic.Code = "embed_timeout"
	case errors.Is(err, errInvalidEmbedding):
		diagnostic.Code = "embed_invalid"
	case err != nil || call.Err() != nil:
		diagnostic.Code = "embed_error"
	case len(raw) != 1:
		diagnostic.Code = "embed_invalid"
	}
	if diagnostic.Code != "" {
		return lexical, diagnostic, nil
	}
	queryVector, ok := normalizedEmbedding(raw[0], h.dimension)
	if !ok {
		diagnostic.Code = "embed_invalid"
		return lexical, diagnostic, nil
	}
	semantic := make([]Match, 0, len(known))
	for _, entry := range known {
		var similarity float64
		for i, value := range h.vectors[embeddingCatalogKey(entry)] {
			similarity += value * queryVector[i]
		}
		if similarity >= semanticMatchFloor {
			semantic = append(semantic, Match{Entry: entry, Semantic: min(1, similarity)})
		}
	}
	if len(semantic) == 0 {
		diagnostic.Code = "below_floor"
		return lexical, diagnostic, nil
	}
	slices.SortStableFunc(semantic, func(a, b Match) int {
		return compareScore(a.Semantic, b.Semantic)
	})
	diagnostic.Code = "hybrid_hit"
	return fuseCatalogRanks(lexical, semantic), diagnostic, nil
}

func fuseCatalogRanks(lexical, semantic []Match) []Match {
	fused := make([]Match, 0, len(lexical)+len(semantic))
	positions := make(map[catalogVectorKey]int, cap(fused))
	for rank, match := range lexical {
		match.Score = 1 / float64(rrfRankConstant+rank+1)
		positions[embeddingCatalogKey(match.Entry)] = len(fused)
		fused = append(fused, match)
	}
	for rank, match := range semantic {
		match.Score = 1 / float64(rrfRankConstant+rank+1)
		if at, ok := positions[embeddingCatalogKey(match.Entry)]; ok {
			fused[at].Score += match.Score
			fused[at].Semantic = match.Semantic
		} else {
			positions[embeddingCatalogKey(match.Entry)] = len(fused)
			fused = append(fused, match)
		}
	}
	// Stable ties prefer lexical evidence, then the request catalog order.
	slices.SortStableFunc(fused, func(a, b Match) int { return compareScore(a.Score, b.Score) })
	return fused
}

func compareScore(a, b float64) int {
	switch {
	case a > b:
		return -1
	case a < b:
		return 1
	default:
		return 0
	}
}

func normalizedEmbedding(v []float64, dimension int) ([]float64, bool) {
	if len(v) != dimension || dimension == 0 || dimension > maxEmbeddingDimension {
		return nil, false
	}
	var norm float64
	for _, value := range v {
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, false
		}
		norm = math.Hypot(norm, value)
	}
	if norm == 0 || math.IsInf(norm, 0) {
		return nil, false
	}
	unit := make([]float64, dimension)
	for i, value := range v {
		unit[i] = value / norm
	}
	return unit, true
}
