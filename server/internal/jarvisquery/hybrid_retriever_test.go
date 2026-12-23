package jarvisquery

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestHybridRetriever(t *testing.T) {
	catalog := AuthorizedCatalog(Scope{Global: true}, true, true)
	calls := 0
	embedder := EmbedderFunc(func(_ context.Context, input []string) ([][]float64, error) {
		calls++
		vectors := make([][]float64, 0, len(input))
		for _, value := range input {
			switch {
			case strings.Contains(value, "当前终端库存"), value == "哪几块屏不干活":
				vectors = append(vectors, []float64{1, 0, 0})
			case strings.Contains(value, "人工发起远程桌面选台"), value == "帮我接一下那块屏":
				vectors = append(vectors, []float64{0, 1, 0})
			default:
				vectors = append(vectors, []float64{0, 0, 1})
			}
		}
		return vectors, nil
	})
	h, err := NewHybridRetriever(t.Context(), embedder, catalog)
	if err != nil || calls != 1 {
		t.Fatalf("startup catalog not prepared once: calls=%d, err=%v", calls, err)
	}
	query := "哪几块屏不干活"
	lexical, _ := (BM25{}).Search(t.Context(), query, catalog)
	if len(lexical) != 0 {
		t.Fatalf("semantic test unexpectedly matched lexical terms: %+v", lexical)
	}
	results, err := h.Search(t.Context(), query, catalog)
	if err != nil || len(results) != 1 || results[0].Entry.ID != DatasetDevices || results[0].Semantic != 1 || calls != 2 {
		t.Fatalf("semantic-only candidate unavailable: %+v, calls=%d, err=%v", results, calls, err)
	}
	remote, err := h.Search(t.Context(), "帮我接一下那块屏", catalog)
	if err != nil || len(remote) != 1 || remote[0].Entry.ID != RemotePicker {
		t.Fatalf("semantic-only remote route unavailable: %+v, %v", remote, err)
	}

	// Exercise the intersection and ensure the startup entry cannot restore
	// a field removed by the request's authority projection.
	restricted := AuthorizedCatalog(Scope{Global: true}, false, false)
	restricted[0].Fields = []string{"status"}
	restricted[0].Actions = []string{Aggregate}
	results, err = h.Search(t.Context(), query, restricted)
	if err != nil || len(results) != 1 || !reflect.DeepEqual(results[0].Entry.Fields, []string{"status"}) ||
		!reflect.DeepEqual(results[0].Entry.Actions, []string{Aggregate}) {
		t.Fatalf("authorization projection not retained: %+v, %v", results, err)
	}
	remote, err = h.Search(t.Context(), "帮我接一下那块屏", restricted)
	if err != nil || len(remote) != 0 {
		t.Fatalf("unauthorized action reached retrieval: %+v, %v", remote, err)
	}
	before := calls
	if got, err := h.Search(t.Context(), "帮我接一下那块屏", nil); err != nil || len(got) != 0 || calls != before {
		t.Fatalf("empty authority reached the embedder: %+v, %v", got, err)
	}

	t.Run("RRF combines lexical and semantic evidence", func(t *testing.T) {
		catalog := []CatalogEntry{
			{ID: "document", Version: 1, Description: "document prototype", Terms: []string{"screen"}},
			{ID: "remote", Version: 1, Description: "remote prototype", Terms: []string{"screen", "repair", "status", "other"}},
		}
		h, err := NewHybridRetriever(t.Context(), EmbedderFunc(func(_ context.Context, input []string) ([][]float64, error) {
			if len(input) == 2 {
				return [][]float64{{0, 1}, {1, 0}}, nil
			}
			return [][]float64{{1, 0}}, nil
		}), catalog)
		if err != nil {
			t.Fatal(err)
		}
		lexical, _ := (BM25{}).Search(t.Context(), "screen", catalog)
		if len(lexical) != 2 || lexical[0].Entry.ID != "document" {
			t.Fatalf("expected a different lexical leader: %+v", lexical)
		}
		got, err := h.Search(t.Context(), "screen", catalog)
		expected := 1/float64(rrfRankConstant+1) + 1/float64(rrfRankConstant+2)
		if err != nil || len(got) != 2 || got[0].Entry.ID != "remote" || got[0].Score != expected {
			t.Fatalf("unexpected fused rank: %+v, %v", got, err)
		}
	})

	for name, provider := range map[string]EmbedderFunc{
		"timeout":         func(ctx context.Context, _ []string) ([][]float64, error) { <-ctx.Done(); return nil, ctx.Err() },
		"unavailable":     func(context.Context, []string) ([][]float64, error) { return nil, errors.New("offline failure") },
		"wrong dimension": func(context.Context, []string) ([][]float64, error) { return [][]float64{{1}}, nil },
		"zero norm":       func(context.Context, []string) ([][]float64, error) { return [][]float64{{0, 0}}, nil },
		"nonfinite NaN":   func(context.Context, []string) ([][]float64, error) { return [][]float64{{1, math.NaN()}}, nil },
		"nonfinite Inf":   func(context.Context, []string) ([][]float64, error) { return [][]float64{{1, math.Inf(1)}}, nil },
	} {
		t.Run(name, func(t *testing.T) {
			indexed := false
			catalog := []CatalogEntry{{ID: DatasetDevices, Version: 1, Terms: []string{"在线"}}}
			h, err := NewHybridRetriever(t.Context(), EmbedderFunc(func(ctx context.Context, input []string) ([][]float64, error) {
				if !indexed {
					indexed = true
					return [][]float64{{1, 0}}, nil
				}
				return provider(ctx, input)
			}), catalog)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := (BM25{}).Search(t.Context(), "在线", catalog)
			got, err := h.Search(t.Context(), "在线", catalog)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("fallback changed BM25 semantics: %+v, %v, want %+v", got, err, want)
			}
		})
	}
	t.Run("disabled and invalid startup", func(t *testing.T) {
		h, err := NewHybridRetriever(t.Context(), nil, catalog)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := (BM25{}).Search(t.Context(), "在线", catalog)
		got, err := h.Search(t.Context(), "在线", catalog)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("disabled search changed BM25 semantics: %+v, %v", got, err)
		}
		if h, err := NewHybridRetriever(t.Context(), EmbedderFunc(func(context.Context, []string) ([][]float64, error) {
			return nil, nil
		}), catalog); h != nil || !errors.Is(err, errInvalidEmbedding) {
			t.Fatalf("invalid startup vectors accepted: %+v, %v", h, err)
		}
	})
}
