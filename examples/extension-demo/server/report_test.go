package report

import (
	"maps"
	"testing"
)

func TestSummary(t *testing.T) {
	for _, tc := range []struct {
		input []string
		want  map[string]int
	}{
		{nil, map[string]int{"total": 0, "online": 0, "offline": 0, "other": 0}},
		{[]string{"online", "online", "offline", "unknown", "total", ""},
			map[string]int{"total": 6, "online": 2, "offline": 1, "other": 3}},
	} {
		if got := Summarize(tc.input); !maps.Equal(got, tc.want) {
			t.Fatalf("unexpected counts %v", got)
		}
	}
}
