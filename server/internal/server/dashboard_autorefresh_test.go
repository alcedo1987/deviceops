package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDashboardP2PBoardDocument(t *testing.T) {
	ts := newDashboardTestServer(t)
	res, err := http.Get(ts.URL + "/dashboard/p2p")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	doc, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || !strings.Contains(string(doc), "/ui/board.js") || res.Header.Get("Vary") != "Accept" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing private React entry")
	}
}
func TestDashboardP2PAutoRefreshPreservesWindow(t *testing.T) {
	ts := newDashboardTestServer(t)
	for range 2 {
		res, data := getBoardData(t, ts, "/dashboard/p2p?from=2026-06-01T00:00:00Z&to=2026-06-03T00:00:00Z")
		if res.StatusCode != 200 || !strings.Contains(data, "2026-06-01T00:00:00Z") || !strings.Contains(data, "2026-06-03T00:00:00Z") {
			t.Fatal("explicit time window lost")
		}
	}
}
func TestDashboardBoardPollReturnsOnlyData(t *testing.T) {
	ts := newDashboardTestServer(t)
	res, data := getBoardData(t, ts, "/dashboard/p2p?grant=spent")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") || strings.Contains(data, "spent") || strings.Contains(data, "<html") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("poll response exposed a document or grant")
	}
}
