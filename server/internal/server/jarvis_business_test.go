package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestBusinessJarvisRouteContract(t *testing.T) {
	for _, tc := range []struct {
		method string
		suffix string
		known  bool
	}{
		{"GET", "/capabilities", true},
		{"POST", "/recovery/9aab/approve", true},
		{"PUT", "/incidents/9aab/links", true},
		{"GET", "/catalog/main/12/original", true},
		{"HEAD", "/capabilities", true},
		{"DELETE", "/shadow/events/9aab", false},
		{"POST", "/recovery/9aab/dispatch", true},
		{"POST", "/recovery/9aab/%61pprove", false},
		{"POST", "/recovery/9aab/../approve", false},
		{"POST", "/recovery/9aab/approve/", false},
	} {
		req := httptest.NewRequest(tc.method, jarvisBusinessRoot+tc.suffix, nil)
		if got := isBusinessJarvisRoute(req); got != tc.known {
			t.Errorf("%s %s, known = %v", tc.method, tc.suffix, got)
		}
	}
}

func TestBusinessJarvisNotMountedWithoutPGStore(t *testing.T) {
	st := new(store.MockStore)
	srv := NewServer(st, nil, "http://dashboard.test")
	srv.EnableUnifiedDashboard()
	if srv.businessJarvis().pg != nil {
		t.Fatal("mock store mounted a PostgreSQL feature")
	}
	w := httptest.NewRecorder()
	SetupRouter(srv).ServeHTTP(w, httptest.NewRequest("GET", jarvisBusinessRoot+"/capabilities", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("Jarvis unavailable path status = %d", w.Code)
	}
}
