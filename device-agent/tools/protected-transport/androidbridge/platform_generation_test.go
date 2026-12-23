//go:build rs4dev && ad5platform

package androidbridge

import (
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func installReviewerHelper(t *testing.T, a *c.Authority, entered chan struct{}, release chan struct{}) (*platformHelper, string) {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	h := &platformHelper{a: a, done: make(chan struct{}), stopped: make(chan struct{})}
	h.server = &http.Server{ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: 3 * time.Second}
	h.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			http.Error(w, "closed", 503)
			return
		}
		h.active.Add(1)
		h.mu.Unlock()
		defer h.active.Done()
		if entered != nil {
			close(entered)
			<-release
		}
		io.WriteString(w, "fixture-only")
	})
	platformHelpers.Lock()
	if platformHelpers.current != nil {
		platformHelpers.Unlock()
		l.Close()
		t.Fatal("helper already installed")
	}
	platformHelpers.current = h
	platformHelpers.Unlock()
	go func() { defer close(h.done); h.server.Serve(l) }()
	t.Cleanup(func() { stopPlatformTestHelpers(a) })
	return h, l.Addr().String()
}
func TestReviewerStaleAuthorityCannotStopNewHelperGeneration(t *testing.T) {
	a1, a2 := c.NewReleaseAuthority(), c.NewReleaseAuthority()
	h1, _ := installReviewerHelper(t, a1, nil, nil)
	stopPlatformTestHelpers(a1)
	select {
	case <-h1.stopped:
	default:
		t.Fatal("old helper not stopped")
	}
	h2, address := installReviewerHelper(t, a2, nil, nil)
	stopPlatformTestHelpers(a1)
	h2.mu.Lock()
	closed := h2.closed
	h2.mu.Unlock()
	if closed {
		t.Fatal("stale generation closed new helper")
	}
	client := http.Client{Timeout: time.Second}
	resp, e := client.Get("http://" + address)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	stopPlatformTestHelpers(a2)
	platformHelpers.Lock()
	remaining := platformHelpers.current
	platformHelpers.Unlock()
	if remaining != nil {
		t.Fatal("new generation registry leaked")
	}
	t.Log("different actual Authority pointer owns each helper generation; stale close leaves new helper alive")
}
func TestReviewerConcurrentHelperCloseWaitsOriginalHandler(t *testing.T) {
	a := c.NewReleaseAuthority()
	entered, release := make(chan struct{}), make(chan struct{})
	h, address := installReviewerHelper(t, a, entered, release)
	request := make(chan error, 1)
	go func() {
		client := http.Client{Timeout: 3 * time.Second}
		resp, e := client.Get("http://" + address)
		if e == nil {
			_, e = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		request <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("not entered")
	}
	d1, d2 := make(chan struct{}), make(chan struct{})
	go func() { stopPlatformTestHelpers(a); close(d1) }()
	go func() { stopPlatformTestHelpers(a); close(d2) }()
	select {
	case <-d1:
		t.Fatal("first close skipped actual handler")
	case <-d2:
		t.Fatal("second close skipped actual handler")
	case <-time.After(80 * time.Millisecond):
	}
	close(release)
	for _, d := range []chan struct{}{d1, d2} {
		select {
		case <-d:
		case <-time.After(3 * time.Second):
			t.Fatal("close did not join")
		}
	}
	if e := <-request; e != nil {
		t.Fatal(e)
	}
	select {
	case <-h.done:
	default:
		t.Fatal("serve not returned")
	}
	select {
	case <-h.stopped:
	default:
		t.Fatal("no original stopped marker")
	}
	t.Log("both concurrent closers wait same original handler/Serve; no lifecycle inference")
}
