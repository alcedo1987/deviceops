//go:build rs4dev && ad5platform

package main

import (
	"context"
	"encoding/json"
	"errors"
	"google.golang.org/grpc"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func proof(t *testing.T, root string) map[string]any {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(root, "exit.json"))
	if e != nil {
		t.Fatal(e)
	}
	var d map[string]any
	if e = json.Unmarshal(b, &d); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestReviewerPartialInitFailureClosesOriginalRelayAndGRPC(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := grpc.NewServer()
	served := make(chan struct{})
	go func() { defer close(served); server.Serve(l) }()
	relay, e := newRelay("127.0.0.1:0", l.Addr().String())
	if e != nil {
		server.Stop()
		t.Fatal(e)
	}
	c, e := net.DialTimeout("tcp", relay.l.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	root := t.TempDir()
	o := &cleanupOwner{root: root, listener: l, server: server, served: served, relay: relay}
	original := errors.New("injected after-relay initialization failure")
	got := error(original)
	o.finish(&got)
	if !errors.Is(got, original) {
		t.Fatal("original failure lost", got)
	}
	d := proof(t, root)
	if d["relayJoined"] != true || d["grpcServeReturned"] != true || d["controlHandlersReturned"] != true {
		t.Fatal(d)
	}
	again, e := net.DialTimeout("tcp", relay.l.Addr().String(), 100*time.Millisecond)
	if e == nil {
		again.Close()
		t.Fatal("listener leaked")
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, e = c.Read(b[:]); e == nil {
		t.Fatal("original relay connection remained readable")
	}
	t.Log("actual relay worker/connection and grpc Serve returned on partial-init failure", d)
}
func TestReviewerCleanupWaitsOriginalSlowControlHandler(t *testing.T) {
	root := t.TempDir()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	o := &cleanupOwner{root: root, control: l, controlDone: make(chan struct{})}
	srv := &http.Server{ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: 2 * time.Second}
	o.http = srv
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !o.handlers.enter() {
			http.Error(w, "sealed", 503)
			return
		}
		defer o.handlers.wg.Done()
		close(entered)
		<-release
		io.WriteString(w, "original returned")
	})
	go func() { defer close(o.controlDone); srv.Serve(l) }()
	requestDone := make(chan error, 1)
	go func() {
		client := http.Client{Timeout: 3 * time.Second}
		resp, e := client.Get("http://" + l.Addr().String())
		if e == nil {
			_, e = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		requestDone <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("handler did not enter")
	}
	done := make(chan struct{})
	var result error
	go func() { o.finish(&result); close(done) }()
	deadline := time.Now().Add(time.Second)
	for {
		o.handlers.mu.Lock()
		sealed := o.handlers.closed
		o.handlers.mu.Unlock()
		if sealed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not sealed")
		}
		time.Sleep(time.Millisecond)
	}
	if o.handlers.enter() {
		o.handlers.wg.Done()
		t.Fatal("late handler entered after seal")
	}
	select {
	case <-done:
		t.Fatal("cleanup promoted original active handler")
	case <-time.After(75 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("cleanup did not join original handler")
	}
	if result != nil {
		t.Fatal(result)
	}
	if e = <-requestDone; e != nil {
		t.Fatal(e)
	}
	d := proof(t, root)
	if d["controlHandlersReturned"] != true || d["controlServeReturned"] != true {
		t.Fatal(d)
	}
	t.Log("original slow handler returned before cleanup receipt", d)
}

var _ = context.Background
