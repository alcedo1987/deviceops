package server

import (
	"context"
	"errors"
	"io"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestCommandStreamExitPreservesReplacement(t *testing.T) {
	const id = "device"
	cm := NewConnectionManager()
	srv := NewCommandGRPCServer(store.NewMockStore(), cm)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	next := &captureCommandStream{ctx: context.Background()}
	old := &exitingCommandStream{
		captureCommandStream: &captureCommandStream{ctx: ctx},
		onContext: func() {
			cm.Register(id, next)
			cancel()
		},
	}

	if err := srv.CommandStream(&v1.CommandStreamRequest{DeviceId: id}, old); !errors.Is(err, context.Canceled) {
		t.Fatalf("CommandStream exit error = %v, want context.Canceled", err)
	}
	cmd := &v1.Command{CommandId: "replacement"}
	if !cm.Send(id, cmd) || len(next.commands) != 1 || next.commands[0] != cmd {
		t.Fatal("replacement stream did not receive the command after old stream exit")
	}
}

func TestConnectionManagerSendFailureCleanup(t *testing.T) {
	const id = "device"
	t.Run("old failure preserves replacement", func(t *testing.T) {
		cm := NewConnectionManager()
		next := &captureCommandStream{ctx: context.Background()}
		old := &failingCommandStream{
			captureCommandStream: &captureCommandStream{ctx: context.Background()},
			onSend:               func() { cm.Register(id, next) },
		}
		cm.Register(id, old)
		cmd := &v1.Command{CommandId: "replacement"}
		if cm.Send(id, cmd) {
			t.Fatal("send on the old stream succeeded despite its error")
		}
		if !cm.Send(id, cmd) || len(next.commands) != 1 || next.commands[0] != cmd {
			t.Fatal("replacement stream did not receive the command after old stream send failure")
		}
	})
	t.Run("current failure removes connection", func(t *testing.T) {
		cm := NewConnectionManager()
		cm.Register(id, &failingCommandStream{
			captureCommandStream: &captureCommandStream{ctx: context.Background()},
			onSend:               func() {},
		})
		if cm.Send(id, &v1.Command{CommandId: "failure"}) || cm.IsDeviceOnline(id) {
			t.Fatal("failed current stream remained online")
		}
	})
}

type exitingCommandStream struct {
	*captureCommandStream
	onContext func()
}

func (s *exitingCommandStream) Context() context.Context {
	s.onContext()
	return s.captureCommandStream.Context()
}

type failingCommandStream struct {
	*captureCommandStream
	onSend func()
}

func (s *failingCommandStream) Send(*v1.Command) error {
	s.onSend()
	return io.ErrClosedPipe
}
