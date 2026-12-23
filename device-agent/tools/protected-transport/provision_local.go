//go:build rs4dev

package protectedtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	owned "github.com/QF1987/device-agent/protectedtransport/internal/ownedproc"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	"os"
	"os/exec"
	"time"
)

// ProvisionLocal is an explicit trusted development-install action, not restart.
// Normal StartWorker never creates a witness store. The one-use activation is
// private, process-local, and consumed durably before the first Inbox.
func ProvisionLocal(ctx context.Context, a *c.Authority, o WorkerOptions) (*activation, error) {
	if a == nil || a.Check(true) != nil || o.DBPath != a.Profile().BrokerDBPath {
		return nil, c.ErrClosed
	}
	p := a.Profile()
	b, e := os.ReadFile(o.Path)
	if e != nil || c.SHA(b) != p.WorkerSHA {
		return nil, c.ErrBinding
	}
	var token [32]byte
	if _, e = rand.Read(token[:]); e != nil {
		return nil, e
	}
	t := hex.EncodeToString(token[:])
	digest, _ := hex.DecodeString(c.SHA(c.Canonical(p)))
	cfg := &pb.WorkerBootstrap{Nonce: t, ActivationToken: t, ParentPid: int64(os.Getpid()), DatabasePath: o.DBPath, BindingDigest: digest}
	var input bytes.Buffer
	if e = writeFrame(&input, cfg); e != nil {
		return nil, e
	}

	ir, iw, e := owned.PrivatePipe(true)
	if e != nil {
		return nil, e
	}
	defer ir.Close()
	defer iw.Close()
	or, ow, e := owned.PrivatePipe(false)
	if e != nil {
		return nil, e
	}
	defer or.Close()
	defer ow.Close()
	er, ew, e := owned.PrivatePipe(false)
	if e != nil {
		return nil, e
	}
	defer er.Close()
	defer ew.Close()
	cmd := exec.Command(o.Path, "--provision")
	cmd.Stdin = ir
	cmd.Stdout = ow
	cmd.Stderr = ew
	group, e := owned.Start(cmd)
	if e != nil {
		return nil, e
	}
	ir.Close()
	ow.Close()
	ew.Close()
	done := make(chan error, 1)
	go func() { done <- group.Wait() }()
	if e = iw.SetWriteDeadline(time.Now().Add(2 * time.Second)); e == nil {
		_, e = iw.Write(input.Bytes())
	}
	iw.Close()
	if e != nil {
		group.Kill()
		<-done
		return nil, ErrUnknown
	}
	select {
	case e = <-done:
		if e != nil {
			return nil, ErrUnknown
		}
	case <-ctx.Done():
		group.Kill()
		<-done
		return nil, ErrUnknown
	}

	cap := &activation{activationCore: &activationCore{authority: a, token: t}}
	cap.self = cap
	return cap, nil
}
