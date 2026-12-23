//go:build rs4dev

package ad4rs4_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

type childConfig struct {
	Signed                            c.SignedProfile
	Roots                             c.Roots
	Time, Floor, Evidence, PrivateKey []byte
	Certificate, CA                   [][]byte
	Worker                            broker.WorkerOptions
	Parent                            int
	Nonce, Dir                        string
}
type childMessage struct {
	ID                                uint64
	Op, Error, Address, Nonce, ExeSHA string
	PID, Parent, WorkerPID            int
}

func childAuthority(x childConfig) (*c.Authority, error) {
	a, e := c.NewLocalAuthority(x.Signed, x.Roots)
	if e != nil {
		return nil, e
	}
	now := time.Now().UnixMilli()
	p := c.TimeProof{Domain: x.Signed.Body.Scope, Epoch: x.Signed.Body.Binding.ClockEpoch, Challenge: a.Challenge(), MinMS: now - 5, MaxMS: now + 5, NextUpdateMS: now + 600000, Sequence: 1, MaxRTTMS: 10000, MaxAgeMS: 600000, DriftPPM: 1000}
	if e = a.AcceptTime(p, ed25519.Sign(x.Time, c.Canonical(p))); e != nil {
		return nil, e
	}
	f := c.Floor{Domain: x.Signed.Body.Scope, PEK: x.Signed.Body.Binding.PEK, Epoch: 1, RegistryVersion: 1, Revocation: 1, Sequence: 1, UntilMS: now + 600000}
	e = a.AcceptFloor(f, ed25519.Sign(x.Floor, c.Canonical(f)))
	return a, e
}
func TestRS4BrokerChild(t *testing.T) {
	if os.Getenv("DEVICEOPS_RS4_BROKER_CHILD") != "1" {
		return
	}
	e := brokerChild()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	os.Exit(0)
}
func brokerChild() error {
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 131072)
	if !scan.Scan() {
		return io.EOF
	}
	var cfg childConfig
	if c.Strict(scan.Bytes(), &cfg) != nil || cfg.Parent != os.Getppid() || len(cfg.Nonce) != 64 {
		return c.ErrBinding
	}
	a, e := childAuthority(cfg)
	if e != nil {
		return e
	}
	priv, e := x509.ParsePKCS8PrivateKey(cfg.PrivateKey)
	if e != nil {
		return e
	}
	cert := tls.Certificate{Certificate: cfg.Certificate, PrivateKey: priv}
	roots := x509.NewCertPool()
	for _, raw := range cfg.CA {
		x, e := x509.ParseCertificate(raw)
		if e != nil {
			return e
		}
		roots.AddCert(x)
	}
	ctx, cn := context.WithTimeout(context.Background(), 10*time.Second)
	defer cn()
	cap, e := broker.ProvisionLocal(ctx, a, cfg.Worker)
	if e != nil {
		return e
	}
	w, e := broker.StartWorker(ctx, a, cfg.Worker, cap)
	if e != nil {
		return e
	}
	defer func() {
		cc, cn := context.WithTimeout(context.Background(), 3*time.Second)
		defer cn()
		_ = w.Close(cc)
	}()
	b, e := broker.NewBroker(a, w, cfg.Evidence, cert.Certificate[0], filepath.Join(cfg.Dir, "broker-result.pb"))
	if e != nil {
		return e
	}
	lis, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return e
	}
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(auth.TLSConfig(cert, roots, true))))
	pb.RegisterProtectedBrokerServer(s, b)
	served := make(chan struct{})
	go func() { _ = s.Serve(lis); close(served) }()
	killed := false
	defer func() {
		s.Stop()
		lis.Close()
		cleanup, cl := context.WithTimeout(context.Background(), 5*time.Second)
		defer cl()
		e := b.Close(cleanup)
		<-served
		if e != nil && !killed {
			fmt.Fprintln(os.Stderr, "owned cleanup", e)
		}
	}()
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	raw, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(os.Stdout)
	if e = enc.Encode(childMessage{Address: lis.Addr().String(), PID: os.Getpid(), Parent: os.Getppid(), WorkerPID: w.PIDLocal(), Nonce: cfg.Nonce, ExeSHA: c.SHA(raw)}); e != nil {
		return e
	}
	for scan.Scan() {
		var m childMessage
		if c.Strict(scan.Bytes(), &m) != nil {
			return c.ErrBinding
		}
		var e error
		switch m.Op {
		case "release-prepare":
			e = w.ReleaseLocal(context.Background(), "prepare")
		case "release-after":
			e = w.ReleaseLocal(context.Background(), "after")
		case "release-helper":
			e = w.ReleaseLocal(context.Background(), "helper")
		case "revoke-execute":
			a.RevokeLocal(true, false, false)
		case "revoke-read":
			a.RevokeLocal(false, true, false)
		case "revoke-evidence":
			a.RevokeLocal(false, false, true)
		case "advance-floor":
			f := a.FloorLocal()
			f.Previous = c.SHA(c.Canonical(f))
			f.Sequence++
			f.Revocation++
			e = a.AcceptFloor(f, ed25519.Sign(cfg.Floor, c.Canonical(f)))
		case "stop-worker":
			e = syscall.Kill(-w.PIDLocal(), syscall.SIGSTOP)
		case "continue-worker":
			e = syscall.Kill(-w.PIDLocal(), syscall.SIGCONT)
		case "fail-write":
			e = w.FailWriteLocal(context.Background())
		case "kill-worker":
			e = w.KillLocal(context.Background())
			killed = true
		default:
			e = c.ErrBinding
		}
		m.Error = c.FormatErr(e)
		if e = enc.Encode(m); e != nil {
			return e
		}
	}
	return scan.Err()
}

type childProcess struct {
	mu, write               sync.Mutex
	cmd                     *exec.Cmd
	in                      *os.File
	hello                   childMessage
	pending                 map[uint64]chan childMessage
	next                    uint64
	done, readDone, errDone chan struct{}
	stderr                  bytes.Buffer
	waitErr, errorRead      error
	dir                     string
	closed, killed          bool
}

func startChild(t *testing.T, ctx context.Context, k localtest.Keys, o broker.WorkerOptions, dir string) *childProcess {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	private, e := x509.MarshalPKCS8PrivateKey(k.BrokerCert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	var n [32]byte
	_, _ = rand.Read(n[:])
	cfg := childConfig{Signed: k.Signed, Roots: k.Roots, Time: k.Time, Floor: k.Floor, Evidence: k.Evidence, PrivateKey: private, Certificate: k.BrokerCert.Certificate, CA: [][]byte{k.BrokerCert.Certificate[1]}, Worker: o, Parent: os.Getpid(), Nonce: hex.EncodeToString(n[:]), Dir: dir}
	p := &childProcess{pending: map[uint64]chan childMessage{}, done: make(chan struct{}), readDone: make(chan struct{}), errDone: make(chan struct{}), dir: dir}
	ir, iw, _ := os.Pipe()
	or, ow, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	p.in = iw
	p.cmd = exec.Command(exe, "-test.run=^TestRS4BrokerChild$", "-test.count=1")
	p.cmd.Env = append(os.Environ(), "DEVICEOPS_RS4_BROKER_CHILD=1")
	p.cmd.Stdin = ir
	p.cmd.Stdout = ow
	p.cmd.Stderr = ew
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if e = p.cmd.Start(); e != nil {
		t.Fatal(e)
	}
	ir.Close()
	ow.Close()
	ew.Close()
	hello := make(chan childMessage, 1)
	go func() {
		defer close(p.readDone)
		defer or.Close()
		f, _ := os.OpenFile(filepath.Join(dir, "broker.stdout"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if f != nil {
			defer f.Close()
		}
		scan := bufio.NewScanner(or)
		for scan.Scan() {
			if f != nil {
				_, _ = f.Write(append(scan.Bytes(), '\n'))
			}
			var m childMessage
			if json.Unmarshal(scan.Bytes(), &m) != nil {
				p.mu.Lock()
				p.errorRead = c.ErrBinding
				p.mu.Unlock()
				continue
			}
			if m.ID == 0 {
				hello <- m
				continue
			}
			p.mu.Lock()
			ch := p.pending[m.ID]
			delete(p.pending, m.ID)
			p.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}()
	go func() {
		defer close(p.errDone)
		defer er.Close()
		_, _ = io.Copy(&p.stderr, er)
		_ = os.WriteFile(filepath.Join(dir, "broker.stderr"), p.stderr.Bytes(), 0600)
	}()
	go func() {
		e := p.cmd.Wait()
		<-p.readDone
		<-p.errDone
		p.mu.Lock()
		p.waitErr = e
		p.mu.Unlock()
		close(p.done)
	}()
	t.Cleanup(func() {
		if e := p.close(); e != nil {
			t.Error("owned Go Broker cleanup", e)
		}
	})
	if e = json.NewEncoder(p.in).Encode(cfg); e != nil {
		t.Fatal(e)
	}
	select {
	case p.hello = <-hello:
	case <-ctx.Done():
		t.Fatal("child startup deadline")
	case <-p.done:
		t.Fatal("child startup", p.waitErr, p.stderr.String())
	}
	if p.hello.PID != p.cmd.Process.Pid || p.hello.Parent != os.Getpid() || p.hello.Nonce != cfg.Nonce || p.hello.ExeSHA != c.SHA(raw) {
		t.Fatal("owned process identity")
	}
	t.Cleanup(func() {
		if e := p.close(); e != nil {
			t.Error("owned Go Broker cleanup", e)
		}
	})
	return p
}
func (p *childProcess) control(ctx context.Context, op string) error {
	p.mu.Lock()
	p.next++
	id := p.next
	ch := make(chan childMessage, 1)
	p.pending[id] = ch
	p.mu.Unlock()
	p.write.Lock()
	e := json.NewEncoder(p.in).Encode(childMessage{ID: id, Op: op})
	p.write.Unlock()
	if e != nil {
		return e
	}
	select {
	case m := <-ch:
		if m.Error != "" {
			return fmt.Errorf("%s", m.Error)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return fmt.Errorf("owned child died")
	}
}
func (p *childProcess) close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	p.in.Close()
	select {
	case <-p.done:
	case <-time.After(8 * time.Second):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		<-p.done
		return fmt.Errorf("cleanup forced UNKNOWN")
	}
	receipt := struct {
		PID, WorkerPID          int
		ProcessAndReadersJoined bool
		ExpectedKilled          bool
		ExitError               string
	}{p.hello.PID, p.hello.WorkerPID, true, p.killed, c.FormatErr(p.waitErr)}
	_ = os.WriteFile(filepath.Join(p.dir, "owned-close-receipt.json"), c.Canonical(receipt), 0600)
	if p.errorRead != nil || p.stderr.Len() != 0 || p.waitErr != nil && !p.killed {
		return fmt.Errorf("owned process exit: %v %s", p.waitErr, p.stderr.String())
	}
	return nil
}
