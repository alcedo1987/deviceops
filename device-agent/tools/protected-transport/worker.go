package protectedtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	owned "github.com/QF1987/device-agent/protectedtransport/internal/ownedproc"
	files "github.com/QF1987/device-agent/protectedtransport/internal/privatefiles"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	"google.golang.org/protobuf/proto"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

type workerReplyError string

func (e workerReplyError) Error() string { return string(e) }

var ErrUnknown = errors.New("OWNED_PROCESS_OR_TRANSPORT_UNKNOWN")
var ErrNativeWitnessUnsupported = errors.New("NATIVE_WITNESS_DEPENDENCY_AND_SOURCE_INTEGRATION_NOT_VALIDATED")

type WorkerOptions struct {
	Path, DBPath                               string
	HoldPrepare, HoldAfterBoundary, HoldHelper bool
}
type activation struct {
	*activationCore
	self *activation
}
type activationCore struct {
	mu        sync.Mutex
	authority *c.Authority
	token     string
	used      bool
}

type OwnedWorker struct {
	*workerCore
	self *OwnedWorker
}
type workerCore struct {
	brokerBound, startDisabled bool
	authority                  *c.Authority
	profileHash                string
	mu, writeMu                sync.Mutex
	cmd                        *exec.Cmd
	group                      *owned.Group
	in                         *os.File
	nonce                      string
	next                       uint64
	pending                    map[uint64]chan *pb.WorkerReply
	hello                      chan *pb.WorkerReply
	done, readDone, errDone    chan struct{}
	closing                    bool
	waitErr, readErr           error
	stderr                     bytes.Buffer
}

func writeFrame(w io.Writer, v proto.Message) error {
	b, e := proto.MarshalOptions{Deterministic: true}.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > 131072 {
		return c.ErrBinding
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	all := append(h[:], b...)
	for len(all) > 0 {
		n, e := w.Write(all)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		all = all[n:]
	}
	return nil
}
func readFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > 131072 {
		return nil, c.ErrBinding
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
func StartWorker(ctx context.Context, a *c.Authority, o WorkerOptions, caps ...*activation) (*OwnedWorker, error) {
	if !nativeWitnessSupported() {
		return nil, ErrNativeWitnessUnsupported
	}
	if a == nil || a.Check(true) != nil {
		return nil, c.ErrClosed
	}
	p := a.Profile()
	if o.DBPath != p.BrokerDBPath {
		return nil, c.ErrBinding
	}
	var activationToken string
	if len(caps) > 1 {
		return nil, c.ErrBinding
	}
	if len(caps) == 1 {
		cap := caps[0]
		if cap == nil || cap.self != cap {
			return nil, c.ErrBinding
		}
		cap.mu.Lock()
		if cap.used || cap.authority != a {
			cap.mu.Unlock()
			return nil, c.ErrBinding
		}
		cap.used = true
		activationToken = cap.token
		cap.mu.Unlock()
	}

	e := files.Image(o.Path, p.WorkerSHA)
	if e != nil {
		return nil, c.ErrBinding
	}
	if e = files.Check(o.DBPath); e != nil {
		return nil, c.ErrBinding
	}
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	w := &OwnedWorker{workerCore: &workerCore{authority: a, profileHash: c.SHA(c.Canonical(p)), nonce: hex.EncodeToString(nonce[:]), pending: map[uint64]chan *pb.WorkerReply{}, hello: make(chan *pb.WorkerReply, 1), done: make(chan struct{}), readDone: make(chan struct{}), errDone: make(chan struct{})}}
	w.self = w
	ir, iw, e := owned.PrivatePipe(true)
	if e != nil {
		return nil, e
	}
	or, ow, e := owned.PrivatePipe(false)
	if e != nil {
		ir.Close()
		iw.Close()
		return nil, e
	}
	er, ew, e := owned.PrivatePipe(false)
	if e != nil {
		ir.Close()
		iw.Close()
		or.Close()
		ow.Close()
		return nil, e
	}
	w.in = iw
	w.cmd = exec.Command(o.Path)
	w.cmd.Stdin = ir
	w.cmd.Stdout = ow
	w.cmd.Stderr = ew
	w.group, e = owned.Start(w.cmd)
	if e != nil {
		ir.Close()
		iw.Close()
		or.Close()
		ow.Close()
		er.Close()
		ew.Close()
		return nil, e
	}
	ir.Close()
	ow.Close()
	ew.Close()
	go func() {
		defer close(w.readDone)
		defer or.Close()
		for {
			b, e := readFrame(or)
			if e != nil {
				if e != io.EOF {
					w.mu.Lock()
					w.readErr = e
					w.mu.Unlock()
				}
				return
			}
			r := new(pb.WorkerReply)
			if proto.Unmarshal(b, r) != nil || len(r.ProtoReflect().GetUnknown()) > 0 {
				w.mu.Lock()
				w.readErr = c.ErrBinding
				w.mu.Unlock()
				return
			}
			if r.Id == 0 {
				select {
				case w.hello <- r:
				default:
				}
				continue
			}
			w.mu.Lock()
			ch := w.pending[r.Id]
			delete(w.pending, r.Id)
			w.mu.Unlock()
			if ch != nil {
				ch <- r
			}
		}
	}()
	go func() { defer close(w.errDone); defer er.Close(); _, _ = io.Copy(&w.stderr, io.LimitReader(er, 8192)) }()
	go func() {
		<-w.readDone
		<-w.errDone
		e := w.group.Wait()
		w.mu.Lock()
		w.waitErr = e
		w.mu.Unlock()
		close(w.done)
	}()
	digest, _ := hex.DecodeString(c.SHA(c.Canonical(p)))
	cfg := &pb.WorkerBootstrap{Nonce: w.nonce, ParentPid: int64(os.Getpid()), DatabasePath: o.DBPath, ExecutablePath: p.TargetPath, ExecutableSha256: p.TargetSHA, BindingDigest: digest, HoldPrepare: o.HoldPrepare, HoldAfterBoundary: o.HoldAfterBoundary, HoldHelper: o.HoldHelper, ActivationToken: activationToken}
	if e = w.in.SetWriteDeadline(time.Now().Add(2 * time.Second)); e == nil {
		e = writeFrame(w.in, cfg)
	}
	if e == nil {
		select {
		case hello := <-w.hello:
			w.startDisabled = hello.Snapshot == nil || hello.Snapshot.Stage == pb.Stage_START_DISABLED || hello.Snapshot.OriginalInbox
			if hello.Pid != int64(w.cmd.Process.Pid) {
				e = c.ErrBinding
			}
		case <-ctx.Done():
			e = ErrUnknown
		case <-w.done:
			e = ErrUnknown
		}
	}
	if e != nil {
		w.in.Close()
		_ = w.group.Kill()
		<-w.done
		return nil, fmt.Errorf("owned startup: %w; wait=%v; stderr=%s", e, w.waitErr, w.stderr.String())
	}
	return w, nil
}
func (w *OwnedWorker) request(ctx context.Context, control string, g, intent, raw, binding []byte) (*pb.Snapshot, error) {
	if w == nil || w.self != w {
		return nil, c.ErrClosed
	}
	w.mu.Lock()
	if w.closing || w.next >= 1024 || len(w.pending) >= 16 {
		w.mu.Unlock()
		return nil, c.ErrClosed
	}
	w.next++
	id := w.next
	ch := make(chan *pb.WorkerReply, 1)
	w.pending[id] = ch
	w.mu.Unlock()
	r := &pb.WorkerRequest{Id: id, Nonce: w.nonce, Control: control, G: g, OriginalIntent: intent, CanonicalWire: raw, BindingDigest: binding}
	w.writeMu.Lock()
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	e := w.in.SetWriteDeadline(deadline)
	if e == nil {
		e = writeFrame(w.in, r)
	}
	w.writeMu.Unlock()
	if e != nil {
		w.mu.Lock()
		delete(w.pending, id)
		w.mu.Unlock()
		return nil, ErrUnknown
	}
	select {
	case r := <-ch:
		if r.Error != "" {
			return r.Snapshot, workerReplyError(r.Error)
		}
		if r.Snapshot == nil {
			return nil, ErrUnknown
		}
		return r.Snapshot, nil
	case <-ctx.Done():
		w.mu.Lock()
		delete(w.pending, id)
		w.mu.Unlock()
		return nil, ErrUnknown
	case <-w.done:
		return nil, ErrUnknown
	}
}
func (w *OwnedWorker) Close(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if w.self != w {
		return c.ErrClosed
	}
	w.mu.Lock()
	w.closing = true
	w.mu.Unlock()
	// Closing the pipe must interrupt a blocked writer without acquiring writeMu.
	_ = w.in.Close()
	select {
	case <-w.done:
	case <-ctx.Done():
		_ = w.group.Kill()
		<-w.done
		return ErrUnknown
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.waitErr != nil || w.readErr != nil || w.stderr.Len() > 0 {
		return ErrUnknown
	}
	return nil
}

// An Entry already written to IPC is not abandoned on RPC cancellation. Hold the
// authority Gate until acknowledgement or owned process quarantine has completed.
func (w *OwnedWorker) enter(g []byte) error {
	if w == nil || w.self != w {
		return c.ErrClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, e := w.request(ctx, "enter", g, nil, nil, nil)
	if e == nil {
		return nil
	}
	var replied workerReplyError
	if errors.As(e, &replied) {
		return e
	}
	w.mu.Lock()
	w.closing = true
	w.mu.Unlock()
	select {
	case <-w.done:
		return ErrUnknown
	default:
	}
	_ = w.group.Kill()
	<-w.done
	return ErrUnknown
}
