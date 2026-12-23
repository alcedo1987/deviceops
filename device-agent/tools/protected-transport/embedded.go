package protectedtransport

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const EmbeddedPackage = "com.deviceops.protectedbroker"
const NativeWorkerName = "libprotectedworker.so"
const NativeTargetName = "libprotectedownedapp.so"

// EmbeddedIdentity is DATA. It can be hashed and compared with the signed
// AppProfile, but cannot create Authority, source execution or a TLS session.
type EmbeddedIdentity struct {
	Package         string
	Version         uint64
	UID             int
	SignerSHA256    string
	APKPath         string
	APKSHA256       string
	NativeDirectory string
	WorkerSHA256    string
	TargetSHA256    string
}

func digestFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 256<<20 {
		return "", errors.New("bounded regular image required")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (256<<20)+1))
	if e != nil {
		return "", e
	}
	if n > 256<<20 || n != fi.Size() {
		return "", errors.New("image size changed or exceeded bound")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func ReadEmbeddedIdentity(dir, apk, pkg string, version uint64, signer string, uid int) (EmbeddedIdentity, error) {
	x := EmbeddedIdentity{Package: pkg, Version: version, UID: uid, SignerSHA256: signer}
	if pkg != EmbeddedPackage || version == 0 || version > 2100000000 || uid != os.Geteuid() {
		return x, errors.New("package/version/UID binding")
	}
	if b, e := hex.DecodeString(signer); e != nil || len(b) != 32 || signer != strings.ToLower(signer) {
		return x, errors.New("signer identity")
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir || !filepath.IsAbs(dir) {
		return x, errors.New("native library directory")
	}
	x.NativeDirectory = dir
	real, e = filepath.EvalSymlinks(apk)
	if e != nil || real != apk || !filepath.IsAbs(apk) {
		return x, errors.New("APK canonical identity")
	}
	x.APKPath = apk
	if runtime.GOOS == "android" {
		// Never execute downloaded code in filesDir. Exact embedded file names must
		// live in the installed APK's nativeLibraryDir, not a caller chosen writable home.
		install := filepath.Dir(apk)
		rel, e := filepath.Rel(install, dir)
		if e != nil || rel != "lib/arm64" || !strings.HasSuffix(apk, ".apk") {
			return x, errors.New("installed nativeLibraryDir required")
		}
	}
	for _, name := range []string{NativeWorkerName, NativeTargetName} {
		path := filepath.Join(dir, name)
		fi, e := os.Lstat(path)
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
			return x, errors.New("embedded immutable image")
		}
	}
	if x.APKSHA256, e = digestFile(apk); e != nil {
		return x, e
	}
	if x.WorkerSHA256, e = digestFile(filepath.Join(dir, NativeWorkerName)); e != nil {
		return x, e
	}
	x.TargetSHA256, e = digestFile(filepath.Join(dir, NativeTargetName))
	return x, e
}
func (x EmbeddedIdentity) Hash() [32]byte { return sha256.Sum256(c.Canonical(x)) }

type EmbeddedOptions struct {
	Identity       EmbeddedIdentity
	Certificate    tls.Certificate
	ClientRoots    *x509.CertPool
	EvidenceSigner ed25519.PrivateKey
	// Only the explicitly rs4dev installer may provision a fresh approved store.
	// This flag is never read by a release issuer or accepted over JNI/Binder.
	ProvisionFresh bool
}
type EmbeddedEndpoint struct {
	*embeddedCore
	self *EmbeddedEndpoint
}
type embeddedCore struct {
	closeDone       chan struct{}
	closeErr        error
	mu              sync.Mutex
	closed          bool
	worker          *OwnedWorker
	broker          *Broker
	server          *grpc.Server
	listener        net.Listener
	serveDone       chan struct{}
	serveErr        error
	serveUnexpected bool
}

func StartEmbeddedEndpoint(ctx context.Context, a *c.Authority, o EmbeddedOptions) (*EmbeddedEndpoint, error) {
	if a == nil || a.Check(true) != nil {
		return nil, c.ErrClosed
	}
	actual, e := ReadEmbeddedIdentity(o.Identity.NativeDirectory, o.Identity.APKPath, o.Identity.Package, o.Identity.Version, o.Identity.SignerSHA256, o.Identity.UID)
	if e != nil || actual != o.Identity {
		return nil, c.ErrBinding
	}
	p := a.Profile()
	if actual.Hash() != [32]byte(p.Binding.AppProfile) || p.WorkerSHA != actual.WorkerSHA256 || p.TargetSHA != actual.TargetSHA256 || p.TargetPath != filepath.Join(actual.NativeDirectory, NativeTargetName) || len(o.Certificate.Certificate) == 0 || o.ClientRoots == nil {
		return nil, c.ErrBinding
	}
	opts := WorkerOptions{Path: filepath.Join(actual.NativeDirectory, NativeWorkerName), DBPath: p.BrokerDBPath}
	opts, e = platformEmbeddedOptions(opts)
	if e != nil {
		return nil, e
	}
	caps := []*activation{}
	if o.ProvisionFresh {
		cap, e := provisionEmbedded(ctx, a, opts)
		if e != nil {
			return nil, e
		}
		caps = append(caps, cap)
	}
	w, e := StartWorker(ctx, a, opts, caps...)
	if e != nil {
		return nil, e
	}
	closeWorker := func() {
		cc, cn := context.WithTimeout(context.Background(), 5*time.Second)
		defer cn()
		_ = w.Close(cc)
	}
	b, e := NewBroker(a, w, o.EvidenceSigner, o.Certificate.Certificate[0], p.BrokerReceiptPath)
	if e != nil {
		closeWorker()
		return nil, e
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		closeWorker()
		return nil, e
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(auth.TLSConfig(o.Certificate, o.ClientRoots, true))))
	pb.RegisterProtectedBrokerServer(server, b)
	x := &EmbeddedEndpoint{embeddedCore: &embeddedCore{worker: w, broker: b, server: server, listener: l, serveDone: make(chan struct{}), closeDone: make(chan struct{})}}
	x.self = x
	go func() {
		e := server.Serve(l)
		x.mu.Lock()
		x.serveErr = e
		x.serveUnexpected = !x.closed
		x.mu.Unlock()
		close(x.serveDone)
	}()
	return x, nil
}
func (x *EmbeddedEndpoint) Address() string {
	if x == nil || x.self != x {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return ""
	}
	return x.listener.Addr().String()
}
func (x *EmbeddedEndpoint) Close(ctx context.Context) error {
	if x == nil || x.self != x {
		return c.ErrClosed
	}
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		<-x.closeDone
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.closeErr
	}
	x.closed = true
	x.mu.Unlock()
	// Stop admission/transport first; cancel does not claim the original is joined.
	x.server.Stop()
	x.listener.Close()
	e := x.broker.Close(ctx)
	<-x.serveDone
	x.mu.Lock()
	if x.serveUnexpected {
		e = ErrUnknown
	}
	x.closeErr = e
	close(x.closeDone)
	x.mu.Unlock()
	return e
}
