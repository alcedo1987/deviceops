//go:build darwin || linux

package releasehttp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/releasep2p"
	"github.com/QF1987/terminal-agent-go/internal/torrent"
	"google.golang.org/protobuf/proto"
)

// This paired test runs the production WP2 Go/C++ objects with only local
// test authority, ephemeral TLS origin, and a loopback BitTorrent seed.
func TestSlice2HostIntegration(t *testing.T) {
	binary := os.Getenv("DEVICEOPS_SLICE2_HOST")
	if binary == "" {
		t.Skip("DEVICEOPS_SLICE2_HOST not set")
	}
	w := createWave(t)
	root := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		check(t, os.WriteFile(filepath.Join(root, name), data, 0600))
	}
	marshal := func(data any) []byte {
		t.Helper()
		raw, err := json.Marshal(data)
		check(t, err)
		return raw
	}
	data := make([]byte, 2*16384+137)
	for i := range data {
		data[i] = byte(i*37 + i/251)
	}
	write("artifact.bin", data)
	path := filepath.Join(root, "artifact.bin")

	peerListener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	peer := peerListener.Addr().String()
	check(t, peerListener.Close())
	var source *ManagedP2PSource
	var requests []string
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			requests = append(requests, r.Header.Get("Range"))
			mu.Unlock()
		}
		source.ServeHTTP(out, r)
	}))
	defer server.Close()
	write("https.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	target := w.a.plan.Target
	binding := releasep2p.Binding{
		Tenant: target.Tenant, Domain: target.Site, Version: "B",
		Length: int64(len(data)), SHA256: releasep2p.Digest(data), URL: server.URL + "/artifact.bin",
		PolicyRevision: 7, NotBefore: w.a.now / 1000, ExpiresAt: w.a.now/1000 + 300, PeerEndpoints: []string{peer},
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	publicKey := key.Public().(ed25519.PublicKey)
	signed, metadata, err := releasep2p.Issue(path, "artifact.bin", 16384, binding, "wp2-fixture", key)
	check(t, err)
	write("manifest.json", signed.Manifest)
	write("manifest.sig", signed.Signature)
	write("public.key", publicKey)
	write("artifact.torrent", metadata)
	write("facts.json", marshal(binding))
	for name, change := range map[string]func([]byte) []byte{
		"invalid-schema": func(raw []byte) []byte { return bytes.Replace(raw, []byte(releasep2p.Schema), []byte("unknown.v1"), 1) },
		"invalid-number": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"policyRevision":7`), []byte(`"policyRevision":7.0`), 1)
		},
		"duplicate-key": func(raw []byte) []byte { return append([]byte(`{"tenant":"tenant",`), raw[1:]...) },
	} {
		wire := change(signed.Manifest)
		write(name+".json", wire)
		write(name+".sig", ed25519.Sign(key, append([]byte(releasep2p.SignatureTag), wire...)))
	}
	for _, item := range []struct{ name, url, tracker string }{
		{"unauthorized-seed", "https://unapproved.invalid/artifact", ""},
		{"unauthorized-tracker", binding.URL, "https://unapproved.invalid/announce"},
	} {
		bad, err := torrent.BuildSingleFileTorrent(path, 16384, item.url, item.tracker, "artifact.bin")
		check(t, err)
		write(item.name+".torrent", bad.Bytes)
	}

	w.a.plan.Installer.After.URL = binding.URL
	w.a.plan.Installer.After.SHA256 = binding.SHA256
	w.a.plan.Installer.After.Size = binding.Length
	w.plan, err = EncodePlan(w.a.plan)
	check(t, err)
	w.a.digest = hash(w.plan)
	w.active()
	var delivery P2PDelivery
	var envelope v1.Command
	publish := func(e *v1.Command) error {
		wire, err := proto.Marshal(e)
		if err != nil {
			return err
		}
		if err := proto.Unmarshal(wire, &envelope); err != nil {
			return err
		}
		delivery, err = DecodeP2PEnvelope(&envelope)
		return err
	}
	_, _, err = w.l.PublishP2P("capability-missing", "owner", 1, false, binding, "wp2-fixture", publicKey, signed, publish)
	expect(t, err, ErrDenied)
	command, reserved, err := w.l.PublishP2P("send", "owner", 1, true, binding, "wp2-fixture", publicKey, signed, publish)
	check(t, err)
	if !reserved || delivery.Command != command || !bytes.Equal(delivery.Manifest, signed.Manifest) {
		t.Fatal("managed delivery changed during protobuf envelope round trip")
	}
	_, _, err = w.l.ReserveDispatch(ManagedStream, "legacy", "owner", 1)
	expect(t, err, ErrConflict)
	manifestSHA := releasep2p.Digest(signed.Manifest)
	write("delivery.json", []byte(envelope.GetPayloadJson()))
	commandWire, err := proto.Marshal(&envelope)
	check(t, err)
	write("delivery.pb", commandWire)

	// A valid StartClaim belongs to this exact release operation. The test
	// does not invoke an installer or consume a real release entitlement.
	claim := w.claim(command, command.Attempt)
	var rawToken [32]byte
	_, err = rand.Read(rawToken[:])
	check(t, err)
	token := hex.EncodeToString(rawToken[:])
	tokenDigest := sha256.Sum256([]byte(token))
	_, err = w.l.OpenManagedP2PSource(path, binding, target, command, "other-claim", manifestSHA, tokenDigest)
	expect(t, err, ErrDenied)
	_, err = w.l.OpenManagedP2PSource(path, binding, target, command, claim.ID, strings.Repeat("0", 64), tokenDigest)
	expect(t, err, ErrDenied)
	source, err = w.l.OpenManagedP2PSource(path, binding, target, command, claim.ID, manifestSHA, tokenDigest)
	check(t, err)
	defer source.Close()
	write("source-token.bin", []byte(token))
	for _, name := range []string{"managed-cache", "managed-scratch"} {
		check(t, os.Mkdir(filepath.Join(root, name), 0700))
	}
	write("managed-profile.json", marshal(map[string]any{
		"schema": "deviceops.slice2.wp3.managed-profile.v1",
		"device": target.Device,
		"operations": []map[string]any{{
			"operation": command.Operation, "command": command.Command, "revokeCommand": "revoke-op",
			"claimRef": command.Attempt, "claim": claim.ID, "keyId": "wp2-fixture", "publicKeyFile": "public.key",
			"manifestSHA256": manifestSHA, "torrentFile": "artifact.torrent", "peer": peer,
			"cache": "managed-cache", "scratch": "managed-scratch", "sourceTokenFile": "source-token.bin",
			"binding": binding, "totalMS": 12000, "attemptMS": 2000, "cleanupMS": 500,
		}},
	}))
	write("delivery-context.json", marshal(map[string]string{"operation": command.Operation, "command": command.Command,
		"claimRef": command.Attempt, "claim": claim.ID, "device": target.Device}))
	run := func(mode string) string {
		t.Helper()
		out, err := exec.Command(binary, mode, root).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, line := range strings.Split(run("suite"), "\n") {
		t.Log(line)
	}
	pair := strings.Split(run("pair"), "\n")
	if len(pair) != 2 || pair[0] != "H38 PASS" {
		t.Fatalf("pair output: %q", pair)
	}
	var receipt P2PReceipt
	check(t, json.Unmarshal([]byte(pair[1]), &receipt))
	if receipt.VerifiedPeerBytes != 16384 || receipt.HTTPPayloadBytes != uint64(len(data))-16384 || receipt.Terminal != "READY" {
		t.Fatal("paired receipt bytes")
	}
	resultWire, err := os.ReadFile(filepath.Join(root, "managed-result.pb"))
	check(t, err)
	var result v1.CommandResult
	check(t, proto.Unmarshal(resultWire, &result))
	if result.GetMessage() != pair[1] {
		t.Fatal("normal command result differs from archived terminal receipt")
	}
	check(t, w.l.AcceptManagedP2PResult(target, command, &result))
	check(t, w.l.AcceptManagedP2PResult(target, command, &result))
	expect(t, w.l.AcceptManagedP2PResult(target, command, &v1.CommandResult{
		CommandId: command.Command, Status: "failed", Message: pair[1]}), ErrDenied)
	expect(t, w.l.AcceptManagedP2PResult(target, command, &v1.CommandResult{
		CommandId: command.Command, Status: "success", Message: `{"terminal":"READY",` + pair[1][1:]}), ErrDenied)
	conflict := receipt
	conflict.HTTPPayloadBytes++
	expect(t, w.l.ReportP2P(target, command, conflict), ErrConflict)
	if got := w.snapshot().Install.P2PResult; got == nil || *got != receipt {
		t.Fatal("Go ledger did not durably preserve C++ receipt")
	}
	mu.Lock()
	observed := append([]string(nil), requests...)
	mu.Unlock()
	expected := []string{"bytes=16384-32767", "bytes=32768-" + strconv.Itoa(len(data)-1)}
	if strings.Join(observed, ",") != strings.Join(expected, ",") {
		t.Fatalf("actual HTTP ranges %v", observed)
	}
	t.Log("H37 PASS")
	t.Log(pair[0])

	response := func(method, rangeValue, ifRange, credential string, code int) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, binding.URL, nil)
		check(t, err)
		if rangeValue != "" {
			r.Header.Set("Range", rangeValue)
			r.Header.Set("If-Range", ifRange)
		}
		if credential != "" {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
		resp, err := server.Client().Do(r)
		check(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != code {
			t.Fatalf("status %d want %d", resp.StatusCode, code)
		}
		return resp
	}
	etag := `"sha256-` + binding.SHA256 + `"`
	resp := response(http.MethodGet, "bytes=0-3", etag, token, 206)
	got, err := io.ReadAll(resp.Body)
	check(t, err)
	if !bytes.Equal(got, data[:4]) || resp.Header.Get("Content-Range") != "bytes 0-3/"+strconv.Itoa(len(data)) {
		t.Fatal("source bytes or HTTP range mismatch")
	}
	response(http.MethodGet, "bytes=0-3", `"changed"`, token, 200)
	response(http.MethodGet, "bytes=0-1,3-4", etag, token, 416)
	response(http.MethodGet, "bytes=0-3", etag, strings.Repeat("0", 64), 403)
	response(http.MethodHead, "", "", "", 403)
	response(http.MethodHead, "", "", token, 204)
	_, err = w.l.FreezeManagedP2P(target, command, "other-claim", manifestSHA, "revoke-op")
	expect(t, err, ErrDenied)
	revoke, err := w.l.FreezeManagedP2P(target, command, claim.ID, manifestSHA, "revoke-op")
	check(t, err)
	if revoke.GetCommandType() != P2PRevokeCommandType || revoke.GetDeviceId() != target.Device ||
		revoke.GetCommandId() != "revoke-op" || revoke.GetPayloadJson() != string(marshal(map[string]string{
		"claimId": claim.ID, "operationId": command.Operation,
	})) {
		t.Fatal("revocation envelope is not bound to the original operation and claim")
	}
	response(http.MethodHead, "", "", token, 403)
	response(http.MethodGet, "bytes=0-3", etag, token, 403)
}
