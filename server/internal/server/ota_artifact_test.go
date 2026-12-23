package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const otaTestArtifactID = "a0000000-0000-0000-0000-000000000001"
const otaTestProfileID = "a0000000-0000-0000-0000-000000000002"

func otaArtifactFixture(t *testing.T, contents []byte) (otaManifest, store.OTATrust, []byte, []byte) {
	t.Helper()
	now := time.Unix(1800000000, 0)
	hash := sha256.Sum256(contents)
	m := otaManifest{ArtifactID: otaTestArtifactID, SchemaVersion: 1, Category: "firmware", Format: "deviceops_fixture_v1", Environment: "fixture",
		Arch: "arm64", HardwareRevision: "fixture-r1", Model: "fixture-board", Platform: "linux", ProfileID: otaTestProfileID,
		ProfileRevision: 1, RecoveryPolicy: "NONE", ReleaseSequence: 10, ScopeMode: store.FileGlobalShared, SigningKeyID: "fixture-key",
		SizeBytes: int64(len(contents)), SHA256: hex.EncodeToString(hash[:]), SourceVersions: []string{"1.0", "1.1"}, TargetVersion: "2.0",
		ValidFromMS: now.Add(-time.Minute).UnixMilli(), ValidUntilMS: now.Add(time.Minute).UnixMilli()}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sig := ed25519.Sign(key, append([]byte(otaManifestDomain), raw...))
	trust := store.OTATrust{Environment: "fixture", KeyID: "fixture-key", PublicKey: key.Public().(ed25519.PublicKey),
		ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour), Profile: store.OTAProfile{ID: otaTestProfileID, Revision: 1,
			Platform: "linux", Arch: "arm64", ModelCode: "fixture-board", HWRevision: "fixture-r1", NativeRecovery: "NONE", MinReleaseSeq: 9}}
	return m, trust, raw, sig
}

func TestOTAArtifactCanonicalEd25519(t *testing.T) {
	now := time.Unix(1800000000, 0)
	m, trust, raw, sig := otaArtifactFixture(t, []byte(otaFixtureHeader+"synthetic"))
	decoded, ok := parseOTAManifest(raw, now)
	if !ok || !otaValidSignature(trust, decoded, raw, sig) {
		t.Fatal("canonical signed fixture rejected")
	}
	for _, raw := range [][]byte{
		append(append([]byte{}, raw...), '\n'),
		bytes.Replace(raw, []byte(`"arch":"arm64"`), []byte(`"arch":"arm64","arch":"arm64"`), 1),
		bytes.Replace(raw, []byte(`"fixture"`), []byte(`"release"`), 1),
		bytes.Replace(raw, []byte(`["1.0","1.1"]`), []byte(`["1.1","1.0"]`), 1),
	} {
		if _, ok := parseOTAManifest(raw, now); ok {
			t.Fatal("noncanonical manifest accepted")
		}
	}
	for _, reset := range []func(*store.OTATrust){
		func(t *store.OTATrust) { t.Environment = "release" },
		func(t *store.OTATrust) { t.Profile.MinReleaseSeq = 11 },
		func(t *store.OTATrust) { t.Profile.ModelCode = "other-board" },
		func(t *store.OTATrust) { t.ValidUntil = now },
	} {
		copy := trust
		reset(&copy)
		if otaValidSignature(copy, m, raw, sig) {
			t.Fatal("stale or mismatched signing trust accepted")
		}
	}
	sig[0] ^= 1
	if otaValidSignature(trust, m, raw, sig) {
		t.Fatal("modified signature accepted")
	}
}

func TestOTAObjectNoReplaceAndDownloadDigest(t *testing.T) {
	dir := t.TempDir()
	objects, err := newOTAObjectStore(dir + "/objects")
	if err != nil {
		t.Fatal(err)
	}
	defer objects.root.Close()
	blob := make([]byte, otaFixtureMax)
	copy(blob, otaFixtureHeader)
	m, _, _, _ := otaArtifactFixture(t, blob)
	if err := objects.writeFixtureObject(otaTestArtifactID, bytes.NewReader(blob), m); err != nil {
		t.Fatal(err)
	}
	if err := objects.writeFixtureObject(otaTestArtifactID, bytes.NewReader(blob), m); err == nil {
		t.Fatal("immutable object replaced")
	}
	m.ArtifactID = otaTestProfileID
	if err := objects.writeFixtureObject(otaTestProfileID, io.MultiReader(bytes.NewReader(blob), strings.NewReader("!")), m); !errors.Is(err, store.ErrOTAInvalid) {
		t.Fatalf("oversized fixture result %v", err)
	}
	a := store.OTAArtifact{ObjectID: otaTestArtifactID, SizeBytes: int64(len(blob)), BlobSHA256: sha256.Sum256(blob)}
	f, err := objects.openVerified(a)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	a.BlobSHA256[0] ^= 1
	if f, err := objects.openVerified(a); f != nil || !errors.Is(err, store.ErrOTAUnavailable) {
		t.Fatal("digest mismatch should deny download")
	}
}

func TestOTAStrictMultipartAndWire(t *testing.T) {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	boundary := writer.Boundary()
	for _, name := range []string{"manifest", "signature", "blob"} {
		if err := writer.WriteField(name, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"", "extra"} {
		guard := &otaMultipartEnvelope{raw: strings.NewReader(buf.String() + extra), open: []byte("--" + boundary + "\r\n"),
			end: []byte("\r\n--" + boundary + "--\r\n")}
		reader := multipart.NewReader(guard, boundary)
		for _, name := range []string{"manifest", "signature", "blob"} {
			data, ok := readOTAPart(reader, name, 9)
			if !ok || string(data) != name {
				t.Fatal("canonical part rejected")
			}
		}
		if guard.finish(reader) != (extra == "") {
			t.Fatal("extra multipart epilogue accepted")
		}
	}
	request := &v1.CommandStreamRequest{DeviceId: "synthetic-ota", OtaVersion: proto.Uint32(1)}
	frame, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	codec := terminalConfigProtoCodec{}
	if err := codec.Unmarshal(frame, new(v1.CommandStreamRequest)); err != nil {
		t.Fatal(err)
	}
	duplicate := protowire.AppendVarint(protowire.AppendTag(frame, 4, protowire.VarintType), 1)
	if err := codec.Unmarshal(duplicate, new(v1.CommandStreamRequest)); err == nil {
		t.Fatal("duplicate singular negotiation accepted")
	}
	unknown := protowire.AppendVarint(protowire.AppendTag(frame, 5, protowire.VarintType), 1)
	if err := codec.Unmarshal(unknown, new(v1.CommandStreamRequest)); err == nil {
		t.Fatal("unknown negotiation accepted")
	}
}
