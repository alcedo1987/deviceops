package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const (
	otaManifestMax    = 64 << 10
	otaFixtureMax     = 8 << 20
	otaFixtureHeader  = "DEVICEOPS_OTA_FIXTURE_V1\n"
	otaManifestDomain = "deviceops.ota.manifest.v1\x00"
)

var otaManifestToken = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

// otaManifest is serialized in lexical field order. The fixture format only
// accepts bounded ASCII tokens and integral values, so equivalent text has a
// single encoding in both implementations.
type otaManifest struct {
	Arch             string   `json:"arch"`
	ArtifactID       string   `json:"artifact_id"`
	Category         string   `json:"category"`
	Environment      string   `json:"environment"`
	Format           string   `json:"format"`
	HardwareRevision string   `json:"hardware_revision"`
	Model            string   `json:"model"`
	Platform         string   `json:"platform"`
	ProfileID        string   `json:"profile_id"`
	ProfileRevision  int64    `json:"profile_revision"`
	RecoveryPolicy   string   `json:"recovery_policy"`
	ReleaseSequence  int64    `json:"release_sequence"`
	SchemaVersion    uint32   `json:"schema_version"`
	ScopeKey         string   `json:"scope_key"`
	ScopeMode        string   `json:"scope_mode"`
	ScopeValue       string   `json:"scope_value"`
	SHA256           string   `json:"sha256"`
	SigningKeyID     string   `json:"signing_key_id"`
	SizeBytes        int64    `json:"size_bytes"`
	SourceVersions   []string `json:"source_versions"`
	TargetVersion    string   `json:"target_version"`
	ValidFromMS      int64    `json:"valid_from_ms"`
	ValidUntilMS     int64    `json:"valid_until_ms"`
}

func parseOTAManifest(raw []byte, now time.Time) (otaManifest, bool) {
	var m otaManifest
	if len(raw) == 0 || len(raw) > otaManifestMax || !configJSON(raw, &m) {
		return m, false
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, raw) || !validTerminalFileUUID(m.ArtifactID) ||
		!validTerminalFileUUID(m.ProfileID) || m.Environment != store.OTAEnvironmentFixture || m.SchemaVersion != 1 ||
		m.Format != "deviceops_fixture_v1" || !oneOfConsoleTabs(m.Category, "os", "firmware") ||
		!oneOfConsoleTabs(m.Platform, "windows", "linux", "android", "macos") ||
		!oneOfConsoleTabs(m.RecoveryPolicy, "NONE", "A_B", "VENDOR_NATIVE") ||
		m.ProfileRevision < 1 || m.ProfileRevision > 2147483647 ||
		m.ReleaseSequence < 1 || m.ReleaseSequence > 9007199254740991 ||
		m.SizeBytes < int64(len(otaFixtureHeader)) || m.SizeBytes > otaFixtureMax ||
		m.ValidFromMS <= 0 || m.ValidFromMS > now.UnixMilli() || m.ValidUntilMS <= now.UnixMilli() ||
		m.ValidUntilMS > 253402300799999 || !jarvisAgentLowerHex(m.SHA256, sha256.Size) ||
		len(m.SourceVersions) == 0 || len(m.SourceVersions) > 20 || !slices.IsSorted(m.SourceVersions) {
		return m, false
	}
	for _, v := range []string{m.Arch, m.HardwareRevision, m.Model, m.SigningKeyID, m.TargetVersion} {
		if !otaManifestToken.MatchString(v) {
			return m, false
		}
	}
	for i, v := range m.SourceVersions {
		if !otaManifestToken.MatchString(v) || v == m.TargetVersion || i > 0 && v == m.SourceVersions[i-1] {
			return m, false
		}
	}
	switch m.ScopeMode {
	case store.FileGlobalShared:
		return m, m.ScopeKey == "" && m.ScopeValue == ""
	case store.FileRestricted:
		return m, otaManifestToken.MatchString(m.ScopeKey) && otaManifestToken.MatchString(m.ScopeValue)
	}
	return m, false
}

func otaValidSignature(trust store.OTATrust, m otaManifest, manifest, signature []byte) bool {
	p := trust.Profile
	if trust.Environment != m.Environment || trust.KeyID != m.SigningKeyID || len(trust.PublicKey) != ed25519.PublicKeySize ||
		p.ID != m.ProfileID || p.Revision != m.ProfileRevision || p.Platform != m.Platform || p.Arch != m.Arch ||
		p.ModelCode != m.Model || p.HWRevision != m.HardwareRevision || p.NativeRecovery != m.RecoveryPolicy ||
		m.ReleaseSequence < p.MinReleaseSeq || time.UnixMilli(m.ValidFromMS).Before(trust.ValidFrom) ||
		time.UnixMilli(m.ValidUntilMS).After(trust.ValidUntil) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(trust.PublicKey), append([]byte(otaManifestDomain), manifest...), signature)
}

type otaFeature struct {
	read, accept bool
	objects      *otaObjectStore
}

type otaObjectStore struct {
	root  *os.Root
	slots chan struct{}
}

func newOTAObjectStore(path string) (*otaObjectStore, error) {
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	base, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !base.IsDir() || base.Mode().Perm() != 0700 {
		return nil, store.ErrOTAUnavailable
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &otaObjectStore{root: root, slots: make(chan struct{}, 4)}, nil
}

// otaMultipartEnvelope observes the raw framing while parts stream to disk.
// NextRawPart ignores an epilogue, so require a single exact closing boundary
// at EOF. Track a small sliding suffix so a split read can't hide a marker.
type otaMultipartEnvelope struct {
	raw       io.Reader
	open, end []byte
	prefix    []byte
	last      []byte
	ends      int
}

func (e *otaMultipartEnvelope) Read(p []byte) (int, error) {
	n, err := e.raw.Read(p)
	if n > 0 {
		if need := len(e.open) - len(e.prefix); need > 0 {
			e.prefix = append(e.prefix, p[:min(n, need)]...)
		}
		window := append(e.last, p[:n]...)
		for offset := 0; ; {
			index := bytes.Index(window[offset:], e.end)
			if index < 0 {
				break
			}
			offset += index + len(e.end)
			// Count supplied markers once, including those spanning reads.
			if offset > len(e.last) {
				e.ends++
			}
		}
		e.last = append(e.last[:0], window[max(0, len(window)-len(e.end)):]...)
	}
	return n, err
}

func (e *otaMultipartEnvelope) finish(r *multipart.Reader) bool {
	if part, err := r.NextRawPart(); part != nil || err != io.EOF {
		return false
	}
	_, err := io.Copy(io.Discard, e)
	return err == nil && e.ends == 1 && bytes.Equal(e.prefix, e.open) && bytes.Equal(e.last, e.end)
}

func otaPart(reader *multipart.Reader, name string) (*multipart.Part, bool) {
	p, err := reader.NextRawPart()
	if err != nil || p.FormName() != name || len(p.Header.Values("Content-Disposition")) != 1 ||
		len(p.Header.Values("Content-Transfer-Encoding")) != 0 || len(p.Header.Values("Content-Encoding")) != 0 {
		return nil, false
	}
	return p, true
}

func readOTAPart(reader *multipart.Reader, name string, limit int64) ([]byte, bool) {
	part, ok := otaPart(reader, name)
	if !ok {
		return nil, false
	}
	value, err := io.ReadAll(io.LimitReader(part, limit+1))
	return value, err == nil && int64(len(value)) <= limit
}

func (s *otaObjectStore) writeFixtureObject(id string, part io.Reader, m otaManifest) (err error) {
	stage := id + ".partial"
	f, err := s.root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close(); _ = s.root.Remove(stage) }()
	hash := sha256.New()
	dst := io.MultiWriter(f, hash)
	header := make([]byte, len(otaFixtureHeader))
	if _, err := io.ReadFull(part, header); err != nil || string(header) != otaFixtureHeader {
		return store.ErrOTAInvalid
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}
	n, err := io.Copy(dst, io.LimitReader(part, m.SizeBytes-int64(len(header))+1))
	if err != nil {
		return err
	}
	if n+int64(len(header)) != m.SizeBytes || hex.EncodeToString(hash.Sum(nil)) != m.SHA256 {
		return store.ErrOTAInvalid
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Same-root hard link claims the immutable name without replacing any
	// existing object. An unreferenced object stays quarantined on DB failure.
	if err := s.root.Link(stage, id+".blob"); err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (srv *Server) handleOTAPublish(w http.ResponseWriter, r *http.Request, pg *store.PGStore, actorID, idemKey string) {
	objects := srv.ota.objects
	if objects == nil {
		writeError(w, http.StatusServiceUnavailable, "OTA_STORAGE_UNAVAILABLE", "OTA 制品仓暂不可用")
		return
	}
	select {
	case objects.slots <- struct{}{}:
		defer func() { <-objects.slots }()
	default:
		writeError(w, http.StatusTooManyRequests, "OTA_UPLOAD_BUSY", "OTA 上架入口忙")
		return
	}
	ct, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	boundary := params["boundary"]
	if err != nil || ct != "multipart/form-data" || len(params) != 1 || len(boundary) == 0 || len(boundary) > 70 ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		r.ContentLength > otaFixtureMax+otaManifestMax+8192 {
		writeError(w, http.StatusBadRequest, "OTA_MULTIPART_INVALID", "OTA 上架请求无效")
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(30*time.Second)) == nil {
		defer controller.SetReadDeadline(time.Time{})
	}
	raw := &otaMultipartEnvelope{raw: http.MaxBytesReader(w, r.Body, otaFixtureMax+otaManifestMax+8192),
		open: []byte("--" + boundary + "\r\n"), end: []byte("\r\n--" + boundary + "--\r\n")}
	reader := multipart.NewReader(raw, boundary)
	manifest, valid := readOTAPart(reader, "manifest", otaManifestMax)
	m, parsed := parseOTAManifest(manifest, time.Now())
	signature, signed := readOTAPart(reader, "signature", ed25519.SignatureSize)
	if !valid || !parsed || !signed || len(signature) != ed25519.SignatureSize {
		writeError(w, http.StatusBadRequest, "OTA_MANIFEST_INVALID", "OTA 清单或签名格式无效")
		return
	}
	var blob [32]byte
	decoded, _ := hex.DecodeString(m.SHA256)
	copy(blob[:], decoded)
	preflight := store.OTAPublishPreflight{
		ScopeMode: m.ScopeMode, ScopeKey: m.ScopeKey, ScopeValue: m.ScopeValue, SizeBytes: m.SizeBytes,
		IdempotencyKey: idemKey, ManifestSHA256: sha256.Sum256(manifest), BlobSHA256: blob,
	}
	if err := pg.AuthorizeOTAPublish(r.Context(), actorID, preflight); err != nil {
		writeOTAError(w, err)
		return
	}
	trust, err := pg.ReadOTATrust(r.Context(), m.Environment, m.SigningKeyID, m.ProfileID, m.ProfileRevision)
	if err != nil || !otaValidSignature(trust, m, manifest, signature) {
		writeError(w, http.StatusServiceUnavailable, "OTA_TRUST_UNAVAILABLE", "OTA 制品签名或信任档案无法核对")
		return
	}
	part, ok := otaPart(reader, "blob")
	if !ok {
		writeError(w, http.StatusBadRequest, "OTA_MULTIPART_INVALID", "OTA 上架缺少制品")
		return
	}
	object := uuid.NewString()
	if err := objects.writeFixtureObject(object, part, m); err != nil {
		writeOTAError(w, err)
		return
	}
	if !raw.finish(reader) {
		writeError(w, http.StatusBadRequest, "OTA_MULTIPART_INVALID", "OTA 上架包含多余数据")
		return
	}
	file := store.File{FileID: m.ArtifactID, FileName: m.ArtifactID + ".ota", FileSize: m.SizeBytes, FileType: "system",
		SHA256: m.SHA256, StorageMode: "local", UploadMode: "single", StoragePath: "ota:" + object, OwnerUserID: actorID,
		ScopeMode: m.ScopeMode, ScopeKey: m.ScopeKey, ScopeValue: m.ScopeValue,
		FileMetadata: store.FileMetadata{Purpose: store.FilePurposeOTAFirmware, Platform: m.Platform,
			ArtifactVersion: m.TargetVersion, TargetModels: []string{m.Model}}}
	artifact, err := pg.PublishOTAArtifact(r.Context(), actorID, store.OTAArtifactPublish{File: file, IdempotencyKey: idemKey,
		Artifact: store.OTAArtifact{ID: m.ArtifactID, Environment: m.Environment, KeyID: m.SigningKeyID, ObjectID: object,
			TargetVersion: m.TargetVersion, Category: m.Category, Profile: trust.Profile, Manifest: manifest, Signature: signature,
			ManifestSHA256: preflight.ManifestSHA256, BlobSHA256: preflight.BlobSHA256, SizeBytes: m.SizeBytes, ReleaseSequence: m.ReleaseSequence,
			VerifierRevision: 1}})
	if err != nil {
		writeOTAError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"file_id": artifact.ID,
		"manifest_sha256": hex.EncodeToString(artifact.ManifestSHA256[:]), "trust_state": artifact.TrustState})
}

// EnableFixtureOTA never switches on an operating-system adapter.
func (srv *Server) EnableFixtureOTA(path string, accept bool) (func(), error) {
	objects, err := newOTAObjectStore(path)
	if err != nil {
		return nil, err
	}
	srv.ota = &otaFeature{read: true, accept: accept, objects: objects}
	return func() { _ = objects.root.Close() }, nil
}

func (srv *Server) StartOTAObjectGC(ctx context.Context, pg *store.PGStore) error {
	if srv.ota == nil || srv.ota.objects == nil {
		return store.ErrOTAUnavailable
	}
	objects := srv.ota.objects
	go func() {
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			short, cancel := context.WithTimeout(ctx, 10*time.Second)
			objects.sweep(short, pg, time.Now().Add(-time.Hour))
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}

func (s *otaObjectStore) sweep(ctx context.Context, pg *store.PGStore, olderThan time.Time) {
	dir, err := s.root.Open(".")
	if err != nil {
		return
	}
	defer dir.Close()
	for ctx.Err() == nil {
		items, err := dir.ReadDir(128)
		if err != nil {
			return
		}
		for _, item := range items {
			name := item.Name()
			id, blob := strings.CutSuffix(name, ".blob")
			if !blob {
				partialID, partial := strings.CutSuffix(name, ".partial")
				if !partial {
					continue
				}
				id = partialID
			}
			if !validTerminalFileUUID(id) || !item.Type().IsRegular() {
				continue
			}
			info, err := item.Info()
			if err != nil || !info.ModTime().Before(olderThan) {
				continue
			}
			if !blob {
				_ = s.root.Remove(name)
				continue
			}
			referenced, err := pg.IsOTAObjectReferenced(ctx, id)
			if err == nil && !referenced {
				_ = s.root.Remove(name)
			}
		}
	}
}
