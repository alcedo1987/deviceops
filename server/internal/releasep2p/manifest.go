package releasep2p

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/torrent"
)

const (
	Schema        = "deviceops.slice2.manifest.v1"
	SignatureTag  = "DEVICEOPS-SLICE2-MANIFEST-V1\x00"
	MaxManifest   = 5 << 20
	maxPieceCount = 65536
	maxInteger    = 1<<53 - 1
)

var (
	ErrDenied  = errors.New("managed P2P binding denied")
	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

type Manifest struct {
	Schema          string   `json:"schema"`
	KeyID           string   `json:"keyId"`
	Tenant          string   `json:"tenant"`
	Domain          string   `json:"domain"`
	ArtifactVersion string   `json:"artifactVersion"`
	ArtifactName    string   `json:"artifactName"`
	ArtifactLength  int64    `json:"artifactLength"`
	ArtifactSHA256  string   `json:"artifactSha256"`
	PieceLength     int64    `json:"pieceLength"`
	PieceSHA256     []string `json:"pieceSha256"`
	TorrentSHA256   string   `json:"torrentSha256"`
	InfoHashV1      string   `json:"infoHashV1"`
	PolicyRevision  int64    `json:"policyRevision"`
	NotBefore       int64    `json:"notBefore"`
	ExpiresAt       int64    `json:"expiresAt"`
	PeerEndpoints   []string `json:"peerEndpoints"`
	HTTPURL         string   `json:"httpUrl"`
	HTTPEtag        string   `json:"httpEtag"`
}

// Binding comes from the authenticated release authority.
type Binding struct {
	Tenant, Domain, Version, SHA256, URL         string
	Length, PolicyRevision, NotBefore, ExpiresAt int64
	PeerEndpoints                                []string
}

type Signed struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func etag(digest string) string { return `"sha256-` + digest + `"` }

func validDigest(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == size && hex.EncodeToString(decoded) == value
}

func safeName(name string) bool {
	if !identifier.MatchString(name) || strings.HasSuffix(name, ".") {
		return false
	}
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" {
		return false
	}
	return !(len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) &&
		base[3] >= '0' && base[3] <= '9')
}

func (b Binding) valid() bool {
	u, err := url.Parse(b.URL)
	if err != nil || u.Scheme != "https" || !strings.HasPrefix(b.URL, "https://") || u.Hostname() == "" ||
		u.User != nil || u.Path == "" || strings.ContainsAny(b.URL, "@?#\\") || len(b.URL) > 2048 ||
		!identifier.MatchString(b.Tenant) || !identifier.MatchString(b.Domain) ||
		!identifier.MatchString(b.Version) || !validDigest(b.SHA256, 32) ||
		b.Length <= 0 || b.Length > 1<<40 || b.PolicyRevision <= 0 || b.PolicyRevision > maxInteger ||
		b.NotBefore <= 0 || b.ExpiresAt <= b.NotBefore || b.ExpiresAt > maxInteger || len(b.PeerEndpoints) > 64 {
		return false
	}
	seen := make(map[string]bool)
	for _, endpoint := range b.PeerEndpoints {
		peer, err := netip.ParseAddrPort(endpoint)
		if err != nil || !peer.Addr().Is4() || peer.Port() == 0 || peer.String() != endpoint || seen[endpoint] {
			return false
		}
		seen[endpoint] = true
	}
	return true
}

func validPieces(length, pieceLength int64) bool {
	return pieceLength >= 16384 && pieceLength <= 16777216 && pieceLength&(pieceLength-1) == 0 &&
		(length+pieceLength-1)/pieceLength <= maxPieceCount
}

// Issue uses the authority-owned immutable file snapshot for both protocols.
func Issue(path, name string, pieceLength int64, binding Binding, keyID string, key ed25519.PrivateKey) (Signed, []byte, error) {
	if !binding.valid() || !safeName(name) || !validPieces(binding.Length, pieceLength) ||
		!identifier.MatchString(keyID) || len(key) != ed25519.PrivateKeySize {
		return Signed{}, nil, ErrDenied
	}
	f, err := os.Open(path)
	if err != nil {
		return Signed{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != binding.Length {
		return Signed{}, nil, ErrDenied
	}
	whole := sha256.New()
	pieces := make([]string, 0, (binding.Length+pieceLength-1)/pieceLength)
	buffer := make([]byte, pieceLength)
	for offset := int64(0); offset < binding.Length; offset += pieceLength {
		block := buffer[:min(pieceLength, binding.Length-offset)]
		if _, err := io.ReadFull(f, block); err != nil {
			return Signed{}, nil, err
		}
		whole.Write(block)
		pieces = append(pieces, Digest(block))
	}
	if hex.EncodeToString(whole.Sum(nil)) != binding.SHA256 {
		return Signed{}, nil, ErrDenied
	}
	meta, err := torrent.BuildSingleFileTorrent(path, pieceLength, binding.URL, "", name)
	if err != nil {
		return Signed{}, nil, err
	}
	m := Manifest{
		Schema: Schema, KeyID: keyID, Tenant: binding.Tenant, Domain: binding.Domain,
		ArtifactVersion: binding.Version, ArtifactName: name, ArtifactLength: binding.Length,
		ArtifactSHA256: binding.SHA256, PieceLength: pieceLength, PieceSHA256: pieces,
		TorrentSHA256: Digest(meta.Bytes), InfoHashV1: meta.InfoHash,
		PolicyRevision: binding.PolicyRevision, NotBefore: binding.NotBefore, ExpiresAt: binding.ExpiresAt,
		PeerEndpoints: append([]string{}, binding.PeerEndpoints...), HTTPURL: binding.URL, HTTPEtag: etag(binding.SHA256),
	}
	wire, err := json.Marshal(m)
	if err != nil || len(wire) > MaxManifest {
		return Signed{}, nil, ErrDenied
	}
	return Signed{wire, ed25519.Sign(key, append([]byte(SignatureTag), wire...))}, meta.Bytes, nil
}

// Verify checks exact producer bytes and a separately authenticated binding.
func Verify(s Signed, b Binding, keyID string, key ed25519.PublicKey, now int64) (Manifest, error) {
	var m Manifest
	if !b.valid() || len(s.Manifest) == 0 || len(s.Manifest) > MaxManifest || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(key, append([]byte(SignatureTag), s.Manifest...), s.Signature) ||
		json.Unmarshal(s.Manifest, &m) != nil {
		return Manifest{}, ErrDenied
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, s.Manifest) || m.Schema != Schema || m.KeyID != keyID ||
		m.Tenant != b.Tenant || m.Domain != b.Domain || m.ArtifactVersion != b.Version || !safeName(m.ArtifactName) ||
		m.ArtifactLength != b.Length || m.ArtifactSHA256 != b.SHA256 || m.PolicyRevision != b.PolicyRevision ||
		m.NotBefore != b.NotBefore || m.ExpiresAt != b.ExpiresAt || now < m.NotBefore || now >= m.ExpiresAt ||
		m.HTTPURL != b.URL || m.HTTPEtag != etag(b.SHA256) || !validPieces(b.Length, m.PieceLength) ||
		!validDigest(m.TorrentSHA256, 32) || !validDigest(m.InfoHashV1, 20) ||
		m.PeerEndpoints == nil || len(m.PeerEndpoints) != len(b.PeerEndpoints) ||
		int64(len(m.PieceSHA256)) != (b.Length+m.PieceLength-1)/m.PieceLength {
		return Manifest{}, ErrDenied
	}
	for i, endpoint := range m.PeerEndpoints {
		if endpoint != b.PeerEndpoints[i] {
			return Manifest{}, ErrDenied
		}
	}
	for _, piece := range m.PieceSHA256 {
		if !validDigest(piece, 32) {
			return Manifest{}, ErrDenied
		}
	}
	return m, nil
}
