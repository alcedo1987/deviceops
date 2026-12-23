// Package releasereview projects signed evidence from the private recovery lab.
// The HTTP process can only read the authority, and never admits an operation.
package releasereview

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"

	"io"

	"strings"
	"time"
	"unicode/utf8"
)

const (
	m1Domain    = "DEVICEOPS-P5-WP1-RELEASE-MANIFEST-V1\x00"
	m3Domain    = "DeviceOps-M3-local-manifest-v1\x00"
	m3Envelope  = "DeviceOps-M3-local-envelope-v1\x00"
	m1Schema    = "deviceops.p5.wp1.release-manifest.v1"
	m3Schema    = "deviceops.p5.m3.release.v1"
	maxOriginal = 64 << 10
	maxOrdinal  = contract.MaxOrdinal
)

var ErrHidden = contract.ErrHidden

func ValidID(value string) bool  { return contract.ValidID(value) }
func ValidSHA(value string) bool { return contract.ValidSHA(value) }

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func decode(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > maxOriginal || !utf8.Valid(raw) {
		return ErrHidden
	}
	// Reject duplicate keys (including case aliases). A valid signature over an
	// ambiguous document must not let two consumers bind different identities.
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := jsonValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrHidden
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value)
}

func jsonValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return ErrHidden
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		keys := map[string]bool{}
		for d.More() {
			token, err = d.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return ErrHidden
			}
			// Reject duplicates even when encoding/json recognizes their case aliases.
			key = strings.ToLower(key)
			if keys[key] {
				return ErrHidden
			}
			keys[key] = true
			if err = jsonValue(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err = jsonValue(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

type Scope = contract.Scope

type Reference = contract.Reference

type Object = contract.Object

type CatalogEntry = contract.CatalogEntry

type root struct {
	Scope      Scope
	KeyID      string
	Public     []byte
	Edge       []byte
	Observer   []byte
	NotBefore  time.Time
	ExpiresAt  time.Time
	LabelKey   string
	LabelValue string
}

type original struct {
	Reference
	Sequence  int64
	Raw       []byte
	Signature []byte
}

type binding struct {
	Path      string
	SHA256    string
	ByteCount int64
}

func (b binding) valid() bool {
	return ValidSHA(b.SHA256) && b.ByteCount > 0 && b.ByteCount <= maxOrdinal
}

type wp1Manifest struct {
	Schema, ReleaseID, KeyID                 string
	Scope                                    Scope
	Revision, Sequence, NotBefore, ExpiresAt int64
	PairLock, SupportMatrix, EvidenceIndex   binding
	Artifacts                                []struct {
		Kind, Version, Profile, ABI, NativeSignature, MinBuild string
		Capabilities                                           []string
		Payload, SBOM, Provenance, Closure                     binding
	}
}

type m3Manifest struct {
	Schema, Track, Role, Profile        string
	Sequence                            int64
	Archive, SBOM, Gateway, GatewaySBOM string
}

func (r root) validAt(now time.Time) bool {
	return (r.Scope.Environment == "offline" || r.Scope.Environment == "lab") &&
		ValidID(r.Scope.Tenant) && ValidID(r.Scope.Track) && ValidID(r.Scope.Profile) &&
		ValidID(r.KeyID) && len(r.Public) == ed25519.PublicKeySize && !r.NotBefore.IsZero() &&
		!now.Before(r.NotBefore) && now.Before(r.ExpiresAt)
}

func verified(pub []byte, domain string, raw, signature []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(raw) <= maxOriginal &&
		len(signature) == ed25519.SignatureSize && ed25519.Verify(pub, append([]byte(domain), raw...), signature)
}

func verifyManifest(o original, r root, now time.Time) (CatalogEntry, error) {
	var tag struct{ Schema string }
	if !r.validAt(now) || !o.Reference.Valid() || o.Sequence <= 0 || o.Sequence > maxOrdinal ||
		len(o.Raw) > maxOriginal || digest(o.Raw) != o.SHA || json.Unmarshal(o.Raw, &tag) != nil {
		return CatalogEntry{}, ErrHidden
	}
	entry := CatalogEntry{Reference: o.Reference, Sequence: o.Sequence, Scope: r.Scope, Signer: r.KeyID,
		NotBefore: r.NotBefore, ExpiresAt: r.ExpiresAt, Schema: tag.Schema}
	switch tag.Schema {
	case m1Schema:
		var doc wp1Manifest
		if !verified(r.Public, m1Domain, o.Raw, o.Signature) || decode(o.Raw, &doc) != nil ||
			doc.ReleaseID != o.ID || doc.Revision != o.Revision || doc.Sequence != o.Sequence || doc.KeyID != r.KeyID ||
			doc.Scope.Profile != "" || doc.Scope.Environment != r.Scope.Environment || doc.Scope.Tenant != r.Scope.Tenant ||
			doc.Scope.Track != r.Scope.Track || doc.NotBefore < 0 || doc.ExpiresAt > maxOrdinal ||
			!doc.PairLock.valid() || !doc.SupportMatrix.valid() || !doc.EvidenceIndex.valid() ||
			len(doc.Artifacts) < 1 || len(doc.Artifacts) > 24 {
			return CatalogEntry{}, ErrHidden
		}
		if start := time.Unix(doc.NotBefore, 0).UTC(); start.After(entry.NotBefore) {
			entry.NotBefore = start
		}
		if end := time.Unix(doc.ExpiresAt, 0).UTC(); end.Before(entry.ExpiresAt) {
			entry.ExpiresAt = end
		}
		entry.Role = "candidate"
		entry.PairSHA = doc.PairLock.SHA256
		entry.Objects = []Object{{"pair-lock", doc.PairLock.SHA256, doc.PairLock.ByteCount},
			{"support-matrix", doc.SupportMatrix.SHA256, doc.SupportMatrix.ByteCount},
			{"evidence-index", doc.EvidenceIndex.SHA256, doc.EvidenceIndex.ByteCount}}
		for _, artifact := range doc.Artifacts {
			if !ValidID(artifact.Kind) || !ValidID(artifact.Profile) {
				return CatalogEntry{}, ErrHidden
			}
			for _, item := range []struct {
				name string
				ref  binding
			}{
				{"payload", artifact.Payload}, {"sbom", artifact.SBOM}, {"provenance", artifact.Provenance}, {"closure", artifact.Closure},
			} {
				if !item.ref.valid() {
					return CatalogEntry{}, ErrHidden
				}
				entry.Objects = append(entry.Objects, Object{artifact.Kind + "/" + artifact.Profile + "/" + item.name, item.ref.SHA256, item.ref.ByteCount})
			}
		}
	case m3Schema:
		var doc m3Manifest
		if !verified(r.Public, m3Domain, o.Raw, o.Signature) || decode(o.Raw, &doc) != nil ||
			r.Scope.Environment != "lab" || doc.Track != "local-test" || doc.Track != r.Scope.Track || doc.Profile != r.Scope.Profile ||
			(doc.Role != "forward" && doc.Role != "rollback") || o.ID != "m3-"+doc.Role+"-"+o.SHA[:16] || doc.Sequence != o.Sequence ||
			o.Revision != o.Sequence {
			return CatalogEntry{}, ErrHidden
		}
		entry.Role = doc.Role
		entry.PairSHA = o.SHA // The M3 original binds these four exact digests.
		entry.Objects = []Object{{"agent", doc.Archive, 0}, {"agent-sbom", doc.SBOM, 0},
			{"gateway", doc.Gateway, 0}, {"gateway-sbom", doc.GatewaySBOM, 0}}
		for _, item := range entry.Objects {
			if !ValidSHA(item.SHA) {
				return CatalogEntry{}, ErrHidden
			}
		}
	default:
		return CatalogEntry{}, ErrHidden
	}
	if now.Before(entry.NotBefore) || !now.Before(entry.ExpiresAt) {
		return CatalogEntry{}, ErrHidden
	}
	return entry, nil
}
