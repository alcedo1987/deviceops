package store

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestJarvisCanonicalSignatureBinding(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := JarvisManifest{Track: "test", KeyID: "publisher", Sequence: 5}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(private, append([]byte(JarvisManifestDomain), raw...))
	var parsed JarvisManifest
	if !decodeJarvisSigned(raw, &parsed) || parsed != m || !verifyJarvisSignature(public, raw, sig, JarvisManifestDomain) {
		t.Fatal("valid original was rejected")
	}
	if verifyJarvisSignature(public, raw, sig, JarvisWithdrawalDomain) {
		t.Fatal("signature was accepted in a different domain")
	}
	ambiguous := append([]byte(`{"sequence":4,`), raw[1:]...)
	if decodeJarvisSigned(ambiguous, &parsed) {
		t.Fatal("duplicate signed keys were accepted")
	}
}
