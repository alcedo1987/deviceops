package store

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLLMAPIKeyEncryptionAndAADIsolation(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	const secret = "sk-synthetic-test-token-987654"
	ct1, err := encryptLLMAPIKey(key, llmPlannerKeyAAD, secret)
	if err != nil {
		t.Fatal(err)
	}
	ct2, err := encryptLLMAPIKey(key, llmPlannerKeyAAD, secret)
	if err != nil {
		t.Fatal(err)
	}
	if string(ct1) == string(ct2) {
		t.Fatal("random nonces must produce distinct ciphertexts")
	}
	got, err := decryptLLMAPIKey(key, llmPlannerKeyAAD, ct1)
	if err != nil || got != secret {
		t.Fatalf("round-trip failed: got=%q err=%v", got, err)
	}
	// Cross-field AAD substitution must fail.
	if _, err := decryptLLMAPIKey(key, llmEmbeddingKeyAAD, ct1); !errors.Is(err, ErrLLMSettingsDecryptFailed) {
		t.Fatalf("expected AAD mismatch failure, got %v", err)
	}
	// Wrong key must fail.
	wrongKey := make([]byte, 32)
	wrongKey[0] = key[0] ^ 0xff
	if _, err := decryptLLMAPIKey(wrongKey, llmPlannerKeyAAD, ct1); !errors.Is(err, ErrLLMSettingsDecryptFailed) {
		t.Fatalf("expected wrong-key failure, got %v", err)
	}
}

func TestMaskLLMAPIKey(t *testing.T) {
	cases := map[string]string{
		"":                        "",
		"   ":                     "",
		"short":                   "****",
		"12345678":                "****",
		"sk-abcdefgh1234":         "sk-****1234",
		"or-v1-secret-token-9999": "or-****9999",
	}
	for in, want := range cases {
		if got := MaskLLMAPIKey(in); got != want {
			t.Fatalf("MaskLLMAPIKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestLoadLLMSettingsMasterKey(t *testing.T) {
	t.Setenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY", "")
	t.Setenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE", "")
	if k, ok, err := LoadLLMSettingsMasterKey(); k != nil || ok || err != nil {
		t.Fatalf("empty env should return disabled: %v %v %v", k, ok, err)
	}

	raw := make([]byte, 32)
	raw[0] = 7
	encoded := base64.StdEncoding.EncodeToString(raw)

	keyFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte(encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE", keyFile)
	got, ok, err := LoadLLMSettingsMasterKey()
	if err != nil || !ok || len(got) != 32 || got[0] != 7 {
		t.Fatalf("file key failed: ok=%v err=%v len=%d", ok, err, len(got))
	}

	t.Setenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY", "not-valid-base64")
	if _, ok, err := LoadLLMSettingsMasterKey(); ok || !errors.Is(err, ErrLLMSettingsKeyInvalid) {
		t.Fatalf("invalid env key must error: ok=%v err=%v", ok, err)
	}
}
