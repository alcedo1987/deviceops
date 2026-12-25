package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

const (
	llmPlannerKeyAAD   = "deviceops:jarvis.llm_settings:planner_api_key"
	llmEmbeddingKeyAAD = "deviceops:jarvis.llm_settings:embedding_api_key"
)

var (
	ErrLLMSettingsConflict      = errors.New("llm settings revision conflict")
	ErrLLMSettingsKeyMissing    = errors.New("llm settings encryption key is unavailable")
	ErrLLMSettingsKeyInvalid    = errors.New("llm settings encryption key must be 32-byte base64")
	ErrLLMSettingsDecryptFailed = errors.New("failed to decrypt stored llm api key")
)

// JarvisLLMSettingsRecord holds the persisted singleton AI model configuration.
type JarvisLLMSettingsRecord struct {
	PlannerEnabled    bool
	PlannerProvider   string
	PlannerBaseURL    string
	PlannerModel      string
	PlannerAPIKey     string // plaintext in memory only; never persisted or serialized raw
	PlannerAPIKeyHint string
	HasPlannerAPIKey  bool

	EmbeddingEnabled    bool
	EmbeddingProvider   string
	EmbeddingBaseURL    string
	EmbeddingModel      string
	EmbeddingAPIKey     string // plaintext in memory only; never persisted or serialized raw
	EmbeddingAPIKeyHint string
	HasEmbeddingAPIKey  bool

	Revision  int64
	UpdatedBy string
	UpdatedAt time.Time
}

// JarvisLLMSettingsWrite carries a validated settings update from an admin.
type JarvisLLMSettingsWrite struct {
	ExpectedRevision int64

	PlannerEnabled     bool
	PlannerProvider    string
	PlannerBaseURL     string
	PlannerModel       string
	PlannerAPIKey      string
	KeepPlannerKey     bool
	ClearPlannerKey    bool

	EmbeddingEnabled   bool
	EmbeddingProvider  string
	EmbeddingBaseURL   string
	EmbeddingModel     string
	EmbeddingAPIKey    string
	KeepEmbeddingKey   bool
	ClearEmbeddingKey  bool

	ActorID       string
	ActorUsername string
	AuditSummary  map[string]any
}

// LoadLLMSettingsMasterKey loads the 32-byte AES-256-GCM master key from
// DEVICEOPS_CONFIG_ENCRYPTION_KEY (base64) or DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE.
// Returns (nil, false, nil) when neither is configured.
func LoadLLMSettingsMasterKey() ([]byte, bool, error) {
	raw := strings.TrimSpace(os.Getenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY"))
	if raw == "" {
		if path := strings.TrimSpace(os.Getenv("DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE")); path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, false, ErrLLMSettingsKeyInvalid
			}
			raw = strings.TrimSpace(string(data))
		}
	}
	if raw == "" {
		return nil, false, nil
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return nil, false, ErrLLMSettingsKeyInvalid
	}
	return decoded, true, nil
}

// MaskLLMAPIKey returns a safe display hint without exposing the raw secret.
func MaskLLMAPIKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 8 {
		return "****"
	}
	prefix := trimmed[:3]
	for i := 0; i < len(prefix); i++ {
		if prefix[i] < 0x21 || prefix[i] > 0x7e {
			return "****" + trimmed[len(trimmed)-4:]
		}
	}
	return prefix + "****" + trimmed[len(trimmed)-4:]
}

func encryptLLMAPIKey(masterKey []byte, aad, plaintext string) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, ErrLLMSettingsKeyMissing
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plaintext), []byte(aad)), nil
}

func decryptLLMAPIKey(masterKey []byte, aad string, ciphertext []byte) (string, error) {
	if len(ciphertext) == 0 {
		return "", nil
	}
	if len(masterKey) != 32 {
		return "", ErrLLMSettingsKeyMissing
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", ErrLLMSettingsDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrLLMSettingsDecryptFailed
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return "", ErrLLMSettingsDecryptFailed
	}
	nonce := ciphertext[:gcm.NonceSize()]
	body := ciphertext[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, body, []byte(aad))
	if err != nil {
		return "", ErrLLMSettingsDecryptFailed
	}
	return string(plain), nil
}

// GetJarvisLLMSettings reads the persisted LLM settings row and decrypts stored
// keys when masterKey is provided.
func (s *PGStore) GetJarvisLLMSettings(ctx context.Context, masterKey []byte) (JarvisLLMSettingsRecord, error) {
	var rec JarvisLLMSettingsRecord
	var plannerEnc, embeddingEnc []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT planner_enabled, planner_provider, planner_base_url, planner_model,
		       planner_api_key_enc, planner_api_key_hint,
		       embedding_enabled, embedding_provider, embedding_base_url, embedding_model,
		       embedding_api_key_enc, embedding_api_key_hint,
		       revision, updated_by, updated_at
		FROM jarvis.llm_settings
		WHERE id = 1
	`).Scan(
		&rec.PlannerEnabled, &rec.PlannerProvider, &rec.PlannerBaseURL, &rec.PlannerModel,
		&plannerEnc, &rec.PlannerAPIKeyHint,
		&rec.EmbeddingEnabled, &rec.EmbeddingProvider, &rec.EmbeddingBaseURL, &rec.EmbeddingModel,
		&embeddingEnc, &rec.EmbeddingAPIKeyHint,
		&rec.Revision, &rec.UpdatedBy, &rec.UpdatedAt,
	)
	if err != nil {
		return JarvisLLMSettingsRecord{}, err
	}
	rec.HasPlannerAPIKey = len(plannerEnc) > 0
	rec.HasEmbeddingAPIKey = len(embeddingEnc) > 0
	if len(plannerEnc) > 0 && len(masterKey) == 32 {
		plain, decErr := decryptLLMAPIKey(masterKey, llmPlannerKeyAAD, plannerEnc)
		if decErr != nil {
			return JarvisLLMSettingsRecord{}, decErr
		}
		rec.PlannerAPIKey = plain
	}
	if len(embeddingEnc) > 0 && len(masterKey) == 32 {
		plain, decErr := decryptLLMAPIKey(masterKey, llmEmbeddingKeyAAD, embeddingEnc)
		if decErr != nil {
			return JarvisLLMSettingsRecord{}, decErr
		}
		rec.EmbeddingAPIKey = plain
	}
	return rec, nil
}

// SaveJarvisLLMSettings updates the singleton LLM settings atomically with
// optimistic revision checking and appends a sanitized audit record.
func (s *PGStore) SaveJarvisLLMSettings(ctx context.Context, masterKey []byte, in JarvisLLMSettingsWrite) (JarvisLLMSettingsRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisLLMSettingsRecord{}, err
	}
	defer tx.Rollback()

	var currentRev int64
	var curPlannerEnc, curEmbeddingEnc []byte
	var curPlannerHint, curEmbeddingHint string
	if err := tx.QueryRowContext(ctx, `
		SELECT revision, planner_api_key_enc, planner_api_key_hint,
		       embedding_api_key_enc, embedding_api_key_hint
		FROM jarvis.llm_settings
		WHERE id = 1
		FOR UPDATE
	`).Scan(&currentRev, &curPlannerEnc, &curPlannerHint, &curEmbeddingEnc, &curEmbeddingHint); err != nil {
		return JarvisLLMSettingsRecord{}, err
	}
	if in.ExpectedRevision > 0 && currentRev != in.ExpectedRevision {
		return JarvisLLMSettingsRecord{}, ErrLLMSettingsConflict
	}

	nextPlannerEnc, nextPlannerHint, plannerKeyChanged, err := resolveKeyUpdate(
		masterKey, llmPlannerKeyAAD, curPlannerEnc, curPlannerHint,
		in.PlannerAPIKey, in.KeepPlannerKey, in.ClearPlannerKey,
	)
	if err != nil {
		return JarvisLLMSettingsRecord{}, err
	}
	nextEmbeddingEnc, nextEmbeddingHint, embeddingKeyChanged, err := resolveKeyUpdate(
		masterKey, llmEmbeddingKeyAAD, curEmbeddingEnc, curEmbeddingHint,
		in.EmbeddingAPIKey, in.KeepEmbeddingKey, in.ClearEmbeddingKey,
	)
	if err != nil {
		return JarvisLLMSettingsRecord{}, err
	}

	nextRev := currentRev + 1
	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, `
		UPDATE jarvis.llm_settings
		SET planner_enabled = $1,
		    planner_provider = $2,
		    planner_base_url = $3,
		    planner_model = $4,
		    planner_api_key_enc = $5,
		    planner_api_key_hint = $6,
		    embedding_enabled = $7,
		    embedding_provider = $8,
		    embedding_base_url = $9,
		    embedding_model = $10,
		    embedding_api_key_enc = $11,
		    embedding_api_key_hint = $12,
		    revision = $13,
		    updated_by = $14,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = 1
		RETURNING updated_at
	`,
		in.PlannerEnabled, in.PlannerProvider, in.PlannerBaseURL, in.PlannerModel,
		nullableBytes(nextPlannerEnc), nextPlannerHint,
		in.EmbeddingEnabled, in.EmbeddingProvider, in.EmbeddingBaseURL, in.EmbeddingModel,
		nullableBytes(nextEmbeddingEnc), nextEmbeddingHint,
		nextRev, in.ActorUsername,
	).Scan(&updatedAt); err != nil {
		return JarvisLLMSettingsRecord{}, err
	}

	summary := map[string]any{
		"revision":              nextRev,
		"planner_enabled":       in.PlannerEnabled,
		"planner_provider":      in.PlannerProvider,
		"planner_base_url":      in.PlannerBaseURL,
		"planner_model":         in.PlannerModel,
		"planner_key_changed":   plannerKeyChanged,
		"planner_key_set":       len(nextPlannerEnc) > 0,
		"embedding_enabled":     in.EmbeddingEnabled,
		"embedding_provider":    in.EmbeddingProvider,
		"embedding_base_url":    in.EmbeddingBaseURL,
		"embedding_model":       in.EmbeddingModel,
		"embedding_key_changed": embeddingKeyChanged,
		"embedding_key_set":     len(nextEmbeddingEnc) > 0,
	}
	for k, v := range in.AuditSummary {
		summary[k] = v
	}
	rawSummary, _ := json.Marshal(summary)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO jarvis.llm_settings_audit (actor_id, actor_username, action, summary)
		VALUES ($1, $2, 'update', $3::jsonb)
	`, in.ActorID, in.ActorUsername, string(rawSummary)); err != nil {
		return JarvisLLMSettingsRecord{}, err
	}

	if err := tx.Commit(); err != nil {
		return JarvisLLMSettingsRecord{}, err
	}

	rec := JarvisLLMSettingsRecord{
		PlannerEnabled:      in.PlannerEnabled,
		PlannerProvider:     in.PlannerProvider,
		PlannerBaseURL:      in.PlannerBaseURL,
		PlannerModel:        in.PlannerModel,
		PlannerAPIKeyHint:   nextPlannerHint,
		HasPlannerAPIKey:    len(nextPlannerEnc) > 0,
		EmbeddingEnabled:    in.EmbeddingEnabled,
		EmbeddingProvider:   in.EmbeddingProvider,
		EmbeddingBaseURL:    in.EmbeddingBaseURL,
		EmbeddingModel:      in.EmbeddingModel,
		EmbeddingAPIKeyHint: nextEmbeddingHint,
		HasEmbeddingAPIKey:  len(nextEmbeddingEnc) > 0,
		Revision:            nextRev,
		UpdatedBy:           in.ActorUsername,
		UpdatedAt:           updatedAt,
	}
	if len(nextPlannerEnc) > 0 && len(masterKey) == 32 {
		plain, decErr := decryptLLMAPIKey(masterKey, llmPlannerKeyAAD, nextPlannerEnc)
		if decErr != nil {
			return JarvisLLMSettingsRecord{}, decErr
		}
		rec.PlannerAPIKey = plain
	}
	if len(nextEmbeddingEnc) > 0 && len(masterKey) == 32 {
		plain, decErr := decryptLLMAPIKey(masterKey, llmEmbeddingKeyAAD, nextEmbeddingEnc)
		if decErr != nil {
			return JarvisLLMSettingsRecord{}, decErr
		}
		rec.EmbeddingAPIKey = plain
	}
	return rec, nil
}

// AppendJarvisLLMSettingsAudit records a sanitized connectivity probe event.
func (s *PGStore) AppendJarvisLLMSettingsAudit(ctx context.Context, actorID, actorUsername, action string, summary map[string]any) error {
	if actorID == "" {
		return nil
	}
	rawSummary, _ := json.Marshal(summary)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO jarvis.llm_settings_audit (actor_id, actor_username, action, summary)
		VALUES ($1, $2, $3, $4::jsonb)
	`, actorID, actorUsername, action, string(rawSummary))
	return err
}

func resolveKeyUpdate(masterKey []byte, aad string, curEnc []byte, curHint, newPlain string, keep, clear bool) ([]byte, string, bool, error) {
	if clear {
		return nil, "", len(curEnc) > 0, nil
	}
	if newPlain != "" {
		enc, err := encryptLLMAPIKey(masterKey, aad, newPlain)
		if err != nil {
			return nil, "", false, err
		}
		return enc, MaskLLMAPIKey(newPlain), true, nil
	}
	if keep {
		return curEnc, curHint, false, nil
	}
	return nil, "", len(curEnc) > 0, nil
}

func nullableBytes(v []byte) any {
	if len(v) == 0 {
		return sql.NullString{}
	}
	return v
}
