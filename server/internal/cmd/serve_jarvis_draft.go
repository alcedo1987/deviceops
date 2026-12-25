package cmd

import (
	"encoding/base64"
	"errors"
	"os"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/server"
)

func loadJarvisDraftPreviewKey() (*[32]byte, error) {
	encoded := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_DRAFT_PREVIEW_KEY"))
	if encoded == "" {
		if path := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_DRAFT_PREVIEW_KEY_FILE")); path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, errors.New("Jarvis Draft preview key file is unreadable")
			}
			encoded = strings.TrimSpace(string(data))
		}
	}
	if encoded == "" {
		return nil, nil
	}
	// Provision a random key exclusively for preview-proof signing. Instances
	// may share it. Changing the key invalidates outstanding previews.
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("Jarvis Draft preview requires its own 32-byte base64 key")
	}
	key := [32]byte(raw)
	return &key, nil
}

func configureJarvisDraft(srv *server.Server) error {
	key, err := loadJarvisDraftPreviewKey()
	if err != nil || key == nil {
		return err
	}
	caller, err := jarvisquery.OpenAIToolCallerFromEnv()
	if err != nil || caller == nil {
		return errors.New("Jarvis Draft preview planner is unavailable")
	}
	return srv.EnableJarvisActionDraftPreview(jarvisquery.NewDraftPlanner(caller), *key)
}
