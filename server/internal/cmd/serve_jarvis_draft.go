package cmd

import (
	"encoding/base64"
	"errors"
	"os"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/server"
)

func configureJarvisDraft(srv *server.Server) error {
	encoded := os.Getenv("DEVICEOPS_JARVIS_DRAFT_PREVIEW_KEY")
	if encoded == "" {
		return nil
	}
	// Provision a random key exclusively for preview-proof signing. Instances
	// may share it. Changing the key invalidates outstanding previews.
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return errors.New("Jarvis Draft preview requires its own 32-byte base64 key")
	}
	caller, err := jarvisquery.OpenAIToolCallerFromEnv()
	if err != nil || caller == nil {
		return errors.New("Jarvis Draft preview planner is unavailable")
	}
	return srv.EnableJarvisActionDraftPreview(jarvisquery.NewDraftPlanner(caller), [32]byte(raw))
}
