package server

import (
	"context"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const otaCommandType = "ota_v1"
const otaCarrierRequired = "OTA_CARRIER_REQUIRED"

func isOTACommandType(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), otaCommandType)
}

func otaCommandKnown(ctx context.Context, st store.Store, raw string) (bool, error) {
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil {
		return false, nil
	}
	ledger, ok := st.(interface {
		IsOTACommand(context.Context, string) (bool, error)
	})
	if !ok {
		return false, nil
	}
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	return ledger.IsOTACommand(short, id.String())
}
