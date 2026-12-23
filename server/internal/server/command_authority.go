package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func commandActor(r *http.Request) store.CommandActor {
	if u := UserFromContext(r); u != nil && !isShare(r) {
		return store.CommandActor{UserID: u.ID, SessionDigest: credentialDigest(r)}
	}
	return store.CommandActor{}
}

func ordinaryCommandHint(ctx context.Context, st store.Store, id, token string) bool {
	pending, err := st.GetPendingCommands(id)
	if err != nil {
		return false
	}
	pg, ok := st.(*store.PGStore)
	if !ok {
		return len(pending) > 0
	}
	strict, _ := ctx.Value(strictEnrollmentCommandContext{}).(bool)
	for _, cmd := range pending {
		if !ordinaryCommandCandidate(cmd.CommandType) {
			continue
		}
		if strict {
			if !strictCommandTypeAllowed(cmd.CommandType) || cmd.Status != device.CommandStatusPending || cmd.SentAt != nil {
				continue
			}
			named, err := pg.CommandHasAuthority(ctx, cmd.CommandID)
			if err != nil {
				return false
			}
			if !named {
				// The explicitly isolated enrolled lab has an independent
				// config probe protocol with its own claim and receipt.
				ok, _, _, err := recheckCommandDelivery(st, id, cmd.CommandType, cmd.PayloadJSON)
				if ok && err == nil {
					return true
				}
				continue
			}
		}

		row, err := pg.InspectCommandDelivery(ctx, id, token, cmd.CommandID, false, evaluateAuthorizedCommand)
		if err != nil {
			return false
		}
		if row != nil {
			return true
		}
	}
	return false
}

func ordinaryCommandCandidate(kind string) bool {
	return kind != store.StrictDownload && !isOTACommandType(kind) && !isTerminalFileCommandType(kind) && !isTerminalConfigCommandType(kind)
}

func commandFrame(cmd device.Command) *v1.Command {
	return &v1.Command{
		CommandId: cmd.CommandID, DeviceId: cmd.DeviceID, CommandType: cmd.CommandType,
		PayloadJson: cmd.PayloadJSON, IssuedAt: cmd.IssuedAt, TimeoutSeconds: cmd.TimeoutSeconds,
	}
}

func commandHTTPDeviceToken(r *http.Request) string {
	tokens := r.Header.Values(deviceTokenMetadataKey)
	if len(tokens) == 1 {
		return tokens[0]
	}
	return ""
}

func normalizedCommandOutcome(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "completed", "ok", "success":
		return device.CommandStatusCompleted
	case "failed", "error", "failure":
		return device.CommandStatusFailed
	case "rejected":
		return device.CommandStatusRejected
	case "timeout":
		return device.CommandStatusTimeout
	default:
		return ""
	}
}

func recordCommandSend(ctx context.Context, pg *store.PGStore, id string, sent bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := pg.RecordCommandDelivery(ctx, id, sent); err != nil {
		log.Printf("[CmdStream] command send outcome could not be recorded: command=%s err=%v", id, err)
	}
}

func commandReceiptDenied(err error) bool {
	return errors.Is(err, store.ErrStrictCommandNotOwned) || errors.Is(err, store.ErrStrictEnrollmentInactive) ||
		errors.Is(err, store.ErrStrictCommandNotDispatched) || errors.Is(err, store.ErrStrictCommandNotDeliverable)
}
