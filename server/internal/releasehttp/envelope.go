//go:build darwin || linux

package releasehttp

import (
	"bytes"
	"encoding/json"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

// Publish adapts the candidate outbox to the existing command envelope. The
// synthetic caller owns send. No production route is registered here.
func (l *Ledger) Publish(request, owner string, epoch uint64, send func(*v1.Command) error) (Command, bool, error) {
	if send == nil {
		return Command{}, false, ErrDenied
	}
	c, reserved, err := l.ReserveDispatch(ManagedStream, request, owner, epoch)
	if err != nil || !reserved {
		return c, false, err
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return c, true, err
	}
	envelope := &v1.Command{DeviceId: c.Target.Device, CommandId: c.Command, CommandType: c.Type, PayloadJson: string(payload)}
	// The absolute expiry in the versioned payload is authoritative. A send
	// failure leaves the original reservation in the frozen tail.
	return c, true, send(envelope)
}

func DecodeEnvelope(envelope *v1.Command) (Command, error) {
	var c Command
	if envelope == nil || envelope.GetCommandType() != CommandType || len(envelope.GetPayloadJson()) > 8192 ||
		json.Unmarshal([]byte(envelope.GetPayloadJson()), &c) != nil || c.Validate() != nil ||
		c.Command != envelope.GetCommandId() || c.Target.Device != envelope.GetDeviceId() {
		return Command{}, ErrDenied
	}
	encoded, err := json.Marshal(c)
	if err != nil || !bytes.Equal(encoded, []byte(envelope.GetPayloadJson())) {
		return Command{}, ErrDenied
	}
	return c, nil
}
