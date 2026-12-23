//go:build !deviceops_core

package server

import (
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
)

func checkProposal(raw []byte, id, action, digest string) error {
	_, err := labrecovery.ReadProposal(raw, id, action, digest)
	return err
}
