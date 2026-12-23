//go:build deviceops_core

package cmd

import (
	"context"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/spf13/cobra"
)

func labStore(ctx context.Context, lab, dsn string, explicitDSN bool) (string, error) {
	return "", errors.New("lab recovery requires a full build")
}
func configureLabs(cmd *cobra.Command, httpSrv *server.Server, lab string) func() {
	return func() {}
}
