package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

func checkCommandMaintenanceLogin(cmd *cobra.Command, _ []string) error {
	pg, ok := Store.(*store.PGStore)
	if !ok {
		return store.ErrCommandMaintenanceLogin
	}
	return pg.CheckCommandMaintenanceLogin(cmd.Context())
}

func createOrdinaryCommand(ctx context.Context, command device.Command) error {
	pg, ok := Store.(*store.PGStore)
	if !ok {
		return store.ErrCommandMaintenanceLogin
	}
	var action string
	switch command.CommandType {
	case device.CommandTypeReboot:
		action = "device.reboot"
	case device.CommandTypeUpdateConfig:
		action = "config.confirm"
	case device.CommandTypeUpgradeApp, device.CommandTypeCheckLocalApk:
		action = "release.lifecycle"
	default:
		return store.ErrCommandAuthorityDenied
	}
	command.IssuedAt = time.Now().UnixMilli()
	return pg.QueueMaintenanceCommand(ctx, command, action, checkOrdinaryCommandCapability)
}

func checkOrdinaryCommandCapability(dev *device.Device, command device.Command) error {
	cfg, err := capability.ConfigFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("capability policy config: %w", err)
	}
	observer, err := capability.NewObserver(prometheus.DefaultRegisterer, Logger.Printf, cfg.Enforcement)
	if err != nil {
		return err
	}
	gate, err := capability.NewCommandGate(cfg, observer)
	if err != nil {
		return err
	}
	decision, applies, allowed := gate.AllowsOrdinary(command.CommandType, capability.Facts{
		Platform:               dev.Platform,
		SupportedFeatures:      dev.Capabilities.SupportedFeatures,
		CapabilitiesReceivedAt: dev.CapabilitiesReceivedAt,
	}, time.Now())
	if !applies {
		return fmt.Errorf("command %s is not an ordinary command", command.CommandType)
	}
	if !allowed {
		return &capability.CommandDeniedError{Decision: decision}
	}
	return nil
}
