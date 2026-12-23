package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	durableCommandNotDeliverableReason = "COMMAND_NOT_DELIVERABLE"
	durableReleaseNotDeliverableReason = "RELEASE_NOT_DELIVERABLE"
)

func deviceCapabilityFacts(dev *device.Device) capability.Facts {
	if dev == nil {
		return capability.Facts{}
	}
	return capability.Facts{
		Platform:               dev.Platform,
		SupportedFeatures:      dev.Capabilities.SupportedFeatures,
		CapabilitiesReceivedAt: dev.CapabilitiesReceivedAt,
	}
}

func deviceLifecycleFacts(dev *device.Device) capability.Facts {
	facts := deviceCapabilityFacts(dev)
	if strings.TrimSpace(facts.Platform) == "" && dev != nil {
		facts.Platform = dev.Type
	}
	return facts
}

func newOrdinaryCommandGate() (*capability.CommandGate, error) {
	cfg, err := capability.ConfigFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	observer, err := capability.NewObserver(prometheus.DefaultRegisterer, log.Printf, cfg.Enforcement)
	if err != nil {
		return nil, err
	}
	return capability.NewCommandGate(cfg, observer)
}

func newLifecycleGate() (*capability.LifecycleGate, error) {
	cfg, err := capability.ConfigFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	observer, err := capability.NewObserver(prometheus.DefaultRegisterer, log.Printf, cfg.Enforcement)
	if err != nil {
		return nil, err
	}
	return capability.NewLifecycleGate(cfg, observer)
}

func evaluateLifecycleAction(dev *device.Device, action capability.Action) (capability.Decision, bool, error) {
	gate, err := newLifecycleGate()
	if err != nil {
		return capability.Decision{}, false, err
	}
	decision, allowed := gate.Allows(action, deviceLifecycleFacts(dev), time.Now())
	if action == capability.ActionRemoteDesktopVNC {
		var pilotFlag string
		defaultEnabled := false
		switch decision.Platform {
		case capability.PlatformMacOS:
			pilotFlag = "RD_MACOS_ASSISTANCE_ENABLED"
		case capability.PlatformLinux:
			pilotFlag = "RD_LINUX_X11_ASSISTANCE_ENABLED"
			defaultEnabled = true
		case capability.PlatformAndroid:
			if hasAndroidRemoteAssistance(dev) {
				pilotFlag = "RD_ANDROID_ASSISTANCE_ENABLED"
			}
		}
		if value, configured := os.LookupEnv(pilotFlag); pilotFlag != "" && (configured || !defaultEnabled) && value != "1" {
			decision.State = capability.StateUnsupported
			decision.Reason = "REMOTE_ASSISTANCE_DISABLED"
			decision.Eligible = false
		}
		// VNC requires a fresh runtime capability, even in audit mode.
		allowed = decision.ManifestMode == capability.ManifestAuthoritative && decision.Eligible
	}
	return decision, allowed, nil
}

func preflightOrdinaryCommand(dev *device.Device, commandType string) error {
	if isOTACommandType(commandType) {
		return errors.New(otaCarrierRequired)
	}
	if isTerminalConfigCommandType(commandType) {
		return errors.New(terminalConfigCarrierRequired)
	}
	if isTerminalFileCommandType(commandType) {
		return errors.New(terminalFileCarrierRequired)
	}
	class, _ := capability.ClassifyCommand(commandType)
	if class != capability.CommandClassOrdinary {
		return nil
	}
	gate, err := newOrdinaryCommandGate()
	if err != nil {
		return fmt.Errorf("capability policy config: %w", err)
	}
	decision, _, allowed := gate.AllowsOrdinary(commandType, deviceCapabilityFacts(dev), time.Now())
	if !allowed {
		return &capability.CommandDeniedError{Decision: decision}
	}
	return nil
}

// recheckCommandDelivery separates capability support from transport readiness.
// Release/install commands use the S3 lifecycle gate; firmware keeps its
// existing four-condition evaluator and is never relaxed by ordinary audit mode.
func recheckCommandDelivery(st store.Store, deviceID, commandType, payloadJSON string) (bool, capability.Action, string, error) {
	if isOTACommandType(commandType) {
		return false, "", otaCarrierRequired, nil
	}
	if isTerminalConfigCommandType(commandType) {
		return false, "", terminalConfigCarrierRequired, nil
	}
	if isTerminalFileCommandType(commandType) {
		return false, "", terminalFileCarrierRequired, nil
	}
	_, action := capability.ClassifyCommand(commandType)
	if device.IsTaskLabDevice(deviceID) {
		return false, action, "TASK_ORCHESTRATION_REQUIRED", nil
	}
	dev, err := st.GetDevice(deviceID)
	if err != nil {
		return false, action, "", err
	}
	return evaluateCommandDelivery(dev, commandType, payloadJSON)
}

func evaluateAuthorizedCommand(dev *device.Device, cmd device.Command) error {
	allowed, action, reason, err := evaluateCommandDelivery(dev, cmd.CommandType, cmd.PayloadJSON)
	if err != nil {
		return err
	}
	if !allowed {
		return &capability.CommandDeniedError{Decision: capability.Decision{Action: action, Reason: reason}}
	}
	return nil
}

func evaluateCommandDelivery(dev *device.Device, commandType, payloadJSON string) (bool, capability.Action, string, error) {
	class, action := capability.ClassifyCommand(commandType)
	switch class {
	case capability.CommandClassFirmware:
		decision := EvaluateConfiguredFirmwareEligibility(*dev)
		return decision.Eligible, capability.ActionFirmware, decision.Reason, nil
	case capability.CommandClassSpecialized:
		actions, err := specializedCommandActions(commandType, payloadJSON)
		if err != nil {
			return false, "", "", err
		}
		gate, err := newLifecycleGate()
		if err != nil {
			return false, "", "", err
		}
		for _, action := range actions {
			decision, allowed := gate.Allows(action, deviceLifecycleFacts(dev), time.Now())
			if !allowed {
				return false, action, decision.Reason, nil
			}
		}
		return true, "", "", nil
	default:
		gate, err := newOrdinaryCommandGate()
		if err != nil {
			return false, action, "", err
		}
		decision, _, allowed := gate.AllowsOrdinary(commandType, deviceCapabilityFacts(dev), time.Now())
		return allowed, decision.Action, decision.Reason, nil
	}
}

// recheckDurableCommandCarrier closes the gap between a pending/sent snapshot
// and the transport send. A capability deny may have atomically rejected the
// command and terminalized its release after the snapshot was read. Direct
// gRPC commands are allowed to have no persisted command row, but a release
// carrier still cannot revive an already-terminal release device.
func recheckDurableCommandCarrier(st store.Store, cmd device.Command) (string, error) {
	class, action := capability.ClassifyCommand(cmd.CommandType)
	if action == capability.ActionCommandReboot || class == capability.CommandClassFirmware || class == capability.CommandClassSpecialized {
		if source, ok := st.(interface {
			IsOTAFixtureDevice(context.Context, string) (bool, error)
		}); ok {
			ctx, cancel := context.WithTimeout(context.Background(), terminalFileIOTimeout)
			defer cancel()
			fixture, err := source.IsOTAFixtureDevice(ctx, cmd.DeviceID)
			if fixture || err != nil {
				return "OTA_FIXTURE_LEGACY_DISPATCH_BLOCKED", err
			}
		}
	}
	if known, err := otaCommandKnown(context.Background(), st, cmd.CommandID); known || err != nil {
		return otaCarrierRequired, err
	}
	persisted, err := findPersistedCommandCarrier(st, cmd)
	if err != nil {
		return "", err
	}
	if persisted != nil {
		if persisted.DeviceID != cmd.DeviceID || persisted.CommandID != cmd.CommandID || persisted.CommandType != cmd.CommandType {
			return "", fmt.Errorf("persisted command identity changed: id=%s command_id=%s", cmd.ID, cmd.CommandID)
		}
		if persisted.Status != device.CommandStatusPending && persisted.Status != device.CommandStatusSent {
			reason := strings.TrimSpace(persisted.ResultMessage)
			if reason == "" {
				reason = durableCommandNotDeliverableReason
			}
			return reason, nil
		}
	}

	if class != capability.CommandClassSpecialized {
		return "", nil
	}
	actions, err := specializedCommandActions(cmd.CommandType, cmd.PayloadJSON)
	if err != nil {
		return "", err
	}
	var payload struct {
		BatchID string `json:"batch_id"`
	}
	if err := json.Unmarshal([]byte(cmd.PayloadJSON), &payload); err != nil {
		return "", fmt.Errorf("parse release delivery carrier: %w", err)
	}
	if strings.TrimSpace(payload.BatchID) == "" {
		return "", nil
	}
	releaseDevice, err := st.GetReleaseBatchDevice(payload.BatchID, cmd.DeviceID)
	if err != nil {
		return "", fmt.Errorf("read release delivery carrier: %w", err)
	}
	terminal, known := releaseCarrierTerminal(releaseDevice.Status, actions)
	if !known {
		return "", fmt.Errorf("unknown release delivery status: %s", releaseDevice.Status)
	}
	if terminal {
		reason := strings.TrimSpace(releaseDevice.ErrorMessage)
		if reason == "" {
			reason = durableReleaseNotDeliverableReason
		}
		return reason, nil
	}
	return "", nil
}

func findPersistedCommandCarrier(st store.Store, cmd device.Command) (*device.Command, error) {
	var (
		persisted *device.Command
		err       error
	)
	if strings.TrimSpace(cmd.ID) != "" {
		persisted, err = st.GetCommand(cmd.ID)
	} else if strings.TrimSpace(cmd.CommandID) != "" {
		persisted, err = st.GetCommandByUUID(cmd.CommandID)
	} else {
		return nil, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read persisted command carrier: %w", err)
	}
	return persisted, nil
}

func releaseCarrierTerminal(status string, actions []capability.Action) (terminal, known bool) {
	switch status {
	case "download_failed", "install_failed", "cancelled", "installed":
		return true, true
	case "downloaded":
		for _, action := range actions {
			if action == capability.ActionReleaseInstallSilent || action == capability.ActionReleaseInstallAttended {
				return false, true
			}
		}
		return true, true
	case "pending", "ready", "retrying", store.ReleaseDeviceStatusNeedsAttended, "downloading", "installing":
		return false, true
	default:
		return false, false
	}
}

func specializedCommandActions(commandType, payloadJSON string) ([]capability.Action, error) {
	switch strings.ToLower(strings.TrimSpace(commandType)) {
	case "download_ready":
		var payload struct {
			InstallArgs string `json:"install_args"`
		}
		if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil {
			return nil, fmt.Errorf("parse download_ready payload: %w", err)
		}
		actions := []capability.Action{capability.ActionReleaseDownload}
		if strings.TrimSpace(payload.InstallArgs) != "" {
			actions = append(actions, capability.ActionReleaseInstallSilent)
		}
		return actions, nil
	case "install_attended":
		return []capability.Action{capability.ActionReleaseInstallAttended}, nil
	default:
		return nil, fmt.Errorf("unknown specialized command type: %s", commandType)
	}
}

func deliverAttendedInstall(st store.Store, connMgr *ConnectionManager, cmd *v1.Command) store.CommandDeliveryResult {
	allowed, action, reason, err := recheckCommandDelivery(st, cmd.DeviceId, cmd.CommandType, cmd.PayloadJson)
	if err != nil {
		return store.CommandDeliveryResult{Status: store.CommandDeliveryInternalError, Err: err}
	}
	if !allowed {
		if err := rejectCapabilityDeniedProto(st, cmd, action, reason); err != nil {
			return store.CommandDeliveryResult{Status: store.CommandDeliveryInternalError, Err: err}
		}
		return store.CommandDeliveryResult{Status: store.CommandDeliveryPolicyDenied, Reason: reason}
	}
	if connMgr == nil {
		return store.CommandDeliveryResult{Status: store.CommandDeliveryTransportUnavailable}
	}
	sent, err := connMgr.sendCommand(cmd.DeviceId, cmd)
	if err != nil {
		return store.CommandDeliveryResult{Status: store.CommandDeliveryTransportUnknown, Err: err}
	}
	if !sent {
		return store.CommandDeliveryResult{Status: store.CommandDeliveryTransportUnavailable}
	}
	return store.CommandDeliveryResult{Status: store.CommandDeliverySent}
}

func terminalizeReleaseCapabilityDeny(st store.Store, deviceID string, action capability.Action, payloadJSON, reason string) error {
	return applyReleaseCapabilityDeny(st, deviceID, action, payloadJSON, reason, "", "")
}

func applyReleaseCapabilityDeny(st store.Store, deviceID string, action capability.Action, payloadJSON, reason, commandID, commandUUID string) error {
	if action != capability.ActionReleaseDownload && action != capability.ActionReleaseInstallSilent && action != capability.ActionReleaseInstallAttended {
		return nil
	}
	var payload struct {
		BatchID string `json:"batch_id"`
	}
	if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil {
		return fmt.Errorf("release deny payload 解析失败: device=%s action=%s: %w", deviceID, action, err)
	}
	if strings.TrimSpace(payload.BatchID) == "" {
		return fmt.Errorf("release deny 缺少有效 batch_id: device=%s action=%s", deviceID, action)
	}
	status := "install_failed"
	if action == capability.ActionReleaseDownload {
		status = "download_failed"
	}
	_, err := st.ApplyReleaseCapabilityDeny(store.ReleaseCapabilityDenyRequest{
		DeviceID: deviceID, BatchID: payload.BatchID, FailureStatus: status,
		ErrorCode: "BUSINESS_ERROR", ErrorMessage: reason,
		CommandID: commandID, CommandUUID: commandUUID,
	})
	if err != nil {
		return fmt.Errorf("release capability deny transaction: %w", err)
	}
	return nil
}

func rejectCapabilityDeniedCommand(st store.Store, cmd device.Command, action capability.Action, reason string) error {
	if isReleaseCapabilityAction(action) {
		return applyReleaseCapabilityDeny(st, cmd.DeviceID, action, cmd.PayloadJSON, reason, cmd.ID, cmd.CommandID)
	}
	_, err := rejectPendingCommand(st, cmd, reason)
	return err
}

func rejectCapabilityDeniedProto(st store.Store, cmd *v1.Command, action capability.Action, reason string) error {
	if isReleaseCapabilityAction(action) {
		return applyReleaseCapabilityDeny(st, cmd.DeviceId, action, cmd.PayloadJson, reason, "", cmd.CommandId)
	}
	if cmd.CommandId == "" {
		return nil
	}
	_, err := rejectCommandByUUID(st, cmd.CommandId, reason)
	return err
}

func isReleaseCapabilityAction(action capability.Action) bool {
	return action == capability.ActionReleaseDownload || action == capability.ActionReleaseInstallSilent || action == capability.ActionReleaseInstallAttended
}

func rejectPendingCommand(st store.Store, cmd device.Command, reason string) (bool, error) {
	return rejectDeliverableCommand(st, cmd.ID, cmd.CommandID, reason)
}

func rejectCommandByUUID(st store.Store, commandID, reason string) (bool, error) {
	return rejectDeliverableCommand(st, "", commandID, reason)
}

func rejectDeliverableCommand(st store.Store, id, commandID, reason string) (bool, error) {
	transitioned, err := st.RejectCommandIfDeliverable(id, commandID, reason)
	if err != nil {
		return false, err
	}
	if !transitioned {
		log.Printf("[CapabilityGate] 跳过 rejected 更新: 指令不存在或已离开可投递状态 id=%s command_id=%s", id, commandID)
	}
	return transitioned, nil
}
