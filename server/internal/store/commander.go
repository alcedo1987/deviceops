// ============================================================
// commander.go - 指令发送接口
// ============================================================
// 定义 Commander 接口，用于向设备发送指令。
//
// 背景：
//   batch reboot / batch config 等命令是在 CLI 进程中运行的（cmd 包）。
//   但设备连接管理是在 gRPC 服务端进程中（server 包）。
//   两者通过 Commander 接口解耦：
//     cmd 包 → Commander.SendCommand() → server 包 → ConnectionManager → device-agent
//
// 实现类：
//   gRPCCommander：server 包实现，通过 ConnectionManager 发送指令到 device-agent
//   NullCommander：测试用，什么都不做
//
// 使用方式：
//   1. gRPC 服务启动时，Commander = NewGRPCCommander(connMgr)
//   2. cmd 包调用 Commander.SendCommand(deviceID, cmd)
//   3. 指令通过 ConnectionManager.Send() 推送到 device-agent 的 CommandStream
// ============================================================

package store

import (
	"fmt"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

type CommandDeliveryStatus string

const (
	CommandDeliverySent                 CommandDeliveryStatus = "sent"
	CommandDeliveryTransportUnavailable CommandDeliveryStatus = "transport-unavailable"
	CommandDeliveryTransportUnknown     CommandDeliveryStatus = "transport-unknown"
	CommandDeliveryPolicyDenied         CommandDeliveryStatus = "policy-denied"
	CommandDeliveryInternalError        CommandDeliveryStatus = "internal-error"
)

type CommandDeliveryResult struct {
	Status CommandDeliveryStatus
	Reason string
	Err    error
}

func (r CommandDeliveryResult) Sent() bool { return r.Status == CommandDeliverySent }

func (r CommandDeliveryResult) Validate() error {
	switch r.Status {
	case CommandDeliverySent, CommandDeliveryTransportUnavailable:
		return nil
	case CommandDeliveryPolicyDenied:
		if r.Reason == "" {
			return fmt.Errorf("policy-denied delivery result requires reason")
		}
		return nil
	case CommandDeliveryInternalError, CommandDeliveryTransportUnknown:
		if r.Err == nil {
			return fmt.Errorf("%s delivery result requires error", r.Status)
		}
		return nil
	default:
		return fmt.Errorf("unknown command delivery status: %q", r.Status)
	}
}

// Commander 接口：发送指令给设备
//
// 任何实现了 SendCommand 的类型都可以作为 Commander：
//   - gRPCCommander：通过 gRPC CommandStream 发送（生产用）
//   - NullCommander：空实现，不真正发送（测试用）
type Commander interface {
	// SendCommand：发送指令给指定设备
	//   deviceID：目标设备 ID
	//   cmd：指令内容（包含 CommandID、CommandType、PayloadJSON 等）
	// 返回：true=发送成功（设备在线），false=发送失败（设备不在线）
	SendCommand(deviceID string, cmd device.Command) bool
	// SendCommandResult 保留 capability deny、内部错误与 transport 不可用的区别。
	// release lifecycle caller 必须使用该结果，不能从 bool=false 反推原因。
	SendCommandResult(deviceID string, cmd device.Command) CommandDeliveryResult
}

// ─── NullCommander ────────────────────────────────────────
// 空实现，用于测试或不连接设备时
type NullCommander struct{}

func (c *NullCommander) SendCommand(deviceID string, cmd device.Command) bool {
	return false // 总是返回失败（设备不在线）
}

func (c *NullCommander) SendCommandResult(deviceID string, cmd device.Command) CommandDeliveryResult {
	return CommandDeliveryResult{Status: CommandDeliveryTransportUnavailable}
}

// ─── 全局 Commander ────────────────────────────────────────
// cmd 包和 server 包共享同一个 Commander 实例
// 由 server.RegisterServices() 注入具体的实现（gRPCCommander）
var commanderInstance Commander = &NullCommander{} // 默认空实现，启动时替换

// SetCommander：注入具体的 Commander 实现（通常在 server.RegisterServices 时调用）
func SetCommander(c Commander) {
	commanderInstance = c
}

// CommanderSendCommand：包装全局 commander 的 SendCommand
// cmd 包通过 Store 包调用，避免直接引用全局变量
func CommanderSendCommand(deviceID string, cmd device.Command) bool {
	return commanderInstance.SendCommand(deviceID, cmd)
}

// GetCommanderInstance：获取当前的 Commander 实例（用于测试）
func GetCommanderInstance() Commander {
	return commanderInstance
}
