// ============================================================
// commander.go - gRPC Commander 实现
// ============================================================
// gRPCCommander 实现了 store.Commander 接口
// 通过 ConnectionManager 向 device-agent 发送指令
//
// 指令推送流程：
//   cmd.SendCommand(deviceID, cmd)
//     → gRPCCommander.SendCommand(deviceID, cmd)
//       → ConnectionManager.Send(deviceID, protoCmd)
//         → CommandStream.Send(protoCmd)  ← 推送给 device-agent
//
// device-agent 收到指令后：
//   1. 执行指令（reboot/config_push/upgrade_firmware）
//   2. 调用 ReportCommandResult 回报执行结果
//   3. terminal-agent 更新 commands 表状态
// ============================================================

package server

import (
	"log"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// gRPCCommander：实现了 store.Commander 接口
// 持有 ConnectionManager 引用，用于向设备推送指令
type gRPCCommander struct {
	store   store.Store
	connMgr *ConnectionManager
}

// NewGRPCCommander：创建 gRPC Commander
func NewGRPCCommander(st store.Store, connMgr *ConnectionManager) store.Commander {
	return &gRPCCommander{store: st, connMgr: connMgr}
}

// SendCommand：向指定设备发送指令
//
// 实现要点：
//  1. 将 device.Command 转换为 proto Command
//  2. 通过 ConnectionManager.Send() 推送
//  3. ConnectionManager.Send() 会检查设备是否在线（是否有活跃的 CommandStream）
//  4. 返回推送是否成功
func (c *gRPCCommander) SendCommand(deviceID string, cmd device.Command) bool {
	return c.SendCommandResult(deviceID, cmd).Sent()
}

func (c *gRPCCommander) SendCommandResult(deviceID string, cmd device.Command) store.CommandDeliveryResult {
	if _, ok := c.store.(*store.PGStore); ok {
		// Persistent commands can be claimed only by the authenticated
		// device stream or HTTP carrier, never by a caller-provided frame.
		return store.CommandDeliveryResult{Status: store.CommandDeliveryPolicyDenied, Reason: durableCommandNotDeliverableReason}
	}

	allowed, action, reason, err := recheckCommandDelivery(c.store, deviceID, cmd.CommandType, cmd.PayloadJSON)
	if err != nil {
		log.Printf("[GRPCCommander] ✗ capability recheck 失败，保留指令等待重试 device=%s type=%s id=%s err=%v",
			deviceID, cmd.CommandType, cmd.CommandID, err)
		return store.CommandDeliveryResult{Status: store.CommandDeliveryInternalError, Err: err}
	}
	if !allowed {
		log.Printf("[GRPCCommander] ✗ 指令被 capability gate 拒绝 device=%s type=%s id=%s reason=%s",
			deviceID, cmd.CommandType, cmd.CommandID, reason)
		if err := rejectCapabilityDeniedCommand(c.store, cmd, action, reason); err != nil {
			log.Printf("[GRPCCommander] ✗ capability deny 收口失败，保留指令等待重试 device=%s type=%s id=%s err=%v",
				deviceID, cmd.CommandType, cmd.CommandID, err)
			return store.CommandDeliveryResult{Status: store.CommandDeliveryInternalError, Err: err}
		}
		return store.CommandDeliveryResult{Status: store.CommandDeliveryPolicyDenied, Reason: reason}
	}
	durableReason, err := recheckDurableCommandCarrier(c.store, cmd)
	if err != nil {
		log.Printf("[GRPCCommander] ✗ durable carrier 复核失败，保留指令等待重试 device=%s type=%s id=%s err=%v",
			deviceID, cmd.CommandType, cmd.CommandID, err)
		return store.CommandDeliveryResult{Status: store.CommandDeliveryInternalError, Err: err}
	}
	if durableReason != "" {
		log.Printf("[GRPCCommander] ✗ durable carrier 已终态，跳过发送 device=%s type=%s id=%s reason=%s",
			deviceID, cmd.CommandType, cmd.CommandID, durableReason)
		return store.CommandDeliveryResult{Status: store.CommandDeliveryPolicyDenied, Reason: durableReason}
	}
	// 转换为 proto Command
	// CommandID 是 UUID，device-agent 据此回报执行结果
	protoCmd := &v1.Command{
		CommandId:      cmd.CommandID,   // UUID，device-agent 回报时用
		CommandType:    cmd.CommandType, // 指令类型：reboot/update_config/upgrade_firmware
		PayloadJson:    cmd.PayloadJSON, // 指令参数（JSON 格式）
		IssuedAt:       cmd.IssuedAt,    // 下发时间戳（毫秒）
		TimeoutSeconds: cmd.TimeoutSeconds,
	}

	// 通过 ConnectionManager 推送
	// Send() 内部会检查设备是否在线（有活跃的 CommandStream）
	ok := c.connMgr.Send(deviceID, protoCmd)
	if ok {
		log.Printf("[GRPCCommander] ✓ 指令已推送给设备 %s (type=%s, id=%s)",
			deviceID, cmd.CommandType, cmd.CommandID)
		return store.CommandDeliveryResult{Status: store.CommandDeliverySent}
	} else {
		log.Printf("[GRPCCommander] ✗ 设备 %s 不在线 (type=%s, id=%s)",
			deviceID, cmd.CommandType, cmd.CommandID)
	}
	return store.CommandDeliveryResult{Status: store.CommandDeliveryTransportUnavailable}
}
