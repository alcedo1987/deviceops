// ============================================================
// config.go - 配置修改命令
// ============================================================
// 实现 "device-ctl config <device-id>" 子命令
// 远程修改设备配置参数（通过 gRPC CommandStream 发送 update_config 指令）
//
// 执行流程：
//   1. 校验设备存在且在线
//   2. 创建指令，写入 commands 表（status=pending）
//   3. 通过 gRPC PushCommand 推送到 device-agent
//   4. device-agent 收到后执行配置更新
//   5. 执行完后 device-agent 调用 ReportCommandResult 回报结果
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var (
	configKey   string // --key：配置项名称
	configValue string // --value：新的配置值
)

var configCmd = &cobra.Command{
	Use:     "config <device-id>",
	Short:   "修改设备配置",
	Long:    `远程修改指定设备的配置参数（通过 gRPC CommandStream 发送 update_config 指令）`,
	Args:    cobra.ExactArgs(1),
	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		deviceID := args[0]
		Logger.Printf("[CONFIG] ▶ 修改配置 | id=%s key=%s value=%s", deviceID, configKey, configValue)

		// 第 1 步：检查设备是否存在
		dev, err := Store.GetDevice(deviceID)
		if err != nil {
			Logger.Printf("[CONFIG] ✗ 设备不存在: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		// 第 2 步：检查设备是否在线
		if dev.Status == device.StatusOffline {
			Logger.Printf("[CONFIG] ✗ 设备不在线: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: 设备 %s 不在线，无法发送配置指令\n", deviceID)
			os.Exit(1)
		}

		// 第 3 步：检查必需参数
		if configKey == "" || configValue == "" {
			fmt.Fprintf(os.Stderr, "错误: --key 和 --value 是必需参数\n")
			fmt.Fprintf(os.Stderr, "用法: device-ctl config <device-id> --key <key> --value <value>\n")
			os.Exit(1)
		}

		fmt.Printf("🔧 修改设备 %s (%s) 的配置\n", dev.Name, deviceID)
		fmt.Printf("   配置项: %s\n", configKey)
		fmt.Printf("   新值:   %s\n", configValue)

		// 第 4 步：创建并发送 update_config 指令
		cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
		payload := fmt.Sprintf(`{"key":%q,"value":%q}`, configKey, configValue)

		cfgCmd := device.Command{
			ID:             cmdID,
			CommandID:      uuid.New().String(),
			DeviceID:       deviceID,
			CommandType:    device.CommandTypeUpdateConfig,
			PayloadJSON:    payload,
			Status:         device.CommandStatusPending,
			TimeoutSeconds: 30,
			IssuedAt:       time.Now().UnixMilli(),
			CreatedBy:      "cli-config",
		}

		if err := createOrdinaryCommand(cmd.Context(), cfgCmd); err != nil {
			Logger.Printf("[CONFIG] ✗ 创建指令失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 创建指令失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("设备 %s 指令已入队，指令 ID %s\n", deviceID, cfgCmd.CommandID)
	},
}

func init() {
	configCmd.Flags().StringVarP(&configKey, "key", "k", "", "配置项名称（必填）")
	configCmd.Flags().StringVarP(&configValue, "value", "v", "", "新的配置值（必填）")
	rootCmd.AddCommand(configCmd)
}
