// ============================================================
// check_apk.go - 检查并安装设备本地 APK 命令
// ============================================================
// 实现 "device-ctl check_apk <device-id>" 子命令
// 让设备检查本地路径的 APK 并触发安装（静默安装，不弹 MIUI 框）
//
// 使用场景：
//   APK 已通过 adb push /data/local/tmp/ 或其他方式放到设备本地
//   发命令让 device-agent 找到它并安装
//
// 执行流程：
//   1. 校验设备存在且在线
//   2. 创建 check_local_apk 指令，写入 commands 表
//   3. 通过 ConnectionManager.Send() 推送到 device-agent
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
	checkApkPath string // --path：本地 APK 目录，默认 /data/local/tmp/
)

var checkApkCmd = &cobra.Command{
	Use:   "check_apk <device-id>",
	Short: "让设备检查并安装本地 APK",
	Long: `让 device-agent 检查设备本地 APK 文件并触发安装（静默安装，不弹 MIUI 框）

必需参数：
  device-id  目标设备 ID

可选参数：
  --path     APK 所在目录（默认: /data/local/tmp/）

使用示例：
  device-ctl check_apk ANDROID-001
  device-ctl check_apk ANDROID-001 --path /data/local/tmp/

前提条件：
  APK 文件需已放到设备本地（如: adb push app.apk /data/local/tmp/）`,
	Args:    cobra.ExactArgs(1),
	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		deviceID := args[0]
		apkPath := checkApkPath
		if apkPath == "" {
			apkPath = ""
		}
		Logger.Printf("[CHECK-APK] ▶ 检查本地 APK | id=%s path=%s", deviceID, apkPath)

		// 第 1 步：检查设备是否存在
		dev, err := Store.GetDevice(deviceID)
		if err != nil {
			Logger.Printf("[CHECK-APK] ✗ 设备不存在: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		// 第 2 步：检查设备是否在线
		if dev.Status == device.StatusOffline {
			Logger.Printf("[CHECK-APK] ✗ 设备不在线: %s", deviceID)
			fmt.Fprintf(os.Stderr, "错误: 设备 %s 不在线\n", deviceID)
			os.Exit(1)
		}

		// 第 3 步：创建并发送 check_local_apk 指令
		cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
		payload := fmt.Sprintf(`{"path":%q}`, apkPath)

		checkCmd := device.Command{
			ID:             cmdID,
			CommandID:      uuid.New().String(),
			DeviceID:       deviceID,
			CommandType:    device.CommandTypeCheckLocalApk,
			PayloadJSON:    payload,
			Status:         device.CommandStatusPending,
			TimeoutSeconds: 120,
			IssuedAt:       time.Now().UnixMilli(),
			CreatedBy:      "cli-check-apk",
		}

		if err := createOrdinaryCommand(cmd.Context(), checkCmd); err != nil {
			Logger.Printf("[CHECK-APK] ✗ 创建指令失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: 创建指令失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("设备 %s 指令已入队，指令 ID %s\n", deviceID, checkCmd.CommandID)
	},
}

func init() {
	checkApkCmd.Flags().StringVarP(&checkApkPath, "path", "", "", "APK 所在目录")
	rootCmd.AddCommand(checkApkCmd)
}
