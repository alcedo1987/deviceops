// ============================================================
// batch.go - 批量操作命令
// ============================================================
// 实现 "device-ctl batch" 子命令
// 包含 reboot（批量重启）、config（批量配置）、firmware（批量升级）
//
// 本文件展示了：
//   1. cobra 的"父子命令"结构（batch 是父命令，下面有 3 个子命令）
//   2. 危险操作的"二次确认"模式
//   3. 循环处理多个设备并记录成功/失败数
//   4. 不同子命令如何共享相同的 flag 绑定模式
//
// 重点学习：
//   - Parent Command 和 Subcommand 的关系
//   - 危险操作的确认机制设计
//   - 错误收集和最终统计
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

// ============================================================
// 父子命令结构
// ============================================================
// 为什么用父子命令？
//   batch 本身不是一个可执行的操作（你不能"device-ctl batch"）
//   它只是一个"分组"：把相关的批量操作放在一起
//
//   device-ctl batch reboot      ← reboot 是 batch 的子命令
//   device-ctl batch config      ← config 是 batch 的子命令
//   device-ctl batch firmware    ← firmware 是 batch 的子命令
//
//   这种模式和 Linux 的 "git branch"、"docker container" 一样
//   好处：命令有层次感，用户容易发现有哪些可用操作

// 父命令：batch
// 注意：父命令通常不定义 Run 函数（没有具体操作）
var batchCmd = &cobra.Command{
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	Use:   "batch",
	Short: "批量操作",
	Long: `批量操作命令，用于同时操作多台设备。

包含以下操作：
  reboot     批量重启设备
  config     批量修改设备配置
  upgrade_app 批量升级 APK 应用

使用示例：
  device-ctl batch reboot --region 华东 --confirm
  device-ctl batch config --region 华东 --key screen_brightness --value 80 --confirm
  device-ctl batch upgrade_app --region 华东 --apk /path/to/app.apk --md5 <checksum> --confirm`,
}

// ============================================================
// 子命令 1：batch reboot（批量重启）
// ============================================================
// 危险操作的设计考量：
//  1. 必须指定 --region（不能重启所有设备，太危险）
//  2. 必须 --confirm 才会真正执行（防止误操作）
//  3. 执行前显示将要操作的设备列表（让用户确认）
//  4. 成功/失败分别统计（方便排查问题）
var (
	batchRebootRegion  string // --region：目标区域（必填）
	batchRebootConfirm bool   // --confirm：确认执行（必填）
)

var batchRebootCmd = &cobra.Command{
	Use:   "reboot",
	Short: "批量重启设备",
	Long: `批量重启指定区域的所有设备。

这是一个危险操作，所以：
  1. 必须指定 --region（不能对所有设备操作）
  2. 必须使用 --confirm 才会真正执行
  3. 执行前会显示将要重启的设备列表

使用示例：
  device-ctl batch reboot --region 华东      # 查看将要重启的设备
  device-ctl batch reboot --region 华东 --confirm  # 确认执行`,

	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()
		Logger.Printf("[BATCH-REBOOT] ▶ 批量重启 | region=%s confirm=%v",
			batchRebootRegion, batchRebootConfirm)

		// ============================================================
		// 参数校验
		// ============================================================
		// 为什么 --region 是必填的？
		//   如果不指定，重启操作可能影响整个系统的所有设备
		//   这是"最小权限原则"：只给你必要的操作范围
		if batchRebootRegion == "" {
			Logger.Printf("[BATCH-REBOOT] ✗ 未指定 region 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --region 参数")
			os.Exit(1)
		}

		// ============================================================
		// 第 1 步：查询目标设备
		// ============================================================
		filters := device.DeviceFilters{Region: batchRebootRegion}
		devices, err := Store.ListDevices(filters)
		if err != nil {
			Logger.Printf("[BATCH-REBOOT] ✗ 查询设备失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		// 没有找到设备不算错误，只是提示
		if len(devices) == 0 {
			Logger.Printf("[BATCH-REBOOT] ○ 该区域没有设备: %s", batchRebootRegion)
			fmt.Printf("没有找到 %s 区域的设备\n", batchRebootRegion)
			return
		}

		Logger.Printf("[BATCH-REBOOT] → 找到 %d 台设备", len(devices))

		// ============================================================
		// 第 2 步：显示预览（不执行）
		// ============================================================
		// 预览非常重要：让用户看到将要发生什么
		// 这是"安全设计"的体现：先看再确认
		fmt.Printf("\n⚠️  以下 %d 台设备将被重启:\n\n", len(devices))

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\t名称\t状态")
		fmt.Fprintln(w, "--\t----\t----")

		for _, d := range devices {
			// emoji 表示在线状态
			// 在线设备可以重启，离线设备重启没有意义（反正也没在跑）
			emoji := "🟢"
			if d.Status != "online" {
				emoji = "🔴"
			}
			fmt.Fprintf(w, "%s\t%s\t%s %s\n", d.ID, d.Name, emoji, d.Status)
		}
		w.Flush()

		// ============================================================
		// 第 3 步：确认检查
		// ============================================================
		// --confirm 存在且为 true 才执行
		// 不满足则打印命令提示，然后直接返回（不执行任何操作）
		if !batchRebootConfirm {
			Logger.Printf("[BATCH-REBOOT] ○ 等待确认，未执行实际操作")
			fmt.Printf("\n确定要重启这些设备吗？使用 --confirm 执行\n")
			fmt.Printf("命令: device-ctl batch reboot --region %s --confirm\n", batchRebootRegion)
			return
		}

		// ============================================================
		// 将命令写入已授权队列
		// ============================================================
		Logger.Printf("[BATCH-REBOOT] → 开始执行批量重启...")
		fmt.Println("\n🔄 正在登记批量重启指令...")
		success, fail := 0, 0

		for _, d := range devices {
			// 跳过离线设备（CommandStream 没连上来 = 发不过去）
			if d.Status == device.StatusOffline {
				Logger.Printf("[BATCH-REBOOT]   ○ %s 状态离线，跳过", d.ID)
				fmt.Printf("  ⏭ %s 状态离线，跳过\n", d.ID)
				fail++
				continue
			}

			// 构建指令
			cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
			payload := fmt.Sprintf(`{"force":false}`)
			queued := device.Command{
				ID:             cmdID,
				CommandID:      uuid.New().String(), // UUID，device-agent 回报时用
				DeviceID:       d.ID,
				CommandType:    device.CommandTypeReboot,
				PayloadJSON:    payload,
				Status:         device.CommandStatusPending,
				TimeoutSeconds: 60,
				IssuedAt:       time.Now().UnixMilli(),
				CreatedBy:      "batch-reboot",
			}

			// 写入数据库（status=pending）
			if err := createOrdinaryCommand(cmd.Context(), queued); err != nil {
				Logger.Printf("[BATCH-REBOOT]   ✗ %s 创建指令失败: %v", d.ID, err)
				fmt.Fprintf(os.Stderr, "  ❌ %s 创建指令失败: %v\n", d.ID, err)
				fail++
				continue
			}

			fmt.Printf("  %s 指令已入队，指令 ID %s\n", d.ID, queued.CommandID)
			success++
		}

		// 最终统计
		Logger.Printf("[BATCH-REBOOT] ✓ 完成 | 成功=%d 失败=%d 耗时=%v",
			success, fail, time.Since(start))
		fmt.Printf("\n✅ 批量重启指令已入队 %d 台设备\n", success)
	},
}

// ============================================================
// 子命令 2：batch config（批量配置）
// ============================================================
// 这个子命令展示了：
//  1. 多个必填 flag（--key 和 --value）
//  2. 配置更新的模式
//  3. 预览 → 确认 → 执行的流程
var (
	batchConfigRegion  string // --region：目标区域
	batchConfigKey     string // --key：配置项名称
	batchConfigValue   string // --value：新的配置值
	batchConfigConfirm bool   // --confirm：确认执行
)

var batchConfigCmd = &cobra.Command{
	Use:   "config",
	Short: "批量配置修改",
	Long: `批量修改指定区域设备的配置参数。

必需参数：
  --region  目标区域（必填）
  --key     配置项名称（必填）
  --value   新的配置值（必填）

使用示例：
  device-ctl batch config --region 华东 --key screen_brightness --value 80 --confirm
  device-ctl batch config --region 华南 --key volume_level --value 50 --confirm`,

	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()
		Logger.Printf("[BATCH-CONFIG] ▶ 批量配置 | region=%s key=%s confirm=%v",
			batchConfigRegion, batchConfigKey, batchConfigConfirm)

		// 参数校验：region、key、value 都是必填的
		if batchConfigRegion == "" {
			Logger.Printf("[BATCH-CONFIG] ✗ 未指定 region 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --region 参数")
			os.Exit(1)
		}
		if batchConfigKey == "" || batchConfigValue == "" {
			Logger.Printf("[BATCH-CONFIG] ✗ 未指定 key 或 value 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --key 和 --value 参数")
			os.Exit(1)
		}

		// 查询目标设备
		filters := device.DeviceFilters{Region: batchConfigRegion}
		devices, err := Store.ListDevices(filters)
		if err != nil {
			Logger.Printf("[BATCH-CONFIG] ✗ 查询设备失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		Logger.Printf("[BATCH-CONFIG] → 找到 %d 台设备", len(devices))

		// 显示将要修改的配置
		fmt.Printf("\n📝 将修改 %s 区域 %d 台设备的配置:\n",
			batchConfigRegion, len(devices))
		fmt.Printf("   配置项: %s\n", batchConfigKey)
		fmt.Printf("   新值:   %s\n", batchConfigValue)

		// 确认检查
		if !batchConfigConfirm {
			Logger.Printf("[BATCH-CONFIG] ○ 等待确认，未执行实际操作")
			fmt.Printf("\n使用 --confirm 执行修改\n")
			return
		}

		// 将命令写入已授权队列
		Logger.Printf("[BATCH-CONFIG] → 开始执行批量配置修改...")
		fmt.Println("\n🔄 正在批量修改配置...")
		success, fail := 0, 0
		for _, d := range devices {
			if d.Status == device.StatusOffline {
				Logger.Printf("[BATCH-CONFIG]   ○ %s 状态离线，跳过", d.ID)
				fmt.Printf("  ⏭ %s 状态离线，跳过\n", d.ID)
				fail++
				continue
			}

			cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
			payload := fmt.Sprintf(`{"key":%q,"value":%q}`, batchConfigKey, batchConfigValue)
			queued := device.Command{
				ID:             cmdID,
				CommandID:      uuid.New().String(),
				DeviceID:       d.ID,
				CommandType:    device.CommandTypeUpdateConfig,
				PayloadJSON:    payload,
				Status:         device.CommandStatusPending,
				TimeoutSeconds: 30,
				IssuedAt:       time.Now().UnixMilli(),
				CreatedBy:      "batch-config",
			}

			if err := createOrdinaryCommand(cmd.Context(), queued); err != nil {
				Logger.Printf("[BATCH-CONFIG]   ✗ %s 创建指令失败: %v", d.ID, err)
				fmt.Fprintf(os.Stderr, "  ❌ %s 创建指令失败: %v\n", d.ID, err)
				fail++
				continue
			}

			fmt.Printf("  %s 指令已入队，指令 ID %s\n", d.ID, queued.CommandID)
			success++
		}

		Logger.Printf("[BATCH-CONFIG] ✓ 完成 | 成功=%d 失败=%d 耗时=%v", success, fail, time.Since(start))
		fmt.Printf("\n✅ 批量配置指令已入队 %d 台设备\n", success)
	},
}

// ============================================================
// 子命令 3：batch firmware（批量固件升级）
// ============================================================
// 这个子命令展示了：
//  1. 设备版本比对（筛选需要升级的设备）
//  2. 平台 firmware catalog 目标版本处理
//  3. 升级前后的版本对比显示
var (
	batchFirmwareRegion  string // --region：目标区域
	batchFirmwareVersion string // --version：兼容参数
	batchFirmwareConfirm bool   // --confirm：确认执行
)

var batchFirmwareCmd = &cobra.Command{
	Use:     "firmware",
	Short:   "旧固件批量下发已停用",
	PreRunE: checkCommandMaintenanceLogin,
	RunE: func(_ *cobra.Command, _ []string) error {
		return fmt.Errorf("旧固件下发已停用，请使用 OTA")
	},
}

// ============================================================
// 子命令 4：batch upgrade_app（批量 APK 升级）
// ============================================================
// 这个子命令展示了：
//  1. APK 文件路径和 MD5 校验值作为参数
//  2. payload_json 携带 APK 路径和 MD5，device-agent 据此下载并安装
//  3. 预览 → 确认 → 执行的流程
var (
	batchUpgradeAppRegion  string // --region：目标区域
	batchUpgradeAppApk     string // --apk：APK 文件路径（Mac 本地路径，device-agent 通过此路径下载）
	batchUpgradeAppMD5     string // --md5：APK 的 MD5 校验值
	batchUpgradeAppConfirm bool   // --confirm：确认执行
)

var batchUpgradeAppCmd = &cobra.Command{
	Use:   "upgrade_app",
	Short: "批量升级 APK 应用",
	Long: `批量升级指定区域设备的 APK 应用。

必需参数：
  --region  目标区域（必填）
  --apk     APK 文件路径（必填，Mac 本地路径，device-agent 据此下载）
  --md5     APK 的 MD5 校验值（必填，用于校验完整性）
  --confirm 确认执行（必填）

使用示例：
  device-ctl batch upgrade_app --region 华东 --apk ./app-debug.apk --md5 0c2d43d254901c7b5ae013cf685f5f72 --confirm`,

	PreRunE: checkCommandMaintenanceLogin,
	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()
		Logger.Printf("[BATCH-UPGRADE-APP] ▶ 批量 APK 升级 | region=%s apk=%s md5=%s confirm=%v",
			batchUpgradeAppRegion, batchUpgradeAppApk, batchUpgradeAppMD5, batchUpgradeAppConfirm)

		// 参数校验
		if batchUpgradeAppRegion == "" {
			Logger.Printf("[BATCH-UPGRADE-APP] ✗ 未指定 region 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --region 参数")
			os.Exit(1)
		}
		if batchUpgradeAppApk == "" {
			Logger.Printf("[BATCH-UPGRADE-APP] ✗ 未指定 apk 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --apk 参数（APK 文件路径）")
			os.Exit(1)
		}
		if batchUpgradeAppMD5 == "" {
			Logger.Printf("[BATCH-UPGRADE-APP] ✗ 未指定 md5 参数")
			fmt.Fprintln(os.Stderr, "错误: 必须指定 --md5 参数（APK MD5 校验值）")
			os.Exit(1)
		}

		// 查询目标设备
		filters := device.DeviceFilters{Region: batchUpgradeAppRegion}
		devices, err := Store.ListDevices(filters)
		if err != nil {
			Logger.Printf("[BATCH-UPGRADE-APP] ✗ 查询设备失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		if len(devices) == 0 {
			Logger.Printf("[BATCH-UPGRADE-APP] ○ 该区域没有设备: %s", batchUpgradeAppRegion)
			fmt.Printf("没有找到 %s 区域的设备\n", batchUpgradeAppRegion)
			return
		}

		Logger.Printf("[BATCH-UPGRADE-APP] → 找到 %d 台设备", len(devices))

		// 显示将要升级的设备列表
		fmt.Printf("\n📦 %s 区域有 %d 台设备将升级 APK:\n\n", batchUpgradeAppRegion, len(devices))
		fmt.Printf("   APK 路径: %s\n", batchUpgradeAppApk)
		fmt.Printf("   MD5:      %s\n\n", batchUpgradeAppMD5)

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\t名称\t状态")
		fmt.Fprintln(w, "--\t----\t----")
		for _, d := range devices {
			emoji := "🟢"
			if d.Status != "online" {
				emoji = "🔴"
			}
			fmt.Fprintf(w, "%s\t%s\t%s %s\n", d.ID, d.Name, emoji, d.Status)
		}
		w.Flush()

		// 确认检查
		if !batchUpgradeAppConfirm {
			Logger.Printf("[BATCH-UPGRADE-APP] ○ 等待确认，未执行实际操作")
			fmt.Printf("\n使用 --confirm 执行升级\n")
			return
		}

		// 将命令写入已授权队列
		Logger.Printf("[BATCH-UPGRADE-APP] → 开始执行批量 APK 升级...")
		fmt.Println("\n🔄 正在批量升级 APK...")
		success, fail := 0, 0

		for _, d := range devices {
			if d.Status == device.StatusOffline {
				Logger.Printf("[BATCH-UPGRADE-APP]   ○ %s 状态离线，跳过", d.ID)
				fmt.Printf("  ⏭ %s 状态离线，跳过\n", d.ID)
				fail++
				continue
			}

			cmdID := fmt.Sprintf("CMD-%d", time.Now().UnixNano())
			// payload 携带 APK 路径和 MD5，device-agent 据此下载并安装
			payload := fmt.Sprintf(`{"apk_path":%q,"md5":%q}`, batchUpgradeAppApk, batchUpgradeAppMD5)
			queued := device.Command{
				ID:             cmdID,
				CommandID:      uuid.New().String(),
				DeviceID:       d.ID,
				CommandType:    device.CommandTypeUpgradeApp,
				PayloadJSON:    payload,
				Status:         device.CommandStatusPending,
				TimeoutSeconds: 120, // APK 安装默认 120 秒超时
				IssuedAt:       time.Now().UnixMilli(),
				CreatedBy:      "batch-upgrade-app",
			}

			if err := createOrdinaryCommand(cmd.Context(), queued); err != nil {
				Logger.Printf("[BATCH-UPGRADE-APP]   ✗ %s 创建指令失败: %v", d.ID, err)
				fmt.Fprintf(os.Stderr, "  ❌ %s 创建指令失败: %v\n", d.ID, err)
				fail++
				continue
			}

			fmt.Printf("  %s 指令已入队，指令 ID %s\n", d.ID, queued.CommandID)
			success++
		}

		Logger.Printf("[BATCH-UPGRADE-APP] ✓ 完成 | 成功=%d 失败=%d 耗时=%v",
			success, fail, time.Since(start))
		fmt.Printf("\n✅ 批量 APK 升级完成，共处理 %d 台设备\n", success)
	},
}

// ============================================================
// init()：注册所有子命令
// ============================================================
// 注意顺序：
//  1. 先给每个子命令绑定 flag
//  2. 再用 AddCommand 把子命令注册到父命令
//  3. 最后把父命令注册到 rootCmd
//
// 这样注册后，cobra 会自动建立：
//
//	batch → batchRebootCmd
//	batch → batchConfigCmd
//	batch → batchFirmwareCmd
func init() {
	// batch reboot
	batchRebootCmd.Flags().StringVarP(&batchRebootRegion, "region", "r", "", "目标区域（必填）")
	batchRebootCmd.Flags().BoolVarP(&batchRebootConfirm, "confirm", "y", false, "确认执行")

	// batch config
	batchConfigCmd.Flags().StringVarP(&batchConfigRegion, "region", "r", "", "目标区域（必填）")
	batchConfigCmd.Flags().StringVarP(&batchConfigKey, "key", "k", "", "配置项（必填）")
	batchConfigCmd.Flags().StringVarP(&batchConfigValue, "value", "v", "", "配置值（必填）")
	batchConfigCmd.Flags().BoolVarP(&batchConfigConfirm, "confirm", "y", false, "确认执行")

	// batch firmware
	batchFirmwareCmd.Flags().StringVarP(&batchFirmwareRegion, "region", "r", "", "目标区域（必填）")
	batchFirmwareCmd.Flags().StringVarP(&batchFirmwareVersion, "version", "v", "", "目标版本（默认最新）")
	batchFirmwareCmd.Flags().BoolVarP(&batchFirmwareConfirm, "confirm", "y", false, "确认执行")

	// batch upgrade_app
	batchUpgradeAppCmd.Flags().StringVarP(&batchUpgradeAppRegion, "region", "r", "", "目标区域（必填）")
	batchUpgradeAppCmd.Flags().StringVarP(&batchUpgradeAppApk, "apk", "", "", "APK 文件路径（必填）")
	batchUpgradeAppCmd.Flags().StringVarP(&batchUpgradeAppMD5, "md5", "", "", "APK MD5 校验值（必填）")
	batchUpgradeAppCmd.Flags().BoolVarP(&batchUpgradeAppConfirm, "confirm", "y", false, "确认执行")

	// 建立父子关系
	batchCmd.AddCommand(batchRebootCmd)
	batchCmd.AddCommand(batchConfigCmd)
	batchCmd.AddCommand(batchFirmwareCmd)

	// 注册到根命令
	rootCmd.AddCommand(batchCmd)
}
