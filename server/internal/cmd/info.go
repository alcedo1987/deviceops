// ============================================================
// info.go - 设备详情命令
// ============================================================
// 实现 "device-ctl info <device-id>" 子命令
//
// 本命令展示了：
//   1. 如何使用位置参数（Args 校验）
//   2. 如何用 ASCII 框线绘制信息面板
//   3. 结构体字段的访问和格式化
//
// 重点学习：
//   - cobra.ExactArgs(1) 的参数校验
//   - time.Time.Format() 的参考时间模式
//   - fmt.Printf 的格式化宽度控制
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
)

// ============================================================
// cobra.Command：info 子命令
// ============================================================
// 与 list 命令的不同点：
//   1. Use 中有 <device-id>，表示这是一个位置参数
//   2. Args 用 cobra.ExactArgs(1)，要求恰好 1 个位置参数
//   3. Run 中通过 args[0] 获取设备 ID
var infoCmd = &cobra.Command{
	// Use: "info <device-id>" 中的 <device-id> 表示必需的位置参数
	// 如果写成 "info [device-id]" 则表示可选参数
	// 如果写成 "info..." 则表示可变数量参数
	Use:   "info <device-id>",

	Short: "查看设备详情",
	Long:  `查看单台设备的详细信息，包括基本信息、运行统计和设备配置。

必需参数：
  device-id   设备 ID，例如 DEV-001

使用示例：
  device-ctl info DEV-001    查看 DEV-001 的详细信息`,

	// Args：参数校验函数
	// cobra.ExactArgs(n) 要求恰好 n 个位置参数，否则报错
	// 其他常用校验：
	//   cobra.NoArgs：不允许位置参数
	//   cobra.RangeArgs(min,max)：参数数量在范围内
	//   cobra.ValidArgs：必须是预定义的有效值之一
	Args: cobra.ExactArgs(1),

	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()

		// args[0] 是设备 ID（因为 Args 校验保证了恰好有 1 个参数）
		deviceID := args[0]
		Logger.Printf("[INFO] ▶ 查询设备详情 | id=%s", deviceID)

		// ============================================================
		// 查询设备
		// ============================================================
		// Store.GetDevice() 接受设备 ID，返回设备详情
		// 如果设备不存在，返回错误
		device, err := Store.GetDevice(deviceID)
		if err != nil {
			Logger.Printf("[INFO] ✗ 查询失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		Logger.Printf("[INFO] ✓ 查询成功 | id=%s 状态=%s 耗时=%v",
			deviceID, device.Status, time.Since(start))

		// ============================================================
		// 状态 emoji
		// ============================================================
		// 同样的 map 模式，但在函数内部定义（只在 info 命令中使用）
		statusEmoji := map[string]string{
			"online":       "🟢",
			"offline":      "🔴",
			"error":        "⚠️",
			"maintenance":  "🔧",
		}
		emoji := statusEmoji[device.Status]

		// ============================================================
		// ASCII 框线表格输出
		// ============================================================
		// 框线字符说明：
		//   ┌ ┬ ┐：上边框（左角/中/右角）
		//   ├ ┼ ┤：中间横线（竖线分隔）
		//   └ ┴ ┘：下边框（左角/中/右角）
		//   │    ：竖线（列分隔）
		//
		// 格式化宽度控制：
		//   %-36s：左对齐，宽度 36（用于标题列）
		//   %-10d：左对齐，宽度 10（用于数字）
		//   %-5v：左对齐，宽度 5（用于布尔值，v 会输出 true/false）
		//   %s：不指定宽度（用于不确定长度的内容）
		//
		// 注意：框线宽度要和对齐内容匹配
		//   "────────────────────────────────────────" 是 40 个字符
		//   内容区宽度 = 40 - 2（左右竖线）= 38 个字符
		//   所以 %-36s 后面有 2 个空格
		fmt.Printf(`
┌─────────────────────────────────────────────────┐
│  %s  %-40s│
├─────────────────────────────────────────────────┤
│  ID:       %-36s│
│  类型:     %-36s│
│  区域:     %-36s│
│  地址:     %-36s│
│  状态:     %s %-34s│
│  固件:     %-36s│
│  安装时间: %-36s│
│  最后心跳: %-36s│
├─────────────────────────────────────────────────┤
│  运行统计                                        │
│  运行时长: %-10d小时  故障次数: %-10d      │
├─────────────────────────────────────────────────┤
│  设备配置                                        │
│  屏幕亮度: %-5d%%    音量: %-5d%%             │
│  自动重启: %-5v %s                          │
└─────────────────────────────────────────────────┘
`,
			// 第一行：emoji + 设备名称
			emoji, device.Name,

			// 基本信息
			device.ID,
			device.Type,
			device.Region,
			device.Address,
			emoji, device.Status,         // 状态：emoji + 文字
			device.Firmware,

			// 时间格式化
			// Go 的时间格式化用"参考时间" 2006-01-02 15:04:05
			// 这是一个固定日期，用于定义输出格式
			// "2006-01-02" = 年-月-日
			// "15:04:05" = 24小时:分:秒
			device.InstalledAt.Format("2006-01-02"),
			device.LastHeartbeat.Format("2006-01-02 15:04:05"),

			// 运行统计（整数，没有宽度控制因为 Uptime 可能很大）
			device.Stats.Uptime, device.Stats.FaultCount,

			// 设备配置
			device.Config.ScreenBrightness,  // %% 是转义，输出一个 %
			device.Config.VolumeLevel,
			device.Config.AutoRebootEnabled,  // bool 类型，%v 输出 true/false
			device.Config.AutoRebootTime,      // string 类型
		)
	},
}

func init() {
	// 注册到根命令
	rootCmd.AddCommand(infoCmd)
}
