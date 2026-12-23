// ============================================================
// stats.go - 设备统计命令
// ============================================================
// 实现 "device-ctl stats <device-id>" 子命令
//
// 本命令展示了：
//   1. 如何定义一个 flag（--days）
//   2. 如何组合多个 Store 调用（GetDevice + GetDeviceStats）
//   3. tabwriter 的基本用法（和 list.go 类似但更简单）
//
// 重点学习：
//   - flag 变量和 cobra 的绑定方式
//   - 时间.Duration 的计算（time.Since）
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// ============================================================
// 命令参数
// ============================================================
// 注意：statsDays 是 int 类型，不是 string
// cobra 的 Flags().IntVarP 和 StringVarP 是不同的方法
//
// 为什么 --days 用 int 而不是 string？
//   因为天数是数值，需要参与计算（查询最近 N 天的数据）
//   如果用 string，调用方还得自己转换类型
var statsDays int

var statsCmd = &cobra.Command{
	Use:   "stats <device-id>",
	Short: "查看设备统计",
	Long: `查看设备运行统计数据，包括运行时长、故障次数等。

必需参数：
  device-id   设备 ID，例如 DEV-001

可选参数：
  -d, --days  统计天数，默认 7 天

使用示例：
  device-ctl stats DEV-001         查看最近 7 天统计
  device-ctl stats DEV-001 -d 30   查看最近 30 天统计`,

	Args: cobra.ExactArgs(1),

	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()
		deviceID := args[0]
		Logger.Printf("[STATS] ▶ 查询设备统计 | id=%s days=%d", deviceID, statsDays)

		// ============================================================
		// 第 1 步：获取设备基本信息（为了显示设备名称）
		// ============================================================
		// 为什么要先查设备信息？
		//   因为用户可能只记得设备 ID，不记得名称
		//   显示"上海浦东-张江药房-01 (DEV-001)" 比只显示 DEV-001 更友好
		dev, err := Store.GetDevice(deviceID)
		if err != nil {
			Logger.Printf("[STATS] ✗ 获取设备信息失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		// ============================================================
		// 第 2 步：获取统计数据
		// ============================================================
		// GetDeviceStats 接受 deviceID 和 天数，返回这段时间内的统计数据
		// 这个方法会查询数据库中的历史记录，计算聚合值
		stats, err := Store.GetDeviceStats(deviceID, statsDays)
		if err != nil {
			Logger.Printf("[STATS] ✗ 查询统计数据失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		Logger.Printf("[STATS] ✓ 查询完成 | id=%s 耗时=%v", deviceID, time.Since(start))

		// ============================================================
		// 第 3 步：格式化输出
		// ============================================================
		// 标题：设备名称和 ID
		fmt.Printf("\n📊 设备统计 - %s (%s)\n", dev.Name, dev.ID)
		fmt.Printf("统计周期: 最近 %d 天\n\n", statsDays)

		// 表格输出
		// tabwriter 用法：
		//   \t 分隔列，\n 结束一行
		//   第一列左对齐，第二列右对齐（通过格式化控制）
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "指标\t数值")
		fmt.Fprintln(w, "----\t----")
		fmt.Fprintf(w, "运行时长\t%d 小时\n", stats.Uptime)
		fmt.Fprintf(w, "故障次数\t%d 次\n", stats.FaultCount)
		w.Flush()
	},
}

func init() {
	// IntVarP：绑定整数 flag
	// 参数：(&变量, 长名, 短名, 默认值, 帮助说明)
	statsCmd.Flags().IntVarP(&statsDays, "days", "d", 7, "统计天数")

	rootCmd.AddCommand(statsCmd)
}
