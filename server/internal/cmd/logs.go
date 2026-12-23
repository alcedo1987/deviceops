// ============================================================
// logs.go - 故障日志命令
// ============================================================
// 实现 "device-ctl logs" 子命令
//
// 本命令展示了：
//   1. 多个可选 flag 的组合筛选
//   2. LogFilters 结构体的使用
//   3. 布尔值的格式化输出（已解决/未解决）
//   4. 严重程度的不同表达方式（emoji 映射）
//
// 重点学习：
//   - 多条件组合查询的设计
//   - Go 的 map 惯用法
//   - 时间戳的格式化显示
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/spf13/cobra"
)

// ============================================================
// 命令参数（多个 flag）
// ============================================================
// 为什么 logs 命令需要这么多 flag？
//   故障日志可能很多，用户需要筛选：
//     -只看某个设备的日志
//     -只看严重问题（过滤低级别的）
//     -只看某种类型的故障
//     -只看最近几天的
//     -限制返回条数（避免输出太长）
//
// 注意：这些 flag 都是"可选"的
//   空字符串表示不筛选，0 表示用默认值
//   这样用户可以不指定任何 flag，看到所有最近的日志
var (
	// --device / -D：按设备 ID 筛选
	// 空字符串 = 不筛选（显示所有设备）
	logsDevice string

	// --severity / -S：按严重程度筛选
	// 有效值：low、medium、high、critical
	// 空字符串 = 不筛选
	logsSeverity string

	// --type / -T：按日志类型筛选
	// 有效值：hardware、software、network、medicine_stock
	logsType string

	// --days / -d：最近几天
	// 默认 7：只显示最近 7 天的日志
	logsDays int

	// --limit / -l：返回条数限制
	// 默认 20：避免输出太多（如果故障很多，全量输出没意义）
	logsLimit int
)

var logsCmd = &cobra.Command{
	Use:   "logs",
	Short: "查看故障日志",
	Long: `查看设备故障日志，支持按设备、严重程度、类型筛选。

筛选参数：
  -D, --device   设备 ID，只看某个设备的日志
  -S, --severity 严重程度 (low/medium/high/critical)
  -T, --type     日志类型 (hardware/software/network/medicine_stock)
  -d, --days     最近几天，默认 7
  -l, --limit    返回条数，默认 20

使用示例：
  device-ctl logs                         查看所有设备最近 7 天的故障
  device-ctl logs -D DEV-001              只看 DEV-001 的故障
  device-ctl logs -S critical             只看严重级别故障
  device-ctl logs -S high -d 30           最近 30 天的严重问题`,

	Run: func(cmd *cobra.Command, args []string) {
		start := time.Now()
		Logger.Printf("[LOGS] ▶ 查询故障日志 | device=%q severity=%q type=%q days=%d limit=%d",
			logsDevice, logsSeverity, logsType, logsDays, logsLimit)

		// ============================================================
		// 第 1 步：构建筛选条件
		// ============================================================
		// LogFilters 结构体包含所有可能的筛选条件
		// Store.GetFaultLogs 会根据这些条件生成 SQL 查询
		filters := device.LogFilters{
			DeviceID: logsDevice,    // 空字符串 = 不筛选
			Severity: logsSeverity, // 空字符串 = 不筛选
			Type:     logsType,     // 空字符串 = 不筛选
			Days:     logsDays,     // 默认值 7
			Limit:    logsLimit,    // 默认值 20
		}

		// ============================================================
		// 第 2 步：查询日志
		// ============================================================
		logs, err := Store.GetFaultLogs(filters)
		if err != nil {
			Logger.Printf("[LOGS] ✗ 查询失败: %v", err)
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		Logger.Printf("[LOGS] ← 查询完成 | 结果数=%d 耗时=%v", len(logs), time.Since(start))

		// ============================================================
		// 第 3 步：空结果处理
		// ============================================================
		if len(logs) == 0 {
			Logger.Printf("[LOGS] ○ 未找到匹配的日志")
			fmt.Println("没有找到匹配的日志")
			return
		}

		// ============================================================
		// 第 4 步：格式化输出
		// ============================================================
		// 严重程度 emoji 映射
		// 注意：critical 用 "💀"（骷髅），表示极其严重
		severityEmoji := map[string]string{
			device.SeverityLow:      "ℹ️",  // 信息级别
			device.SeverityMedium:   "⚠️",  // 警告
			device.SeverityHigh:     "🔴",  // 高风险
			device.SeverityCritical: "💀",  // 致命
		}

		fmt.Printf("\n📋 故障日志（共 %d 条）\n\n", len(logs))

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\t设备\t时间\t严重程度\t类型\t状态\t描述")
		fmt.Fprintln(w, "--\t----\t----\t--------\t----\t----\t----")

		for _, log := range logs {
			// map 查找 + 默认值
			emoji := severityEmoji[log.Severity]

			// 布尔值的格式化
			// Go 没有专门的布尔格式化动词
			// 常用方式：用 if-else 转成字符串
			resolved := "❌ 未解决"
			if log.Resolved {
				resolved = "✅ 已解决"
			}

			// 时间格式化：只显示月-日 时:分
			// 故障日志不需要完整的年月日，简化显示更清晰
			fmt.Fprintf(w, "%s\t%s\t%s\t%s %s\t%s\t%s\t%s\n",
				log.ID,
				log.DeviceID,
				log.Timestamp.Format("01-02 15:04"),  // 月-日 时:分
				emoji, log.Severity,
				log.Type,
				resolved,
				log.Message)
		}
		w.Flush()
	},
}

func init() {
	// 绑定 flag
	logsCmd.Flags().StringVarP(&logsDevice, "device", "D", "", "按设备ID筛选")
	logsCmd.Flags().StringVarP(&logsSeverity, "severity", "S", "", "严重程度 (low/medium/high/critical)")
	logsCmd.Flags().StringVarP(&logsType, "type", "T", "", "日志类型 (hardware/software/network/medicine_stock)")
	logsCmd.Flags().IntVarP(&logsDays, "days", "d", 7, "最近几天")
	logsCmd.Flags().IntVarP(&logsLimit, "limit", "l", 20, "返回条数")

	rootCmd.AddCommand(logsCmd)
}
