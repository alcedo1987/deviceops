// ============================================================
// list.go - 设备列表命令
// ============================================================
// 本文件实现 "device-ctl list" 子命令。
//
// 核心功能：
//   - 查询设备列表
//   - 支持多维度筛选（区域/状态/类型/关键字）
//   - 格式化表格输出
//
// 本命令是学习 cobra 框架的最佳起点，因为它展示了：
//   1. 如何定义子命令（cobra.Command）
//   2. 如何定义 flag 参数（--region, --status 等）
//   3. 如何注册子命令到根命令（rootCmd.AddCommand）
//   4. 如何用 tabwriter 格式化输出
//   5. 如何访问全局变量 Store
//
// 程序入口顺序：
//   main() → init()（root.go）→ Execute() → rootCmd.Execute()
//            → listCmd.Run() ← 我们在这里
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter" // tabwriter：Go 标准库，格式化表格输出（类似 Unix column 命令）
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/spf13/cobra" // 第三方 CLI 框架：子命令注册、flag 绑定、参数解析
)

// ─── 命令参数（flag 变量）──────────────────────────────────
//
// 为什么用 var 块而不是分散定义？
//
//	var 块把相关的全局变量归类在一起，代码更清晰
//
// flag 命名惯例：命令名 + 下划线 + 参数名
//
//	例如 listRegion、listStatus
//	好处：避免不同子命令的 flag 重名冲突
//
// 这些为什么是包级全局变量而不是局部变量？
//
//	因为 cobra 的 init() 需要访问这些变量来绑定 flag
//	而 Run 函数中直接引用（不需要参数传递）
//
// 每个 flag 的默认值：
//
//	空字符串 = 不筛选（显示所有）
//	这样用户不指定 flag 时能看到全部数据
var (
	listRegion  string // --region / -r：按区域筛选（华东/华南/华北/西南/华中）
	listStatus  string // --status / -s：按状态筛选（online/offline/error/maintenance）
	listType    string // --type / -t：按设备类型筛选
	listKeyword string // --keyword / -k：关键字搜索（模糊匹配名称或地址）
	listLabels  []string
	listTags    []string
)

// ─── 命令定义 ─────────────────────────────────────────────
//
// cobra.Command 的核心字段：
//
//	Use：命令名称，用户输入 "device-ctl list" 时匹配这里
//	Short：简短描述，device-ctl -h 时显示
//	Long：详细描述，device-ctl list --help 时显示
//	Run：命令执行函数，匹配成功后调用
//
// 为什么 Run 用闭包（匿名函数）而不是普通函数？
//
//	闭包可以直接访问外层 scope 的变量（如 flag 变量）
//	如果用普通函数，需要把 flag 变量作为参数传递
var listCmd = &cobra.Command{
	Use:   "list",                 // 命令名称
	Short: "列出设备",                 // 简短描述
	Long:  `列出终端设备，支持按区域、状态、类型筛选`, // 详细描述

	// Run：命令执行函数（核心逻辑入口）
	// 固定签名：func(cmd *cobra.Command, args []string)
	//   cmd：命令对象，可以读取 flag 值（但我们直接用全局变量）
	//   args：位置参数（list 后面跟着的参数）
	Run: func(cmd *cobra.Command, args []string) {

		// ============================================================
		// 步骤 0：计时开始
		// ============================================================
		// time.Now() 获取当前时间，用于计算整个查询的耗时
		// time.Since(start) 计算时间差，返回 time.Duration 类型
		start := time.Now()

		// 结构化日志：记录开始状态
		// %q 格式化：字符串加引号，空字符串显示为 ""
		// 这样日志中可以清楚看到哪些 filter 被设置了
		Logger.Printf("[LIST] ▶ 开始查询设备 | region=%q status=%q type=%q keyword=%q",
			listRegion, listStatus, listType, listKeyword)

		// ============================================================
		// 步骤 1：构建筛选条件
		// ============================================================
		// DeviceFilters 结构体封装了所有可能的筛选条件
		// 为什么不用多个可选参数？
		//   1. 参数多时函数签名很长
		//   2. 调用时必须记参数顺序
		//   3. 用结构体可以随意组合条件，更灵活
		filters := device.DeviceFilters{
			Region:       listRegion, // 空字符串 = 不筛选该字段
			Status:       listStatus,
			Type:         listType,
			Keyword:      listKeyword,
			LabelFilters: parseListLabelFlags(listLabels),
			Tags:         listTags,
		}

		// ============================================================
		// 步骤 2：执行数据库查询
		// ============================================================
		// Store 是 root.go init() 中初始化的全局变量
		// Store.ListDevices() 返回 []device.Device（切片）
		Logger.Printf("[LIST] → 执行数据库查询...")
		devices, err := Store.ListDevices(filters)

		// Go 错误处理惯例：if err != nil { ... return/exit }
		// 原因：Go 没有异常机制，错误通过返回值传递
		if err != nil {
			Logger.Printf("[LIST] ✗ 查询失败: %v", err)
			// 错误信息输出到 stderr（标准错误），不污染 stdout
			// Unix 惯例：正常输出到 stdout，错误输出到 stderr
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1) // 退出码 1 = 异常退出（0 = 正常退出）
		}
		// 查询成功，记录结果
		Logger.Printf("[LIST] ← 查询完成 | 耗时=%v 结果数=%d", time.Since(start), len(devices))

		// ============================================================
		// 步骤 3：处理空结果
		// ============================================================
		// 没有找到设备不算错误，只是一个友好的提示
		// 注意：这里用 return 而不是 os.Exit(1)
		//   return 退出当前函数（正常返回）
		//   os.Exit(1) 终止整个程序
		if len(devices) == 0 {
			Logger.Printf("[LIST] ○ 未找到匹配的设备")
			fmt.Println("没有找到匹配的设备")
			return
		}

		// ============================================================
		// 步骤 4：格式化输出表格
		// ============================================================
		// tabwriter.NewWriter 创建表格写入器
		// 工作原理：用 \t 分隔列，根据同列最宽内容自动对齐
		// 参数说明（顺序固定）：
		//   os.Stdout：输出目标（标准输出）
		//   0：最小单元格宽度（0=内容决定）
		//   0：制表符宽度（0=默认值）
		//   ' '：填充字符（用空格填充使列对齐）
		//   0：对齐方式（0=自动）
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

		// 打印表头
		// \t 是列分隔符，两个 \t 之间是一列内容
		// Fprintln 自动在末尾加 \n
		fmt.Fprintln(w, "ID\t名称\t区域\t状态\t固件\t最后心跳")
		fmt.Fprintln(w, "---\t----\t----\t----\t----\t--------")

		// ============================================================
		// 步骤 5：遍历设备列表，逐行输出
		// ============================================================
		// map[string]string：哈希表，通过 key 查找 value
		// 好处：比 if-else 链更清晰，扩展容易（加一个 case 就好）
		// 注意：如果 key 不存在，map 返回零值（这里是空字符串）
		statusEmoji := map[string]string{
			device.StatusOnline:      "🟢",  // 在线
			device.StatusOffline:     "🔴",  // 离线
			device.StatusError:       "⚠️", // 故障
			device.StatusMaintenance: "🔧",  // 维护中
		}

		// for range 遍历切片
		// 语法：for index, value := range collection
		// 用 _ 忽略不需要的变量（这里不需要索引，只需要设备对象）
		for _, d := range devices {
			// 状态 emoji：找不到则用 ❓ 表示未知状态
			emoji := statusEmoji[d.Status]
			if emoji == "" {
				emoji = "❓"
			}

			// Fprintf 格式化输出：
			//   %s：字符串
			//   %-36s：左对齐（-），宽度 36（不足用空格补）
			//   d.LastHeartbeat.Format("15:04:05")：
			//     Go 的时间格式化用"参考时间"概念
			//     写 2006-01-02 15:04:05，Go 就知道你要什么格式
			//     这里只取 时:分:秒 部分，所以用 "15:04:05"
			fmt.Fprintf(w, "%s\t%s\t%s\t%s %s\t%s\t%s\n",
				d.ID, d.Name, d.Region, emoji, d.Status,
				d.Firmware, d.LastHeartbeat.Format("15:04:05"))
		}

		// Flush：必须调用！把缓冲区内容真正写到终端
		// 类似于 fflush()，不调用可能只输出半张表
		w.Flush()

		// 打印统计（在表格下方）
		fmt.Printf("\n共 %d 台设备\n", len(devices))
	},
}

// ─── init()：注册子命令 ───────────────────────────────────
//
// Go init() 特殊规则：
//  1. 在 import 包时自动执行，比 main() 更早
//  2. 可以有多个 init()，按导入顺序执行
//  3. 不能被调用，只能被 Go 运行时自动执行
//
// 这里的职责：
//  1. 把 flag 变量绑定到 cobra.Command（让 flag 生效）
//  2. 把子命令注册到根命令（让 "device-ctl list" 能匹配）
//
// 为什么 flag 绑定在 init() 里？
//
//	因为需要先有 listCmd 实例，才能绑定 flag
//	listCmd 在 var 块定义，init() 在 cmd 包加载时执行
//	Go 保证 var 块先于 init() 执行完毕
func init() {
	// Flags().StringVarP() 绑定字符串 flag
	// 参数顺序：(变量指针, 长名, 短名, 默认值, 帮助说明)
	// StringVarP = String + Var + P（Short Option）
	//
	// 长名 --region / 短名 -r
	//   用户可以用 --region=华东 或 -r 华东
	//   短名更方便，长名更清晰
	StringVarP := listCmd.Flags().StringVarP
	StringVarP(&listRegion, "region", "r", "", "按区域筛选 (华东/华南/华北/西南/华中)")
	StringVarP(&listStatus, "status", "s", "", "按状态筛选 (online/offline/error/maintenance)")
	StringVarP(&listType, "type", "t", "", "按类型筛选")
	StringVarP(&listKeyword, "keyword", "k", "", "按关键字搜索 (名称/地址)")
	listCmd.Flags().StringArrayVar(&listLabels, "label", nil, "按标签筛选，可重复: key=value")
	listCmd.Flags().StringArrayVar(&listTags, "tag", nil, "按 tag 筛选，可重复")

	// AddCommand()：把子命令注册到根命令
	// 注册后，"device-ctl list" 就能匹配到 listCmd.Run
	rootCmd.AddCommand(listCmd)
}

func parseListLabelFlags(values []string) map[string]string {
	labels := map[string]string{}
	for _, raw := range values {
		key, value, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if ok && key != "" && value != "" {
			labels[key] = value
		}
	}
	if len(labels) == 0 {
		return nil
	}
	return labels
}
