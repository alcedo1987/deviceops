// ============================================================
// root.go - CLI 根命令定义
// ============================================================
// 这是整个 CLI 程序的"总入口"。
//
// 程序入口顺序（Go 特殊规则）：
//   main() → init() → Execute()
//
// 重点理解：
//   1. main() 只有一个职责：调用 cmd.Execute()
//   2. 需要 Store 的命令在执行前验证已迁移的数据库。
// ============================================================

package cmd

import (
	"context"
	"database/sql" // Go 标准库：操作 PostgreSQL/MySQL 等关系数据库
	"fmt"          // 格式化输出（Printf、Sprintf 等）
	"log"          // Go 标准库：日志记录
	"os"           // Go 标准库：操作系统功能（环境变量、文件操作、进程退出）
	"strings"
	"testing"
	"time" // Go 标准库：时间处理

	"github.com/QF1987/terminal-agent-go/internal/store" // 自定义 store 包
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/spf13/cobra" // 第三方 CLI 框架：命令行参数解析、子命令注册
)

// ============================================================
// 全局变量：Logger
// ============================================================
// Go 没有全局构造函数，全局变量的初始化靠 init() 函数。
// 这里创建了一个包级别的 *log.Logger，所有子命令都可以直接用。
//
// Logger 初始化细节：
//
//	log.New(os.Stdout, "", 0)
//	第一个参数：日志输出到哪里（os.Stdout = 标准输出）
//	第二个参数：前缀，这里留空因为我们自己加 [INIT] 前缀
//	第三个参数：flag（0 = 不用标准库的日期时间格式，我们自己格式化）
//
// 自定义时间格式的好处：可以看到毫秒级耗时，方便性能分析
var Logger *log.Logger

func init() {
	Logger = log.New(os.Stdout, "", 0)
	if !testing.Testing() {
		return
	}
	Store = store.NewMockStore()
}

func runtimeDSN(ctx context.Context, dsn string) (string, error) {
	if lab := os.Getenv("DEVICEOPS_LAB_RECOVERY_DASHBOARD_ROOT"); lab != "" {
		// The isolated lab verifies its own socket and rejects conflicting DSNs.
		return labStore(ctx, lab, dsn, dsn != "")
	}
	if strings.TrimSpace(dsn) == "" {
		return "", fmt.Errorf("DATABASE_URL is required")
	}
	return dsn, nil
}

func initializeRuntimeStore(cmd *cobra.Command, _ []string) error {
	dsn := os.Getenv("DATABASE_URL")
	if testing.Testing() && dsn == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
	defer cancel()
	dsn, err := runtimeDSN(ctx, dsn)
	if err != nil {
		return err
	}
	db, err := sql.Open("postgres", dsn)
	if err == nil {
		err = db.PingContext(ctx)
	}
	if err != nil {
		if db != nil {
			db.Close()
		}
		return fmt.Errorf("连接 DeviceOps PostgreSQL 失败: %w", err)
	}
	if err := migrations.Verify(ctx, db); err != nil {
		db.Close()
		return fmt.Errorf("PostgreSQL schema 校验失败: %w", err)
	}
	if err := store.SeedData(db); err != nil {
		db.Close()
		return fmt.Errorf("PostgreSQL seed 失败: %w", err)
	}
	Store = store.NewPGStore(db)
	logStartup("PostgreSQL Store 初始化完成")
	return nil
}

// logStartup 打印启动日志，统一格式
// 为什么不直接用 log.Printf？
//
//	因为我们自定义了 Logger 实例，它可以重定向到文件、加上时间戳等
//	这里手动格式化时间，用的是 "15:04:05.000"（24小时制+毫秒）
func logStartup(msg string) {
	Logger.Printf("[INIT] %s %s", time.Now().Format("15:04:05.000"), msg)
}

// ============================================================
// Execute()：CLI 程序真正入口
// ============================================================
// main() 是不传参数的，程序入口统一走 Execute()
// 这样设计的好处：测试时可以直接调用 Execute() 而不用启动新进程
//
// rootCmd.Execute() 是 cobra 提供的核心方法：
//  1. 解析命令行参数（os.Args）
//  2. 匹配子命令（list/info/stats...）
//  3. 调用对应 Run 函数
//  4. 返回 error（如果有）
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		// 错误输出到 stderr，退出码 1 表示异常
		// 注意：这里只打印错误信息，不打印堆栈（除非是开发阶段）
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ============================================================
// 全局变量：Store 接口
// ============================================================
// 这是一个"依赖注入"的设计：
//
//	root.go 的启动检查决定使用 PGStore 或 MockStore
//	所有子命令只依赖 Store 接口，不关心具体实现
//
// 接口的好处：
//  1. 测试时可以用 MockStore（不依赖真实数据库）
//  2. 以后可以换数据库（只要实现 Store 接口就行）
//  3. 子命令之间解耦，不会直接看到 *sql.DB
//
// Store 是 package cmd 级别的全局变量，所有子命令都能访问
var Store store.Store

// Set by the local Monorepo build via -ldflags -X. Keep ordinary builds unchanged.
var buildVersion string

// ============================================================
// 根命令定义
// ============================================================
// cobra.Command 是 cobra 库的核心结构，定义一个命令的所有属性
//
// Use：命令名称，用户输入的第一个词
// Short：简短描述，device-ctl -h 时显示
// Long：详细描述，device-ctl --help 时显示
var rootCmd = &cobra.Command{
	Version:           buildVersion,
	PersistentPreRunE: initializeRuntimeStore,
	Use:               "device-ctl",
	Short:             "alcedo DeviceOps 智能终端运维与设备管理平台",
	Long: `alcedo DeviceOps · 智能终端运维与设备管理平台
使用 device-ctl 查询、监控和管理终端设备。

使用示例：
  device-ctl list                    列出所有设备
  device-ctl list --region 华东      按区域筛选
  device-ctl info DEV-001            查看设备详情
  device-ctl stats DEV-001            查看设备统计
  device-ctl logs                    查看故障日志`,
}
