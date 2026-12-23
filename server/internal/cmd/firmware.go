// ============================================================
// firmware.go - 固件管理命令
// ============================================================
// 实现 "device-ctl firmware" 子命令
// 提供固件检查
// ============================================================

package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/spf13/cobra"
)

var firmwareRegion string // --region：按区域筛选

// ─── firmware 父命令 ──────────────────────────────────────
var firmwareCmd = &cobra.Command{
	Use:   "firmware",
	Short: "固件管理",
	Long:  `固件检查命令`,
}

// ─── firmware check 子命令 ─────────────────────────────────
var firmwareCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "检查固件更新",
	Long:  `检查设备是否有可用的固件更新`,
	Run: func(cmd *cobra.Command, args []string) {
		// 构建筛选条件
		filters := device.DeviceFilters{Region: firmwareRegion}

		// 查询设备
		devices, err := Store.ListDevices(filters)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}

		var needsUpgrade []struct {
			device device.Device
			target string
		}
		var unsupported []struct {
			device device.Device
			reason string
		}

		for _, d := range devices {
			eligibility := server.EvaluateConfiguredFirmwareEligibility(d)
			if !eligibility.Eligible {
				unsupported = append(unsupported, struct {
					device device.Device
					reason string
				}{d, eligibility.Reason})
				continue
			}
			if eligibility.Upgradable {
				needsUpgrade = append(needsUpgrade, struct {
					device device.Device
					target string
				}{d, eligibility.TargetVersion})
			}
		}

		if len(needsUpgrade) == 0 {
			fmt.Printf("无可升级设备；unsupported=%d\n", len(unsupported))
			for _, item := range unsupported {
				fmt.Printf("- %s (%s): %s\n", item.device.ID, item.device.Name, item.reason)
			}
			return
		}

		// 输出可升级的设备
		fmt.Printf("\n📦 以下 %d 台设备可升级固件（另有 %d 台 unsupported）\n\n", len(needsUpgrade), len(unsupported))

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\t名称\t当前版本\t可升级至")
		fmt.Fprintln(w, "--\t----\t--------\t--------")

		for _, item := range needsUpgrade {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
				item.device.ID, item.device.Name, item.device.Firmware, item.target)
		}
		w.Flush()

		fmt.Printf("\n💡 使用 'device-ctl firmware upgrade <device-id>' 升级单台设备\n")
		fmt.Printf("💡 使用 'device-ctl batch firmware --region %s' 批量升级\n", firmwareRegion)
	},
}

// ─── firmware upgrade 子命令 ───────────────────────────────
var (
	firmwareUpgradeVersion  string // --version：目标版本
	firmwareUpgradeSchedule string // --schedule：计划时间
)

var firmwareUpgradeCmd = &cobra.Command{
	Use:   "upgrade <device-id>",
	Short: "旧固件下发已停用",
	Args:  cobra.ExactArgs(1),
	RunE: func(_ *cobra.Command, _ []string) error {
		return fmt.Errorf("旧固件下发已停用，请使用 OTA")
	},
}

func init() {
	// check 的 flag
	firmwareCheckCmd.Flags().StringVarP(&firmwareRegion, "region", "r", "", "按区域筛选")

	// upgrade 的 flag
	firmwareUpgradeCmd.Flags().StringVarP(&firmwareUpgradeVersion, "version", "v", "", "兼容参数；实际目标版本只取平台 firmware catalog")
	firmwareUpgradeCmd.Flags().StringVarP(&firmwareUpgradeSchedule, "schedule", "s", "", "计划升级时间（如 02:00）")

	// 添加子命令
	firmwareCmd.AddCommand(firmwareCheckCmd)
	firmwareCmd.AddCommand(firmwareUpgradeCmd)

	rootCmd.AddCommand(firmwareCmd)
}
