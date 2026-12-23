package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

var (
	groupKind        string
	groupControlled  bool
	groupDescription string
	groupSource      string
	groupLocked      bool
	groupDeviceIDs   string
	groupRegion      string
	groupStatus      string
	groupType        string
	groupKeyword     string
	groupDimensions  string
)

var groupingCmd = &cobra.Command{
	Use:   "grouping",
	Short: "管理设备标签、项目和批量打标",
}

var groupingKeySetCmd = &cobra.Command{
	Use:   "key-set <key>",
	Short: "创建或更新标签 key",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		must(Store.UpsertLabelKey(context.Background(), store.LabelKey{
			Key: args[0], Kind: groupKind, Controlled: groupControlled, Description: groupDescription,
		}))
		fmt.Printf("已保存 label key: %s\n", args[0])
	},
}

var groupingKeyListCmd = &cobra.Command{
	Use:   "key-list",
	Short: "列出标签 key",
	Run: func(cmd *cobra.Command, args []string) {
		keys, err := Store.ListLabelKeys(context.Background())
		must(err)
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "KEY\tKIND\tCONTROLLED\tDESCRIPTION")
		for _, k := range keys {
			fmt.Fprintf(w, "%s\t%s\t%v\t%s\n", k.Key, k.Kind, k.Controlled, k.Description)
		}
		w.Flush()
	},
}

var groupingValueAddCmd = &cobra.Command{
	Use:   "value-add <key> <value>",
	Short: "给受控 key 增加白名单取值",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		must(Store.UpsertLabelValue(context.Background(), store.LabelValue{Key: args[0], Value: args[1]}))
		fmt.Printf("已保存 label value: %s=%s\n", args[0], args[1])
	},
}

var groupingValueListCmd = &cobra.Command{
	Use:   "value-list <key>",
	Short: "列出 key 的白名单取值",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		values, err := Store.ListLabelValues(context.Background(), args[0])
		must(err)
		for _, value := range values {
			fmt.Println(value)
		}
	},
}

var groupingLabelSetCmd = &cobra.Command{
	Use:   "label-set <device_id> <key> <value>",
	Short: "设置单台设备单值标签",
	Args:  cobra.ExactArgs(3),
	Run: func(cmd *cobra.Command, args []string) {
		must(Store.UpsertDeviceLabel(context.Background(), store.DeviceLabel{
			DeviceID: args[0], Key: args[1], Value: args[2], Source: groupSource, Locked: groupLocked,
		}))
		fmt.Printf("已设置设备标签: %s %s=%s\n", args[0], args[1], args[2])
	},
}

var groupingLabelListCmd = &cobra.Command{
	Use:   "label-list <device_id>",
	Short: "列出设备标签与 tags",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		labels, err := Store.ListDeviceLabels(context.Background(), args[0])
		must(err)
		tags, err := Store.ListDeviceTags(context.Background(), args[0])
		must(err)
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "TYPE\tKEY/TAG\tVALUE\tSOURCE\tLOCKED")
		for _, l := range labels {
			fmt.Fprintf(w, "label\t%s\t%s\t%s\t%v\n", l.Key, l.Value, l.Source, l.Locked)
		}
		for _, t := range tags {
			fmt.Fprintf(w, "tag\t%s\t\t\t\n", t.Tag)
		}
		w.Flush()
	},
}

var groupingTagAddCmd = &cobra.Command{
	Use:   "tag-add <device_id> <tag>",
	Short: "给设备增加自由 tag",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		must(Store.AddDeviceTag(context.Background(), store.DeviceTag{DeviceID: args[0], Tag: args[1]}))
		fmt.Printf("已增加设备 tag: %s %s\n", args[0], args[1])
	},
}

var groupingProjectSetCmd = &cobra.Command{
	Use:   "project-set <id> <display_name>",
	Short: "创建或更新项目薄注册表",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		must(Store.UpsertProject(context.Background(), store.Project{
			ID: args[0], DisplayName: args[1], Dimensions: splitCSV(groupDimensions),
		}))
		fmt.Printf("已保存项目: %s\n", args[0])
	},
}

var groupingProjectListCmd = &cobra.Command{
	Use:   "project-list",
	Short: "列出项目",
	Run: func(cmd *cobra.Command, args []string) {
		projects, err := Store.ListProjects(context.Background())
		must(err)
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tDISPLAY_NAME\tDIMENSIONS")
		for _, p := range projects {
			fmt.Fprintf(w, "%s\t%s\t%s\n", p.ID, p.DisplayName, strings.Join(p.Dimensions, ","))
		}
		w.Flush()
	},
}

var groupingBatchLabelCmd = &cobra.Command{
	Use:   "batch-label <key> <value>",
	Short: "按设备 ID 列表或现有筛选批量打标签",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		result, err := Store.BatchUpsertDeviceLabel(context.Background(), splitCSV(groupDeviceIDs), device.DeviceFilters{
			Region: groupRegion, Status: groupStatus, Type: groupType, Keyword: groupKeyword,
		}, store.DeviceLabel{Key: args[0], Value: args[1], Source: groupSource, Locked: groupLocked})
		must(err)
		fmt.Printf("批量打标完成: matched=%d updated=%d\n", result.Matched, result.Updated)
	},
}

var groupingImportRegionCmd = &cobra.Command{
	Use:   "import-region",
	Short: "把 devices.region 幂等灌入 device_labels",
	Run: func(cmd *cobra.Command, args []string) {
		n, err := Store.ImportRegionLabels(context.Background())
		must(err)
		fmt.Printf("region 灌入完成: %d\n", n)
	},
}

var groupingClusterLANCmd = &cobra.Command{
	Use:   "cluster-lan",
	Short: "按网络指纹自动生成 lan 标签",
	Run: func(cmd *cobra.Command, args []string) {
		result, err := Store.ClusterLANLabels(context.Background())
		must(err)
		fmt.Printf("LAN 归簇完成: matched=%d updated=%d skipped_locked=%d skipped_empty=%d\n",
			result.Matched, result.Updated, result.SkippedLocked, result.SkippedEmpty)
	},
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func init() {
	groupingKeySetCmd.Flags().StringVar(&groupKind, "kind", store.LabelKindFree, "key 类型: dimension/free/system")
	groupingKeySetCmd.Flags().BoolVar(&groupControlled, "controlled", false, "是否启用白名单受控取值")
	groupingKeySetCmd.Flags().StringVar(&groupDescription, "description", "", "描述")
	groupingLabelSetCmd.Flags().StringVar(&groupSource, "source", store.LabelSourceManual, "来源: manual/auto/import")
	groupingLabelSetCmd.Flags().BoolVar(&groupLocked, "locked", false, "是否锁定")
	groupingProjectSetCmd.Flags().StringVar(&groupDimensions, "dimensions", "", "有序维度集,逗号分隔")
	groupingBatchLabelCmd.Flags().StringVar(&groupDeviceIDs, "device-ids", "", "设备 ID 列表,逗号分隔")
	groupingBatchLabelCmd.Flags().StringVar(&groupRegion, "region", "", "按 region 筛选")
	groupingBatchLabelCmd.Flags().StringVar(&groupStatus, "status", "", "按 status 筛选")
	groupingBatchLabelCmd.Flags().StringVar(&groupType, "type", "", "按 type 筛选")
	groupingBatchLabelCmd.Flags().StringVar(&groupKeyword, "keyword", "", "按 keyword 筛选")
	groupingBatchLabelCmd.Flags().StringVar(&groupSource, "source", store.LabelSourceManual, "来源: manual/auto/import")
	groupingBatchLabelCmd.Flags().BoolVar(&groupLocked, "locked", false, "是否锁定")

	groupingCmd.AddCommand(
		groupingKeySetCmd, groupingKeyListCmd,
		groupingValueAddCmd, groupingValueListCmd,
		groupingLabelSetCmd, groupingLabelListCmd, groupingTagAddCmd,
		groupingProjectSetCmd, groupingProjectListCmd,
		groupingBatchLabelCmd, groupingImportRegionCmd, groupingClusterLANCmd,
	)
	rootCmd.AddCommand(groupingCmd)
}
