package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

func newP2PCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "p2p",
		Short: "查看和调整 P2P 配置",
	}
	cmd.AddCommand(newP2PGetCommand())
	cmd.AddCommand(newP2PSetCommand())
	cmd.AddCommand(newP2PReportCommand("report"))
	cmd.AddCommand(newP2PPolicyCommand())
	cmd.AddCommand(newP2PResolveCommand())
	return cmd
}

func newP2PGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "查看当前 P2P 配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := Store.GetP2PConfig(context.Background())
			if err != nil {
				return fmt.Errorf("读取 P2P 配置失败: %w", err)
			}
			return printP2PConfigJSON(cmd, cfg)
		},
	}
}

func newP2PSetCommand() *cobra.Command {
	var ttlHours int
	var shareRatio float64
	var cellularEnabled bool
	var maxUploadKbps int

	cmd := &cobra.Command{
		Use:   "set",
		Short: "更新 P2P 配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := cmd.Flags()
			if !flags.Changed("ttl-hours") &&
				!flags.Changed("share-ratio") &&
				!flags.Changed("cellular-enabled") &&
				!flags.Changed("max-upload-kbps") {
				return fmt.Errorf("至少指定一个 P2P 配置参数")
			}

			cfg, err := Store.GetP2PConfig(context.Background())
			if err != nil {
				return fmt.Errorf("读取 P2P 配置失败: %w", err)
			}
			if flags.Changed("ttl-hours") {
				if ttlHours <= 0 {
					return fmt.Errorf("--ttl-hours 必须大于 0")
				}
				cfg.SeedingTTLSeconds = int((time.Duration(ttlHours) * time.Hour).Seconds())
			}
			if flags.Changed("share-ratio") {
				if shareRatio <= 0 {
					return fmt.Errorf("--share-ratio 必须大于 0")
				}
				cfg.MaxShareRatio = shareRatio
			}
			if flags.Changed("cellular-enabled") {
				cfg.CellularSeedingEnabled = cellularEnabled
			}
			if flags.Changed("max-upload-kbps") {
				if maxUploadKbps < 0 {
					return fmt.Errorf("--max-upload-kbps 必须大于等于 0")
				}
				cfg.MaxUploadKbps = maxUploadKbps
			}
			cfg.UpdatedAt = time.Now()

			if err := Store.SetP2PConfig(context.Background(), cfg); err != nil {
				return fmt.Errorf("更新 P2P 配置失败: %w", err)
			}
			return printP2PConfigJSON(cmd, cfg)
		},
	}
	cmd.Flags().IntVar(&ttlHours, "ttl-hours", 0, "P2P 做种 TTL，单位小时")
	cmd.Flags().Float64Var(&shareRatio, "share-ratio", 0, "P2P 最大分享率")
	cmd.Flags().BoolVar(&cellularEnabled, "cellular-enabled", false, "是否允许蜂窝网络做种 (reserved for GA)")
	cmd.Flags().IntVar(&maxUploadKbps, "max-upload-kbps", 0, "最大上传速率 KB/s，0 表示不限速 (reserved for GA)")
	return cmd
}

func printP2PConfigJSON(cmd *cobra.Command, cfg store.P2PConfig) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(cfg)
}

func newP2PReportCommand(use string) *cobra.Command {
	var fromRaw, toRaw string
	var labels []string
	cmd := &cobra.Command{
		Use:   use,
		Short: "查看 P2P 命中率与省流量估算 KPI",
		RunE: func(cmd *cobra.Command, args []string) error {
			from, to, err := parseP2PReportWindow(fromRaw, toRaw)
			if err != nil {
				return err
			}
			selector, err := parseP2PReportLabels(labels)
			if err != nil {
				return err
			}
			stats, err := Store.GetP2PStats(context.Background(), store.P2PStatsQuery{
				From:          from,
				To:            to,
				LabelSelector: selector,
			})
			if err != nil {
				return fmt.Errorf("读取 P2P KPI 失败: %w", err)
			}
			offenders, err := Store.GetCellularUploadOffenders(context.Background(), selector)
			if err != nil {
				return fmt.Errorf("读取蜂窝上传守门失败: %w", err)
			}
			guard := store.CellularUploadGuard{DeviceCount: len(offenders), Devices: offenders}
			for _, o := range offenders {
				guard.TotalBytes += o.Bytes
			}
			return printJSON(cmd, struct {
				store.P2PStats
				CellularUploadGuard store.CellularUploadGuard `json:"cellular_upload_guard"`
			}{stats, guard})
		},
	}
	cmd.Flags().StringVar(&fromRaw, "from", "", "统计窗口起点，RFC3339；默认过去 24 小时")
	cmd.Flags().StringVar(&toRaw, "to", "", "统计窗口终点，RFC3339；默认当前时间")
	cmd.Flags().StringArrayVar(&labels, "label", nil, "标签过滤，格式 key=value，可重复")
	return cmd
}

func parseP2PReportWindow(fromRaw, toRaw string) (time.Time, time.Time, error) {
	to := time.Now()
	var err error
	if strings.TrimSpace(toRaw) != "" {
		to, err = time.Parse(time.RFC3339, toRaw)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("--to 必须是 RFC3339 时间")
		}
	}
	from := to.Add(-24 * time.Hour)
	if strings.TrimSpace(fromRaw) != "" {
		from, err = time.Parse(time.RFC3339, fromRaw)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("--from 必须是 RFC3339 时间")
		}
	}
	if !from.Before(to) {
		return time.Time{}, time.Time{}, fmt.Errorf("--from 必须早于 --to")
	}
	return from, to, nil
}

func parseP2PReportLabels(entries []string) (map[string]string, error) {
	labels := map[string]string{}
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			return nil, fmt.Errorf("--label 必须是 key=value: %s", entry)
		}
		labels[key] = value
	}
	return labels, nil
}

func newP2PPolicyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "管理 P2P 配置化策略",
	}
	cmd.AddCommand(newP2PPolicyListCommand())
	cmd.AddCommand(newP2PPolicyGetCommand())
	cmd.AddCommand(newP2PPolicyCreateCommand())
	cmd.AddCommand(newP2PPolicyUpdateCommand())
	cmd.AddCommand(newP2PPolicyDeleteCommand())
	cmd.AddCommand(newP2PPolicySelectorOptionsCommand())
	cmd.AddCommand(newP2PPolicyImportCommand())
	return cmd
}

type p2pPolicyFlagOptions struct {
	raw       string
	name      string
	priority  int
	network   string
	enabled   bool
	selectors []string
	config    []string
	file      string
	replace   bool
}

func newP2PPolicyListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "列出 P2P 策略",
		RunE: func(cmd *cobra.Command, args []string) error {
			policies, err := Store.ListP2PPolicies(context.Background())
			if err != nil {
				return fmt.Errorf("读取 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, map[string]interface{}{"policies": policies, "total": len(policies)})
		},
	}
}

func newP2PPolicyGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get <policy-id>",
		Short: "查看 P2P 策略",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parsePolicyIDArg(args[0])
			if err != nil {
				return err
			}
			policy, err := Store.GetP2PPolicy(context.Background(), id)
			if err != nil {
				return fmt.Errorf("读取 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, policy)
		},
	}
}

func newP2PPolicyCreateCommand() *cobra.Command {
	var opts p2pPolicyFlagOptions
	cmd := &cobra.Command{
		Use:   "create [--json '<policy-json>' | --name NAME --selector key=value --config field=value]",
		Short: "创建 P2P 策略",
		RunE: func(cmd *cobra.Command, args []string) error {
			policy, err := p2pPolicyFromCreateFlags(cmd, opts)
			if err != nil {
				return err
			}
			created, err := Store.CreateP2PPolicy(context.Background(), policy)
			if err != nil {
				return fmt.Errorf("创建 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, created)
		},
	}
	addP2PPolicyEditFlags(cmd, &opts, true)
	return cmd
}

func newP2PPolicyUpdateCommand() *cobra.Command {
	var opts p2pPolicyFlagOptions
	cmd := &cobra.Command{
		Use:   "update <policy-id> [--json '<policy-json>' | --selector key=value --config field=value]",
		Short: "更新 P2P 策略",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parsePolicyIDArg(args[0])
			if err != nil {
				return err
			}
			policy, err := p2pPolicyFromUpdateFlags(cmd, id, opts)
			if err != nil {
				return err
			}
			updated, err := Store.UpdateP2PPolicy(context.Background(), policy)
			if err != nil {
				return fmt.Errorf("更新 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, updated)
		},
	}
	addP2PPolicyEditFlags(cmd, &opts, false)
	return cmd
}

func newP2PPolicyDeleteCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <policy-id>",
		Short: "删除 P2P 策略",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := parsePolicyIDArg(args[0])
			if err != nil {
				return err
			}
			if err := Store.DeleteP2PPolicy(context.Background(), id); err != nil {
				return fmt.Errorf("删除 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, map[string]interface{}{"deleted": true, "id": id})
		},
	}
}

func newP2PPolicySelectorOptionsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "selector-options",
		Short: "列出可用于 P2P selector authoring 的标签 key 和受控取值",
		RunE: func(cmd *cobra.Command, args []string) error {
			options, err := Store.ListP2PPolicySelectorOptions(context.Background())
			if err != nil {
				return fmt.Errorf("读取 selector options 失败: %w", err)
			}
			return printJSON(cmd, map[string]interface{}{"selector_options": options, "total": len(options)})
		},
	}
}

func newP2PPolicyImportCommand() *cobra.Command {
	var opts p2pPolicyFlagOptions
	cmd := &cobra.Command{
		Use:   "import --file policies.yaml",
		Short: "从 YAML/JSON 导入一组 P2P 策略",
		RunE: func(cmd *cobra.Command, args []string) error {
			body, err := readP2PPolicyImportFile(opts.file)
			if err != nil {
				return err
			}
			req, err := store.DecodeP2PPolicyImport(body, contentTypeForPolicyImport(opts.file))
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("replace") {
				req.Replace = opts.replace
			}
			result, err := store.ImportP2PPolicies(context.Background(), Store, req)
			if err != nil {
				return fmt.Errorf("导入 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, result)
		},
	}
	cmd.Flags().StringVarP(&opts.file, "file", "f", "", "策略 YAML/JSON 文件路径；用 - 从 stdin 读取")
	cmd.Flags().BoolVar(&opts.replace, "replace", false, "导入前删除现有策略")
	cmd.MarkFlagRequired("file")
	return cmd
}

func newP2PResolveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "resolve <device-id>",
		Short: "预览设备生效 P2P 配置",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			preview, err := Store.PreviewP2PPolicy(context.Background(), args[0])
			if err != nil {
				return fmt.Errorf("解析 P2P 策略失败: %w", err)
			}
			return printJSON(cmd, preview)
		},
	}
}

func decodePolicyJSON(raw string) (store.P2PPolicy, error) {
	if raw == "" {
		return store.P2PPolicy{}, fmt.Errorf("--json 必填")
	}
	var policy store.P2PPolicy
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return store.P2PPolicy{}, fmt.Errorf("解析策略 JSON 失败: %w", err)
	}
	return policy, nil
}

func addP2PPolicyEditFlags(cmd *cobra.Command, opts *p2pPolicyFlagOptions, create bool) {
	opts.network = store.P2PPolicyNetworkAny
	opts.enabled = true
	cmd.Flags().StringVar(&opts.raw, "json", "", "策略 JSON，含 name/priority/network/enabled/config/selectors")
	cmd.Flags().StringVar(&opts.name, "name", "", "策略名称")
	cmd.Flags().IntVar(&opts.priority, "priority", 0, "策略优先级，数值越大越后覆盖")
	cmd.Flags().StringVar(&opts.network, "network", store.P2PPolicyNetworkAny, "网络过滤:any/cellular/wifi/ethernet")
	cmd.Flags().BoolVar(&opts.enabled, "enabled", true, "是否启用策略")
	cmd.Flags().StringArrayVar(&opts.selectors, "selector", nil, "标签 selector，格式 key=value，可重复")
	cmd.Flags().StringArrayVar(&opts.config, "config", nil, "配置覆盖，格式 field=value，可重复；value 省略需用 JSON null")
	if create {
		cmd.Flags().Lookup("name").Usage = "策略名称；未使用 --json 时必填"
	}
}

func p2pPolicyFromCreateFlags(cmd *cobra.Command, opts p2pPolicyFlagOptions) (store.P2PPolicy, error) {
	if opts.raw != "" {
		return decodePolicyJSON(opts.raw)
	}
	if strings.TrimSpace(opts.name) == "" {
		return store.P2PPolicy{}, fmt.Errorf("--name 必填，或使用 --json")
	}
	policy := store.P2PPolicy{Name: opts.name, Priority: opts.priority, Network: opts.network, Enabled: opts.enabled}
	selectors, err := parseP2PPolicySelectors(opts.selectors)
	if err != nil {
		return store.P2PPolicy{}, err
	}
	policy.Selectors = selectors
	if err := applyP2PPolicyConfigEntries(&policy.Config, opts.config); err != nil {
		return store.P2PPolicy{}, err
	}
	return policy, nil
}

func p2pPolicyFromUpdateFlags(cmd *cobra.Command, id int64, opts p2pPolicyFlagOptions) (store.P2PPolicy, error) {
	if opts.raw != "" {
		policy, err := decodePolicyJSON(opts.raw)
		policy.ID = id
		return policy, err
	}
	existing, err := Store.GetP2PPolicy(context.Background(), id)
	if err != nil {
		return store.P2PPolicy{}, fmt.Errorf("读取 P2P 策略失败: %w", err)
	}
	policy := *existing
	flags := cmd.Flags()
	if flags.Changed("name") {
		policy.Name = opts.name
	}
	if flags.Changed("priority") {
		policy.Priority = opts.priority
	}
	if flags.Changed("network") {
		policy.Network = opts.network
	}
	if flags.Changed("enabled") {
		policy.Enabled = opts.enabled
	}
	if flags.Changed("selector") {
		selectors, err := parseP2PPolicySelectors(opts.selectors)
		if err != nil {
			return store.P2PPolicy{}, err
		}
		policy.Selectors = selectors
	}
	if err := applyP2PPolicyConfigEntries(&policy.Config, opts.config); err != nil {
		return store.P2PPolicy{}, err
	}
	return policy, nil
}

func parseP2PPolicySelectors(entries []string) ([]store.P2PPolicySelector, error) {
	out := make([]store.P2PPolicySelector, 0, len(entries))
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("--selector 必须是 key=value: %s", entry)
		}
		out = append(out, store.P2PPolicySelector{Key: strings.TrimSpace(key), Value: strings.TrimSpace(value)})
	}
	return out, nil
}

func applyP2PPolicyConfigEntries(cfg *store.NullableP2PConfig, entries []string) error {
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" {
			return fmt.Errorf("--config 必须是 field=value: %s", entry)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "seeding_ttl_seconds":
			v, err := parseNonNegativeIntConfig(key, value, false)
			if err != nil {
				return err
			}
			cfg.SeedingTTLSeconds = &v
		case "max_share_ratio":
			v, err := strconv.ParseFloat(value, 64)
			if err != nil || v <= 0 {
				return fmt.Errorf("max_share_ratio 必须大于 0")
			}
			cfg.MaxShareRatio = &v
		case "cellular_seeding_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("cellular_seeding_enabled 必须是 bool")
			}
			cfg.CellularSeedingEnabled = &v
		case "max_upload_kbps":
			v, err := parseNonNegativeIntConfig(key, value, true)
			if err != nil {
				return err
			}
			cfg.MaxUploadKbps = &v
		case "p2p_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("p2p_enabled 必须是 bool")
			}
			cfg.P2PEnabled = &v
		case "seeding_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("seeding_enabled 必须是 bool")
			}
			cfg.SeedingEnabled = &v
		case "max_upload_peers":
			v, err := parseNonNegativeIntConfig(key, value, true)
			if err != nil {
				return err
			}
			cfg.MaxUploadPeers = &v
		case "lan_upload_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("lan_upload_enabled 必须是 bool")
			}
			cfg.LANUploadEnabled = &v
		case "wan_upload_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("wan_upload_enabled 必须是 bool")
			}
			cfg.WANUploadEnabled = &v
		case "cellular_download_enabled":
			v, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("cellular_download_enabled 必须是 bool")
			}
			cfg.CellularDownloadEnabled = &v
		case "min_file_size_mb_for_p2p":
			v, err := parseNonNegativeIntConfig(key, value, true)
			if err != nil {
				return err
			}
			cfg.MinFileSizeMBForP2P = &v
		default:
			return fmt.Errorf("未知 P2P config 字段: %s", key)
		}
	}
	return nil
}

func parseNonNegativeIntConfig(key, value string, allowZero bool) (int, error) {
	v, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s 必须是整数", key)
	}
	if allowZero && v < 0 {
		return 0, fmt.Errorf("%s 必须大于等于 0", key)
	}
	if !allowZero && v <= 0 {
		return 0, fmt.Errorf("%s 必须大于 0", key)
	}
	return v, nil
}

func readP2PPolicyImportFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取策略文件失败: %w", err)
	}
	return body, nil
}

func contentTypeForPolicyImport(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		return "application/x-yaml"
	}
	return "application/json"
}

func parsePolicyIDArg(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("policy id 必须是正整数")
	}
	return id, nil
}

func printJSON(cmd *cobra.Command, v interface{}) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	return encoder.Encode(v)
}

func init() {
	rootCmd.AddCommand(newP2PCommand())
}
