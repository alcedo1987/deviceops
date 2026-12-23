package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

const bytesPerMbit = 1024 * 1024 / 8

func newRateLimitCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ratelimit",
		Short: "查看和调整全局限流配置",
	}
	cmd.AddCommand(newRateLimitGetCommand())
	cmd.AddCommand(newRateLimitSetCommand())
	return cmd
}

func newRateLimitGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get",
		Short: "查看当前限流配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := Store.GetRateLimitConfig(context.Background())
			if err != nil {
				return fmt.Errorf("读取限流配置失败: %w", err)
			}
			printRateLimitConfig(cmd, cfg)
			return nil
		},
	}
}

func newRateLimitSetCommand() *cobra.Command {
	var mbps int64
	var maxPushes int

	cmd := &cobra.Command{
		Use:   "set",
		Short: "更新全局限流配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("mbps") && !cmd.Flags().Changed("max-pushes") {
				return fmt.Errorf("至少指定 --mbps 或 --max-pushes")
			}

			cfg, err := Store.GetRateLimitConfig(context.Background())
			if err != nil {
				return fmt.Errorf("读取限流配置失败: %w", err)
			}
			if cmd.Flags().Changed("mbps") {
				if mbps <= 0 {
					return fmt.Errorf("--mbps 必须大于 0")
				}
				cfg.BPSLimit = mbpsToBPS(mbps)
			}
			if cmd.Flags().Changed("max-pushes") {
				if maxPushes <= 0 {
					return fmt.Errorf("--max-pushes 必须大于 0")
				}
				cfg.MaxConcurrentPushes = maxPushes
			}
			cfg.UpdatedAt = time.Now()

			if err := Store.SetRateLimitConfig(context.Background(), cfg); err != nil {
				return fmt.Errorf("更新限流配置失败: %w", err)
			}
			printRateLimitConfig(cmd, cfg)
			return nil
		},
	}
	cmd.Flags().Int64Var(&mbps, "mbps", 0, "限速值，单位 Mbps")
	cmd.Flags().IntVar(&maxPushes, "max-pushes", 0, "最大并发推送数")
	return cmd
}

func printRateLimitConfig(cmd *cobra.Command, cfg store.RateLimitConfig) {
	fmt.Fprintf(cmd.OutOrStdout(), "bps_limit: %d\n", cfg.BPSLimit)
	fmt.Fprintf(cmd.OutOrStdout(), "mbps: %d\n", bpsToMbps(cfg.BPSLimit))
	fmt.Fprintf(cmd.OutOrStdout(), "max_concurrent_pushes: %d\n", cfg.MaxConcurrentPushes)
	if !cfg.UpdatedAt.IsZero() {
		fmt.Fprintf(cmd.OutOrStdout(), "updated_at: %s\n", cfg.UpdatedAt.Format(time.RFC3339))
	}
}

func mbpsToBPS(mbps int64) int64 {
	return mbps * bytesPerMbit
}

func bpsToMbps(bps int64) int64 {
	return bps / bytesPerMbit
}

func init() {
	rootCmd.AddCommand(newRateLimitCommand())
}
