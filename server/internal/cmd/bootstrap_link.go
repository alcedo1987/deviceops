package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

type bootstrapLinkFlags struct {
	installerKeyID string
	serverHost     string
	serverPort     int
	useTLS         bool
	fileID         string
	ttl            time.Duration
	maxUses        int
	baseURL        string
	actor          string
	reason         string
	limit          int
	includeRevoked bool
}

func newBootstrapLinkCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bootstrap-link",
		Short: "管理 D2 装机引导链接(运维签发短时链接 → 现场拉 URL 取预填配置)",
	}
	cmd.AddCommand(newBootstrapLinkCreateCommand())
	cmd.AddCommand(newBootstrapLinkListCommand())
	cmd.AddCommand(newBootstrapLinkRevokeCommand())
	return cmd
}

func newBootstrapLinkCreateCommand() *cobra.Command {
	var f bootstrapLinkFlags
	cmd := &cobra.Command{
		Use:   "create",
		Short: "签发引导链接,一次性 URL 只输出一次",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(f.installerKeyID) == "" {
				return fmt.Errorf("--installer-key-id 必填")
			}
			if f.ttl <= 0 {
				return fmt.Errorf("--ttl 必须大于 0")
			}
			if f.maxUses < 0 {
				return fmt.Errorf("--max-uses 不能小于 0")
			}
			id, err := store.GenerateBootstrapLinkID()
			if err != nil {
				return err
			}
			token, err := store.GenerateBootstrapToken()
			if err != nil {
				return err
			}
			now := time.Now()
			link := store.BootstrapLink{
				ID:             id,
				TokenPlaintext: token,
				InstallerKeyID: strings.TrimSpace(f.installerKeyID),
				ServerHost:     strings.TrimSpace(f.serverHost),
				ServerPort:     f.serverPort,
				UseTLS:         f.useTLS,
				FileID:         strings.TrimSpace(f.fileID),
				MaxUses:        f.maxUses,
				ExpiresAt:      now.Add(f.ttl),
				CreatedBy:      actorOrDefault(f.actor),
				CreatedAt:      now,
			}
			if err := Store.CreateBootstrapLink(context.Background(), link); err != nil {
				return fmt.Errorf("创建引导链接失败: %w", err)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "link_id: %s\n", link.ID)
			fmt.Fprintf(out, "installer_key_id: %s\n", link.InstallerKeyID)
			fmt.Fprintf(out, "expires_at: %s\n", link.ExpiresAt.Format(time.RFC3339))
			fmt.Fprintf(out, "max_uses: %d\n", link.MaxUses)
			base := strings.TrimRight(strings.TrimSpace(f.baseURL), "/")
			if base != "" {
				fmt.Fprintf(out, "bootstrap_url: %s/bootstrap/%s\n", base, token)
			} else {
				fmt.Fprintf(out, "bootstrap_path: /bootstrap/%s\n", token)
				fmt.Fprintln(out, "# 提示:传 --base-url <https://host:port> 可直接得到可点 URL")
			}
			fmt.Fprintln(out, "one_time: true")
			return nil
		},
	}
	cmd.Flags().StringVar(&f.installerKeyID, "installer-key-id", "", "绑定的 installer key id(必填)")
	cmd.Flags().StringVar(&f.serverHost, "server-host", "", "设备连接的 server host(写入预填 config)")
	cmd.Flags().IntVar(&f.serverPort, "server-port", 0, "设备连接的 server port(0=用设备端默认 9090)")
	cmd.Flags().BoolVar(&f.useTLS, "use-tls", false, "设备连接是否启用 TLS")
	cmd.Flags().StringVar(&f.fileID, "file-id", "", "在线模式装机包 file_id(可选,留空走离线本地包)")
	cmd.Flags().DurationVar(&f.ttl, "ttl", 2*time.Hour, "链接有效期,例如 2h")
	cmd.Flags().IntVar(&f.maxUses, "max-uses", 0, "最大使用次数,0 表示不限")
	cmd.Flags().StringVar(&f.baseURL, "base-url", "", "对外基础 URL,用于拼可点链接")
	cmd.Flags().StringVar(&f.actor, "actor", "", "操作人")
	return cmd
}

func newBootstrapLinkListCommand() *cobra.Command {
	var f bootstrapLinkFlags
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出引导链接元数据(不含 token 明文)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var revoked *bool
			if !f.includeRevoked {
				v := false
				revoked = &v
			}
			links, err := Store.ListBootstrapLinks(context.Background(), store.BootstrapLinkFilter{
				InstallerKeyID: strings.TrimSpace(f.installerKeyID),
				Revoked:        revoked,
				Limit:          f.limit,
			})
			if err != nil {
				return fmt.Errorf("查询引导链接失败: %w", err)
			}
			for _, link := range links {
				printBootstrapLink(cmd, link)
			}
			if len(links) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no bootstrap links")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&f.installerKeyID, "installer-key-id", "", "按 installer key 过滤")
	cmd.Flags().IntVar(&f.limit, "limit", 100, "最多返回条数")
	cmd.Flags().BoolVar(&f.includeRevoked, "all", false, "包含已吊销链接")
	return cmd
}

func newBootstrapLinkRevokeCommand() *cobra.Command {
	var f bootstrapLinkFlags
	cmd := &cobra.Command{
		Use:   "revoke <link-id>",
		Short: "立即吊销引导链接",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := Store.RevokeBootstrapLink(context.Background(), args[0], actorOrDefault(f.actor), f.reason); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("引导链接不存在或已吊销: %s", args[0])
				}
				return fmt.Errorf("吊销引导链接失败: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "revoked: true\nlink_id: %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&f.actor, "actor", "", "操作人")
	cmd.Flags().StringVar(&f.reason, "reason", "", "吊销原因")
	return cmd
}

func printBootstrapLink(cmd *cobra.Command, link store.BootstrapLink) {
	out := cmd.OutOrStdout()
	remaining := 0
	if link.MaxUses > 0 {
		remaining = link.MaxUses - link.UseCount
		if remaining < 0 {
			remaining = 0
		}
	}
	fmt.Fprintf(out, "link_id: %s\n", link.ID)
	fmt.Fprintf(out, "status: %s\n", cliBootstrapLinkStatus(link, time.Now()))
	fmt.Fprintf(out, "installer_key_id: %s\n", link.InstallerKeyID)
	if link.ServerHost != "" {
		fmt.Fprintf(out, "server_host: %s\n", link.ServerHost)
	}
	if link.FileID != "" {
		fmt.Fprintf(out, "file_id: %s\n", link.FileID)
	}
	fmt.Fprintf(out, "max_uses: %d\n", link.MaxUses)
	fmt.Fprintf(out, "use_count: %d\n", link.UseCount)
	fmt.Fprintf(out, "remaining_uses: %d\n", remaining)
	if !link.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "expires_at: %s\n", link.ExpiresAt.Format(time.RFC3339))
	}
	if link.LastUsedAt != nil {
		fmt.Fprintf(out, "last_used_at: %s\n", link.LastUsedAt.Format(time.RFC3339))
	}
	if link.CreatedBy != "" {
		fmt.Fprintf(out, "created_by: %s\n", link.CreatedBy)
	}
	fmt.Fprintln(out, "---")
}

func cliBootstrapLinkStatus(link store.BootstrapLink, now time.Time) string {
	if link.Revoked {
		return "revoked"
	}
	if !link.ExpiresAt.IsZero() && now.After(link.ExpiresAt) {
		return "expired"
	}
	if link.MaxUses > 0 && link.UseCount >= link.MaxUses {
		return "exhausted"
	}
	return "active"
}

func init() {
	rootCmd.AddCommand(newBootstrapLinkCommand())
}
