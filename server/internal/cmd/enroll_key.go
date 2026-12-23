package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

type enrollKeyFlags struct {
	id              string
	ttl             time.Duration
	maxEnrollments  int
	labelKey        string
	labelValue      string
	batchLabel      string
	requireApproval bool
	actor           string
	reason          string
	limit           int
	includeRevoked  bool
}

func newEnrollKeyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "enroll-key",
		Short: "管理统一注册 installer key",
	}
	cmd.AddCommand(newEnrollKeyCreateCommand())
	cmd.AddCommand(newEnrollKeyListCommand())
	cmd.AddCommand(newEnrollKeyRotateCommand())
	cmd.AddCommand(newEnrollKeyRevokeCommand())
	cmd.AddCommand(newEnrollKeyEventsCommand())
	return cmd
}

func newEnrollKeyCreateCommand() *cobra.Command {
	var f enrollKeyFlags
	cmd := &cobra.Command{
		Use:   "create",
		Short: "创建 installer key，明文只输出一次",
		RunE: func(cmd *cobra.Command, args []string) error {
			key, raw, err := buildCLIInstallerKey(f)
			if err != nil {
				return err
			}
			if err := Store.CreateInstallerKey(context.Background(), key); err != nil {
				return fmt.Errorf("创建 installer key 失败: %w", err)
			}
			printInstallerKeyWithSecret(cmd, key, raw)
			return nil
		},
	}
	addEnrollKeyWriteFlags(cmd, &f)
	return cmd
}

func newEnrollKeyListCommand() *cobra.Command {
	var f enrollKeyFlags
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出 installer key 元数据",
		RunE: func(cmd *cobra.Command, args []string) error {
			var revoked *bool
			if !f.includeRevoked {
				v := false
				revoked = &v
			}
			keys, err := Store.ListInstallerKeys(context.Background(), store.EnrollmentInstallerKeyFilter{Limit: f.limit, Revoked: revoked})
			if err != nil {
				return fmt.Errorf("查询 installer key 失败: %w", err)
			}
			for _, key := range keys {
				printInstallerKey(cmd, key)
			}
			if len(keys) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no installer keys")
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&f.limit, "limit", 100, "最多返回条数")
	cmd.Flags().BoolVar(&f.includeRevoked, "all", false, "包含已吊销 key")
	return cmd
}

func newEnrollKeyRotateCommand() *cobra.Command {
	var f enrollKeyFlags
	cmd := &cobra.Command{
		Use:   "rotate <old-key-id>",
		Short: "吊销旧 key 并创建新 installer key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, raw, err := buildCLIInstallerKey(f)
			if err != nil {
				return err
			}
			actor := actorOrDefault(f.actor)
			if err := Store.RotateInstallerKey(context.Background(), args[0], key, actor, f.reason); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("installer key 不存在或已吊销: %s", args[0])
				}
				return fmt.Errorf("轮换 installer key 失败: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "old_key_id: %s\n", args[0])
			printInstallerKeyWithSecret(cmd, key, raw)
			return nil
		},
	}
	addEnrollKeyWriteFlags(cmd, &f)
	cmd.Flags().StringVar(&f.reason, "reason", "", "轮换原因")
	return cmd
}

func newEnrollKeyRevokeCommand() *cobra.Command {
	var f enrollKeyFlags
	cmd := &cobra.Command{
		Use:   "revoke <key-id>",
		Short: "立即吊销 installer key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := Store.RevokeInstallerKey(context.Background(), args[0], actorOrDefault(f.actor), f.reason); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("installer key 不存在或已吊销: %s", args[0])
				}
				return fmt.Errorf("吊销 installer key 失败: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "revoked: true\nkey_id: %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&f.actor, "actor", "", "操作人")
	cmd.Flags().StringVar(&f.reason, "reason", "", "吊销原因")
	return cmd
}

func newEnrollKeyEventsCommand() *cobra.Command {
	var f enrollKeyFlags
	cmd := &cobra.Command{
		Use:   "events <key-id>",
		Short: "查看 installer key 审计事件",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			events, err := Store.ListInstallerKeyEvents(context.Background(), args[0], f.limit)
			if err != nil {
				return fmt.Errorf("查询 installer key audit 失败: %w", err)
			}
			for _, ev := range events {
				fmt.Fprintf(cmd.OutOrStdout(), "%s action=%s actor=%s reason=%q at=%s\n",
					ev.KeyID, ev.Action, ev.Actor, ev.Reason, ev.CreatedAt.Format(time.RFC3339))
			}
			if len(events) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no events")
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&f.limit, "limit", 100, "最多返回条数")
	return cmd
}

func addEnrollKeyWriteFlags(cmd *cobra.Command, f *enrollKeyFlags) {
	cmd.Flags().StringVar(&f.id, "id", "", "指定 key id，默认自动生成")
	cmd.Flags().DurationVar(&f.ttl, "ttl", 30*24*time.Hour, "有效期，例如 720h")
	cmd.Flags().IntVar(&f.maxEnrollments, "max-enrollments", 0, "最大注册次数，0 表示不限")
	cmd.Flags().StringVar(&f.labelKey, "label-key", "", "注册成功后写入设备的标签 key")
	cmd.Flags().StringVar(&f.labelValue, "label-value", "", "注册成功后写入设备的标签 value")
	cmd.Flags().StringVar(&f.batchLabel, "batch-label", "", "批次标签")
	cmd.Flags().BoolVar(&f.requireApproval, "require-approval", false, "注册后进入 pending，需运维审批")
	cmd.Flags().StringVar(&f.actor, "actor", "", "操作人")
}

func buildCLIInstallerKey(f enrollKeyFlags) (store.EnrollmentInstallerKey, string, error) {
	id := strings.TrimSpace(f.id)
	var err error
	if id == "" {
		id, err = store.GenerateInstallerKeyID()
		if err != nil {
			return store.EnrollmentInstallerKey{}, "", err
		}
	}
	if f.ttl <= 0 {
		return store.EnrollmentInstallerKey{}, "", fmt.Errorf("--ttl 必须大于 0")
	}
	if f.maxEnrollments < 0 {
		return store.EnrollmentInstallerKey{}, "", fmt.Errorf("--max-enrollments 不能小于 0")
	}
	raw, err := store.GenerateInstallerKeySecret()
	if err != nil {
		return store.EnrollmentInstallerKey{}, "", err
	}
	now := time.Now()
	return store.EnrollmentInstallerKey{
		ID:              id,
		SecretPlaintext: raw,
		LabelKey:        f.labelKey,
		LabelValue:      f.labelValue,
		BatchLabel:      f.batchLabel,
		RequireApproval: f.requireApproval,
		MaxEnrollments:  f.maxEnrollments,
		ExpiresAt:       now.Add(f.ttl),
		CreatedBy:       actorOrDefault(f.actor),
		CreatedAt:       now,
	}, raw, nil
}

func printInstallerKeyWithSecret(cmd *cobra.Command, key store.EnrollmentInstallerKey, raw string) {
	printInstallerKey(cmd, key)
	fmt.Fprintf(cmd.OutOrStdout(), "installer_key: %s\n", raw)
	fmt.Fprintln(cmd.OutOrStdout(), "one_time: true")
}

func printInstallerKey(cmd *cobra.Command, key store.EnrollmentInstallerKey) {
	remaining := 0
	if key.MaxEnrollments > 0 {
		remaining = key.MaxEnrollments - key.EnrollCount
		if remaining < 0 {
			remaining = 0
		}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "key_id: %s\n", key.ID)
	fmt.Fprintf(cmd.OutOrStdout(), "status: %s\n", cliInstallerKeyStatus(key, time.Now()))
	fmt.Fprintf(cmd.OutOrStdout(), "require_approval: %t\n", key.RequireApproval)
	fmt.Fprintf(cmd.OutOrStdout(), "max_enrollments: %d\n", key.MaxEnrollments)
	fmt.Fprintf(cmd.OutOrStdout(), "enroll_count: %d\n", key.EnrollCount)
	fmt.Fprintf(cmd.OutOrStdout(), "remaining_enrollments: %d\n", remaining)
	if !key.ExpiresAt.IsZero() {
		fmt.Fprintf(cmd.OutOrStdout(), "expires_at: %s\n", key.ExpiresAt.Format(time.RFC3339))
	}
	if key.BatchLabel != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "batch_label: %s\n", key.BatchLabel)
	}
	if key.LabelKey != "" || key.LabelValue != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "label: %s=%s\n", key.LabelKey, key.LabelValue)
	}
	if key.CreatedBy != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "created_by: %s\n", key.CreatedBy)
	}
}

func cliInstallerKeyStatus(key store.EnrollmentInstallerKey, now time.Time) string {
	if key.Revoked {
		return "revoked"
	}
	if !key.ExpiresAt.IsZero() && now.After(key.ExpiresAt) {
		return "expired"
	}
	if key.MaxEnrollments > 0 && key.EnrollCount >= key.MaxEnrollments {
		return "exhausted"
	}
	return "active"
}

func actorOrDefault(actor string) string {
	if actor = strings.TrimSpace(actor); actor != "" {
		return actor
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return u
	}
	return "device-ctl"
}

func init() {
	rootCmd.AddCommand(newEnrollKeyCommand())
}
