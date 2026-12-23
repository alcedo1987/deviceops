package cmd

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/spf13/cobra"
)

func init() {
	dbCommands := &cobra.Command{
		Use:   "db",
		Short: "管理 DeviceOps PostgreSQL schema 和初始数据",
		// Database maintenance commands use their own role and readiness rules.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	}
	dbCommands.AddCommand(
		&cobra.Command{
			Use:   "migrate",
			Short: "使用 DEVICEOPS_MIGRATION_DSN 应用版本化迁移",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
				defer cancel()
				return runDatabaseCommand(ctx, "DEVICEOPS_MIGRATION_DSN", migrations.Apply)
			},
		},
		&cobra.Command{
			Use:   "verify",
			Short: "使用 DATABASE_URL 只读校验当前版本的迁移账本",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
				defer cancel()
				return runDatabaseCommand(ctx, "DATABASE_URL", migrations.Verify)
			},
		},
		&cobra.Command{
			Use:   "seed",
			Short: "使用 DATABASE_URL 写入初始数据",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
				defer cancel()
				return runDatabaseCommand(ctx, "DATABASE_URL", func(ctx context.Context, db *sql.DB) error {
					if err := migrations.Verify(ctx, db); err != nil {
						return err
					}
					return store.SeedData(db)
				})
			},
		},
	)
	rootCmd.AddCommand(dbCommands)
}

func runDatabaseCommand(ctx context.Context, dsnEnv string, action func(context.Context, *sql.DB) error) error {
	dsn := os.Getenv(dsnEnv)
	if strings.TrimSpace(dsn) == "" {
		return fmt.Errorf("%s is required", dsnEnv)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return fmt.Errorf("invalid PostgreSQL configuration in %s: %w", dsnEnv, err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect to PostgreSQL using %s: %w", dsnEnv, err)
	}
	return action(ctx, db)
}
