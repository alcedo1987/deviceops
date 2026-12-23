//go:build !deviceops_core

package cmd

import (
	"context"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/spf13/cobra"
)
import (
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/scopedcases"
	"github.com/QF1987/terminal-agent-go/internal/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"log"
	"os"
	"time"
)

func labStore(ctx context.Context, lab, dsn string, explicitDSN bool) (string, error) {
	if os.Getenv("DEVICEOPS_LAB_ENROLLMENT_AUTH") != "1" {
		return "", errors.New("实验故障恢复 Dashboard 需要开启实验注册鉴权")
	}
	labDSN, err := labrecovery.DSN(lab)
	if err != nil || (explicitDSN && dsn != labDSN) {
		return "", errors.New("实验故障恢复 Dashboard 需要专用 PostgreSQL Unix socket")
	}
	labDB, err := labrecovery.Open(ctx, lab)
	if err != nil {
		return "", errors.New("实验故障恢复 Dashboard 无法确认专用数据库")
	}
	labDB.Close()
	return labDSN, nil
}
func configureLabs(cmd *cobra.Command, httpSrv *server.Server, lab string) func() {
	var close []func()
	if lab != "" {
		if _, ok := Store.(*store.PGStore); !ok {
			log.Fatal("实验故障恢复 Dashboard 需要 PostgreSQL Store")
		}
		db, err := labrecovery.Open(cmd.Context(), lab)
		if err != nil {
			log.Fatal("实验故障恢复 Dashboard 无法打开专用数据库")
		}
		close = append(close, func() { db.Close() })
		recoveryDB, err := labrecovery.OpenBoundDatabase(cmd.Context(), lab)
		if err != nil {
			log.Fatal("实验故障恢复 Dashboard 无法打开受保护账本")
		}
		close = append(close, func() { recoveryDB.Close() })
		httpSrv.EnableLabRecoveryDashboard(labrecovery.NewJobs(recoveryDB))
		if os.Getenv("DEVICEOPS_LAB_SCOPED_CASES") == "1" {
			cases := scopedcases.New(db)
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
			err := cases.Migrate(ctx)
			cancel()
			if err != nil {
				log.Fatal("实验案例目录初始化失败")
			}
			httpSrv.EnableLabScopedCases(cases)
		}
		if os.Getenv("DEVICEOPS_LAB_RECOVERY_READONLY_UI") == "1" {
			httpSrv.EnableLabRecoveryPreview()
			if os.Getenv("DEVICEOPS_LAB_CANARY_REVIEW") == "1" {
				registry := releasereview.New(db)
				ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
				err := registry.Migrate(ctx)
				cancel()
				if err != nil {
					log.Fatal("实验发布评审私有权威初始化失败")
				}
				httpSrv.EnableLabReleaseReview(registry)
			}
			if os.Getenv("DEVICEOPS_LAB_MULTI_ENTRY_PREVIEW") == "1" {
				binding, err := server.LoadLabMultiEntry(lab)
				if err != nil || httpSrv.EnableLabMultiEntry(db, binding) != nil {
					log.Fatal("多入口只读预览缺少有效的单目标隔离绑定")
				}
				if shadowoncall.FlagOn() && binding.Shadow.ID != "" {
					shadow, err := shadowoncall.Open(cmd.Context(), lab)
					if err != nil {
						log.Fatal("多入口影子来源缺少私有权威")
					}
					close = append(close, func() { shadow.Close() })
					httpSrv.EnableLabShadowOncall(shadow)
				}
			}
		}
	}
	return func() {
		for i := len(close) - 1; i >= 0; i-- {
			close[i]()
		}
	}
}
