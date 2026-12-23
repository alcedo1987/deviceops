//go:build integration

package server

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const jarvisBatch3AndroidID = "jarvis-b3-synthetic-android"
const jarvisBatch3AndroidName = "一号线测试平板"
const jarvisBatch3FaultID = "jarvis-b3-synthetic-fault"

func jarvisStudioStubEmbedding(_ context.Context, inputs []string) ([][]float64, error) {
	vectors := make([][]float64, len(inputs))
	for i, input := range inputs {
		switch {
		case strings.Contains(input, "人工发起远程桌面选台"), strings.Contains(input, "平板屏幕"):
			vectors[i] = []float64{0, 1, 0}
		case strings.Contains(input, "当前终端库存"), strings.Contains(input, "罢工"), strings.Contains(input, "机子连着网"):
			vectors[i] = []float64{1, 0, 0}
		default:
			vectors[i] = []float64{0, 0, 1}
		}
	}
	return vectors, nil
}

func jarvisRemoteChromeFixtures(ctx context.Context, db *sql.DB, pg *store.PGStore, base phase1BrowserFixture, enable bool) error {
	if !enable {
		_, err := db.ExecContext(ctx, "DELETE FROM fleet.devices WHERE starts_with(id,$1)", "jarvis-b3-synthetic-")
		return err
	}
	path := []store.LabelValue{{Key: base.OrganizationKey, Value: "一号线"}, {Key: base.LabelKey, Value: "A"}}
	if err := pg.UpsertLabelValue(ctx, path[0]); err != nil {
		return err
	}
	if _, _, err := pg.RegisterOrganizationPath(ctx, base.ProjectID, path); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `INSERT INTO fleet.devices
		(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,os_arch,
		 capabilities,capabilities_received_at)
		VALUES ($1,$2,'fixture','','online',NOW(),'fixture-3','{}',NOW(),'{}','android','arm64',
		'{"protoVersion":2,"firmwareVersion":"fixture-3","supportedFeatures":["capability_manifest_v1","remote_desktop_vnc"]}', NOW()),
		($3,'合成故障终端','fixture','','error',NOW(),'fixture-3','{}',NOW(),'{}','linux','x86_64','{}', NOW())
		ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status,last_heartbeat=NOW(),capabilities_received_at=NOW()`,
		jarvisBatch3AndroidID, jarvisBatch3AndroidName, jarvisBatch3FaultID)
	if err != nil {
		return err
	}
	for _, id := range []string{jarvisBatch3AndroidID, jarvisBatch3FaultID} {
		for _, label := range path {
			if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{
				DeviceID: id, Key: label.Key, Value: label.Value, Source: store.LabelSourceManual,
			}); err != nil {
				return err
			}
		}
	}
	second := []store.LabelValue{{Key: base.OrganizationKey, Value: "二号线"}, {Key: base.LabelKey, Value: "A"}}
	if err := pg.UpsertLabelValue(ctx, second[0]); err != nil {
		return err
	}
	if _, _, err := pg.RegisterOrganizationPath(ctx, base.ProjectID, second); err != nil {
		return err
	}
	for n := 1; n <= 3; n++ {
		id := fmt.Sprintf("%s-other-%d", jarvisBatch3AndroidID, n)
		_, err := db.ExecContext(ctx, `INSERT INTO fleet.devices
			(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,os_arch)
			VALUES ($1,$2,'fixture','','online',NOW(),'fixture-3','{}',NOW(),'{}','android','arm64')
			ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status,last_heartbeat=NOW()`, id, fmt.Sprintf("二号线测试平板 %d", n))
		if err != nil {
			return err
		}
		for _, label := range second {
			if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{
				DeviceID: id, Key: label.Key, Value: label.Value, Source: store.LabelSourceManual,
			}); err != nil {
				return err
			}
		}
	}
	for _, branch := range [][]store.LabelValue{path, second} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
			SELECT b.user_id,b.role_id,'device_node',b.project_id,$3 FROM iam.rbac_bindings b
			JOIN iam.rbac_role_actions a ON a.role_id=b.role_id AND a.action='device.read'
			WHERE b.user_id=$1 AND b.project_id=$2 ON CONFLICT DO NOTHING`, base.Users["operator"], base.ProjectID,
			store.OrganizationNodeID(base.ProjectID, branch)); err != nil {
			return err
		}
	}
	return nil
}
