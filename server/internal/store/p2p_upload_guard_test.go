package store

import (
	"context"
	"strings"
	"testing"
)

// 蜂窝上传守门(ADR-20260612-01):增量法累计 + 重启回卷安全 + 守门违例按标签过滤。

func TestAccumulateDeviceP2PUploadDeltaAndRebootRollover(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()

	// 首次上报:累计 = 上报值
	cell, err := s.AccumulateDeviceP2PUpload(ctx, "DEV-001", 1000, 100)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if cell != 100 {
		t.Fatalf("首次蜂窝增量 = %d, want 100", cell)
	}

	// 正常递增:只累计增量
	cell, err = s.AccumulateDeviceP2PUpload(ctx, "DEV-001", 1500, 130)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if cell != 30 {
		t.Fatalf("递增蜂窝增量 = %d, want 30", cell)
	}

	// 设备重启回卷:上报值 < 上次样本 → 增量 = 上报值(不得为负、不得丢)
	cell, err = s.AccumulateDeviceP2PUpload(ctx, "DEV-001", 200, 20)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if cell != 20 {
		t.Fatalf("重启回卷蜂窝增量 = %d, want 20", cell)
	}

	// 累计 = 100+30+20 = 150
	offenders, err := s.GetCellularUploadOffenders(ctx, nil)
	if err != nil {
		t.Fatalf("offenders err = %v", err)
	}
	if len(offenders) != 1 || offenders[0].DeviceID != "DEV-001" || offenders[0].Bytes != 150 {
		t.Fatalf("offenders = %+v, want DEV-001/150", offenders)
	}
}

func TestCellularUploadOffendersFilterAndClean(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()

	// 干净设备(只有 WiFi 上传)不进违例清单
	if _, err := s.AccumulateDeviceP2PUpload(ctx, "DEV-002", 5000, 0); err != nil {
		t.Fatalf("err = %v", err)
	}
	// 两台违例设备,分属不同客户标签
	if _, err := s.AccumulateDeviceP2PUpload(ctx, "DEV-003", 800, 800); err != nil {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.AccumulateDeviceP2PUpload(ctx, "DEV-004", 300, 300); err != nil {
		t.Fatalf("err = %v", err)
	}
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "客户", Kind: "dimension"}); err != nil {
		t.Fatalf("label key err = %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-003", Key: "客户", Value: "公交A", Source: "manual"}); err != nil {
		t.Fatalf("label err = %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-004", Key: "客户", Value: "医院B", Source: "manual"}); err != nil {
		t.Fatalf("label err = %v", err)
	}

	all, err := s.GetCellularUploadOffenders(ctx, nil)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(all) != 2 || all[0].DeviceID != "DEV-003" || all[1].DeviceID != "DEV-004" {
		t.Fatalf("全量违例 = %+v, want [DEV-003(800), DEV-004(300)] 降序", all)
	}

	// 标签过滤:scoped 用户只见授权范围内违例
	scoped, err := s.GetCellularUploadOffenders(ctx, map[string]string{"客户": "公交A"})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(scoped) != 1 || scoped[0].DeviceID != "DEV-003" {
		t.Fatalf("标签过滤违例 = %+v, want 仅 DEV-003", scoped)
	}
}

func TestGroupingSchemaHasP2PUploadGuardColumns(t *testing.T) {
	ddl := strings.Join(strings.Fields(schemaSQL), " ")
	for _, col := range []string{
		"p2p_upload_bytes BIGINT",
		"p2p_upload_bytes_cellular BIGINT",
		"last_p2p_upload_bytes BIGINT",
		"last_p2p_upload_bytes_cellular BIGINT",
	} {
		if !strings.Contains(ddl, col) {
			t.Fatalf("schema 缺守门列: %s", col)
		}
	}
}

// Super Seed lan 亲和(ADR-20260612-01 D4):同 lan 优先;无 lan 信息/无同 lan seed 回退。
func TestFilterSuperSeedsByLanAffinity(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "lan", Kind: "system"}); err != nil {
		t.Fatalf("label key err = %v", err)
	}
	setLan := func(deviceID, lan string) {
		t.Helper()
		if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: deviceID, Key: "lan", Value: lan, Source: "auto"}); err != nil {
			t.Fatalf("set lan %s err = %v", deviceID, err)
		}
	}

	// target:task-1 的非 seed 批次含 DEV-001(lan-a)。
	// Mock 的 CreateReleaseBatches 是 stub(not supported),包内测试直接填私有字段。
	s.releaseBatches = append(s.releaseBatches, ReleaseBatch{TaskID: "task-1", BatchID: "b1", BatchNumber: 1, Status: "pending"})
	s.batchDevices = append(s.batchDevices, ReleaseBatchDevice{BatchID: "b1", DeviceID: "DEV-001", FileID: "file-1", Status: "pending"})
	setLan("DEV-001", "lan-a")

	// 场景①:同 lan 优先 —— seed DEV-003(lan-a) 留,DEV-004(lan-b) 滤掉
	setLan("DEV-003", "lan-a")
	setLan("DEV-004", "lan-b")
	got, err := s.FilterSuperSeedsByLanAffinity(ctx, "task-1", []string{"DEV-003", "DEV-004"})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 1 || got[0] != "DEV-003" {
		t.Fatalf("同 lan 优先 = %v, want [DEV-003]", got)
	}

	// 场景②:无同 lan seed → 回退全部(DEV-004 lan-b,DEV-005 无 lan)
	got, err = s.FilterSuperSeedsByLanAffinity(ctx, "task-1", []string{"DEV-004", "DEV-005"})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("无同 lan seed 应回退全部 = %v, want 2 个", got)
	}

	// 场景③:target 无 lan 信息 → 回退全部(task-2 的设备没打 lan)
	s.releaseBatches = append(s.releaseBatches, ReleaseBatch{TaskID: "task-2", BatchID: "b2", BatchNumber: 1, Status: "pending"})
	s.batchDevices = append(s.batchDevices, ReleaseBatchDevice{BatchID: "b2", DeviceID: "DEV-002", FileID: "file-1", Status: "pending"})
	got, err = s.FilterSuperSeedsByLanAffinity(ctx, "task-2", []string{"DEV-003", "DEV-004"})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("target 无 lan 应回退全部 = %v, want 2 个", got)
	}
}
