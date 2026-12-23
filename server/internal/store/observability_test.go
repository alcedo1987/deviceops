package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var observabilityRollbackDriverSeq int64

func TestObservabilityInVersionedSchema(t *testing.T) {
	ddl := readVersionedDDL(t, "003_fleet.sql", "006_telemetry.sql")
	for _, want := range []string{
		"ALTER TABLE fleet.devices ADD COLUMN platform",
		"ALTER TABLE fleet.devices ADD COLUMN os_arch",
		"ALTER TABLE fleet.devices ADD COLUMN agent_version",
		"ALTER TABLE fleet.devices ADD COLUMN capabilities_received_at TIMESTAMPTZ",
		"CREATE TABLE fleet.device_inventory",
		"CREATE TABLE telemetry.device_telemetry_samples",
		"CREATE INDEX idx_device_telemetry_device_received",
		"reported_at TIMESTAMPTZ",
		"received_at TIMESTAMPTZ",
	} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("versioned DDL missing %q", want)
		}
	}
}

func TestMockUpdateDeviceCapabilitiesSetsServerReceiveTime(t *testing.T) {
	s := NewMockStore()
	before := time.Now()
	if err := s.UpdateDeviceCapabilities("DEV-001", device.DeviceCapability{SupportedFeatures: []string{"heartbeat_basic"}}); err != nil {
		t.Fatal(err)
	}
	dev, err := s.GetDevice("DEV-001")
	if err != nil {
		t.Fatal(err)
	}
	if dev.CapabilitiesReceivedAt == nil || dev.CapabilitiesReceivedAt.Before(before) || dev.CapabilitiesReceivedAt.After(time.Now()) {
		t.Fatalf("capabilities receive time=%v, want current server time", dev.CapabilitiesReceivedAt)
	}
}

func TestMockPersistDeviceObservabilityPreservesZeroAndUnavailable(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	now := time.Now().UTC().Truncate(time.Millisecond)
	zeroF := float32(0)
	zero64 := int64(0)
	zero32 := int32(0)
	host := "win10-host"
	if _, err := s.PersistDeviceObservability(ctx, DeviceObservabilityReport{
		DeviceID: "DEV-001", Platform: "win", OSArch: "amd64", AgentVersion: "1.2.3",
		Inventory: &DeviceInventory{Hostname: &host},
		Metrics: &DeviceTelemetrySample{CPUPercent: &zeroF, MemoryPercent: &zeroF, DiskPercent: &zeroF,
			NetworkRxBytes: &zero64, NetworkTxBytes: &zero64, UptimeSeconds: &zero32},
		Network:    &DeviceNetworkInfo{NetType: "ETHERNET", LANIP: "192.0.2.10"},
		ReportedAt: &now, ReceivedAt: now,
	}); err != nil {
		t.Fatalf("PersistDeviceObservability: %v", err)
	}
	latest, err := s.GetLatestDeviceTelemetry(ctx, "DEV-001")
	if err != nil || latest.CPUPercent == nil || *latest.CPUPercent != 0 || latest.UptimeSeconds == nil {
		t.Fatalf("real zero was not preserved: latest=%+v err=%v", latest, err)
	}
	dev, _ := s.GetDevice("DEV-001")
	if dev.Platform != "win" || dev.OSArch != "amd64" || dev.AgentVersion != "1.2.3" {
		t.Fatalf("device identity not refreshed: %+v", dev)
	}
	network, err := s.GetDeviceNetworkInfo(ctx, "DEV-001")
	if err != nil || network.ReceivedAt == nil || !network.ReceivedAt.Equal(now) {
		t.Fatalf("network timestamps=%+v err=%v", network, err)
	}

	later := now.Add(time.Minute)
	if _, err := s.PersistDeviceObservability(ctx, DeviceObservabilityReport{
		DeviceID: "DEV-001", Metrics: &DeviceTelemetrySample{}, ReceivedAt: later,
	}); err != nil {
		t.Fatalf("persist unavailable sample: %v", err)
	}
	latest, _ = s.GetLatestDeviceTelemetry(ctx, "DEV-001")
	if latest.CPUPercent != nil || latest.UptimeSeconds != nil {
		t.Fatalf("unavailable sample must keep numeric fields nil: %+v", latest)
	}
	samples, err := s.ListDeviceTelemetrySince(ctx, "DEV-001", later)
	if err != nil || len(samples) != 1 {
		t.Fatalf("window samples=%d err=%v", len(samples), err)
	}
}

func TestMockPersistDeviceObservabilityMissingMetricsPreservesP2PBaseline(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	report := func(total, cellular int64) int64 {
		t.Helper()
		delta, err := s.PersistDeviceObservability(ctx, DeviceObservabilityReport{
			DeviceID: "DEV-001", P2PCountersPresent: true,
			P2PUpload: total, P2PCellular: cellular,
		})
		if err != nil {
			t.Fatalf("persist counters: %v", err)
		}
		return delta
	}

	if got := report(100, 100); got != 100 {
		t.Fatalf("first delta=%d, want 100", got)
	}
	if got, err := s.PersistDeviceObservability(ctx, DeviceObservabilityReport{DeviceID: "DEV-001"}); err != nil || got != 0 {
		t.Fatalf("missing metrics delta=%d err=%v, want 0/nil", got, err)
	}
	if got := report(120, 120); got != 20 {
		t.Fatalf("delta after missing metrics=%d, want 20", got)
	}
	if got := report(10, 10); got != 10 {
		t.Fatalf("rollover delta=%d, want 10", got)
	}
	offenders, err := s.GetCellularUploadOffenders(ctx, nil)
	if err != nil || len(offenders) != 1 || offenders[0].Bytes != 130 {
		t.Fatalf("offenders=%+v err=%v, want accumulated 130", offenders, err)
	}
}

func TestPGPersistDeviceObservabilityRollsBackOnTelemetryFailure(t *testing.T) {
	state := &observabilityRollbackState{}
	driverName := fmt.Sprintf("observability_rollback_%d", atomic.AddInt64(&observabilityRollbackDriverSeq, 1))
	sql.Register(driverName, observabilityRollbackDriver{state: state})
	db, err := sql.Open(driverName, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	host := "win10-host"
	_, err = NewPGStore(db).PersistDeviceObservability(context.Background(), DeviceObservabilityReport{
		DeviceID: "DEV-001", Inventory: &DeviceInventory{Hostname: &host},
		Metrics: &DeviceTelemetrySample{}, P2PCountersPresent: true,
	})
	if err == nil || !strings.Contains(err.Error(), "forced telemetry failure") {
		t.Fatalf("err=%v, want forced telemetry failure", err)
	}
	if !state.rolledBack || state.committed || state.staged {
		t.Fatalf("transaction state=%+v, want rolledBack without committed/staged data", state)
	}
}

type observabilityRollbackState struct {
	staged     bool
	committed  bool
	rolledBack bool
}

type observabilityRollbackDriver struct{ state *observabilityRollbackState }

func (d observabilityRollbackDriver) Open(string) (driver.Conn, error) {
	return &observabilityRollbackConn{state: d.state}, nil
}

type observabilityRollbackConn struct{ state *observabilityRollbackState }

func (c *observabilityRollbackConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare is not supported")
}
func (c *observabilityRollbackConn) Close() error { return nil }
func (c *observabilityRollbackConn) Begin() (driver.Tx, error) {
	return &observabilityRollbackTx{state: c.state}, nil
}
func (c *observabilityRollbackConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(query, "INSERT INTO telemetry.device_telemetry_samples") {
		return nil, errors.New("forced telemetry failure")
	}
	c.state.staged = true
	return driver.RowsAffected(1), nil
}

type observabilityRollbackTx struct{ state *observabilityRollbackState }

func (tx *observabilityRollbackTx) Commit() error {
	tx.state.committed = true
	tx.state.staged = false
	return nil
}
func (tx *observabilityRollbackTx) Rollback() error {
	tx.state.rolledBack = true
	tx.state.staged = false
	return nil
}
