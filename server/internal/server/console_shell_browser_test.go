package server

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func TestPhase1ConsoleShellBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER=1")
	}
	for _, width := range []string{"1440", "390"} {
		t.Run(width, func(t *testing.T) {
			runConsoleShellBrowser(t, width)
		})
	}
}

func runConsoleShellBrowser(t *testing.T, width string) {
	t.Helper()
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	f := newManagementFixture(t, false)
	password, err := bcrypt.GenerateFromPassword([]byte(managementDemoPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	dashboardReleaseTestUser(t, f.store, store.User{
		Username: "review-profile-only", Role: "viewer", ScopeMode: store.ScopeRestricted, PasswordHash: string(password),
	}, "")
	dashboardReleaseTestUser(t, f.store, store.User{
		Username: "review-account-security", Role: "viewer", ScopeMode: store.ScopeRestricted, PasswordHash: string(password),
	}, "")
	dashboardReleaseTestUser(t, f.store, store.User{
		Username: "review-global-viewer", Role: "viewer", ScopeMode: store.ScopeGlobal, PasswordHash: string(password),
	}, "")
	dashboardReleaseTestUser(t, f.store, store.User{
		Username: "review-global-operator", Role: "operator", ScopeMode: store.ScopeGlobal, PasswordHash: string(password),
	}, "")
	seedConsoleShellDeviceFixture(t, f.store)
	nodes := make([]string, 0, 2)
	for _, partition := range []string{"A", "B"} {
		node, _, err := f.store.RegisterOrganizationPath(t.Context(), "shell-lab", []store.LabelValue{{Key: fileACLKey, Value: partition}})
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, node.ID)
	}
	seedBrowserTerminalPolicies(t, f.store.MockStore, "review-admin", nodes[0], nodes[1])
	seedConsoleShellEnrollmentFixture(t, f.store)
	seedConsoleShellPeopleFixture(t, f.store)
	now := time.Now()
	wrapped := &unifiedTestStore{managementTestStore: f.store, sampleAt: now.Add(-time.Minute)}
	if _, err := wrapped.AccumulateDeviceP2PUpload(t.Context(), dashboardReleaseDeviceA, 1500, 120); err != nil {
		t.Fatal(err)
	}
	for i := range 11 {
		if err := wrapped.InsertRateLimitSample(t.Context(), syntheticBandwidth(now.Add(-time.Duration(i)*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	f.srv.store = wrapped
	f.srv.EnableUnifiedDashboard()
	f.srv.EnableRBACManagement()
	h := f.srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(f.srv), wrapped))
	server := httptest.NewServer(h)
	defer server.Close()

	cmd := exec.CommandContext(t.Context(), "node", "../../../web/console-shell-browser.mjs")
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_FIXTURE_PASSWORD="+managementDemoPassword, "UI_WIDTH="+width)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.stream.commands) != 0 || f.store.commands != 0 || f.store.prefetches != 0 {
		t.Fatal("shell without an approved operation issued a command")
	}
}

func seedConsoleShellPeopleFixture(t *testing.T, st store.Store) {
	t.Helper()
	ctx := t.Context()
	const ancestor, project = "people-fixture-ancestor", "people-browser"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertLabelKey(ctx, store.LabelKey{Key: ancestor, Kind: store.LabelKindDimension, Controlled: true}))
	must(st.UpsertProject(ctx, store.Project{ID: project, DisplayName: "人员授权合成组织", Dimensions: []string{ancestor, fileACLKey}}))
	for _, value := range []string{"东区", "西区"} {
		must(st.UpsertLabelValue(ctx, store.LabelValue{Key: ancestor, Value: value}))
		_, created, err := st.RegisterOrganizationPath(ctx, project, []store.LabelValue{
			{Key: ancestor, Value: value}, {Key: fileACLKey, Value: "A"},
		})
		must(err)
		if !created {
			t.Fatal("expected a new synthetic organization path")
		}
	}
}

func seedConsoleShellEnrollmentFixture(t *testing.T, st store.Store) {
	t.Helper()
	now := time.Now().UTC()
	for _, partition := range []string{"A", "B"} {
		keyID, deviceID := "shell-enroll-key-"+partition, "shell-enroll-device-"+partition
		const syntheticProofKey = "shell-fixture-proof"
		if err := st.CreateInstallerKey(t.Context(), store.EnrollmentInstallerKey{
			ID: keyID, SecretPlaintext: syntheticProofKey, LabelKey: fileACLKey, LabelValue: partition,
			ExpiresAt: now.Add(time.Hour), RequireApproval: true,
		}); err != nil {
			t.Fatal(err)
		}
		nonce := "shell-fixture-enrollment-" + partition
		row, err := st.EnrollDevice(t.Context(), store.EnrollmentRequest{
			DeviceID: deviceID, HardwareFingerprintHash: "shell-fixture-" + partition,
			InstallerKeyID: keyID, Nonce: nonce, Timestamp: now, ShortCode: "913572",
			InstallerKeyProof: store.InstallerKeyProof(syntheticProofKey, deviceID, nonce, now),
		})
		if err != nil || row.Status != store.EnrollmentStatusPending {
			t.Fatal("failed to seed a pending synthetic enrollment")
		}
	}
}

func seedConsoleShellDeviceFixture(t *testing.T, st store.Store) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertProject(ctx, store.Project{
		ID: "shell-lab", DisplayName: "浏览器合成组织", Dimensions: []string{fileACLKey},
	}))
	must(st.UpsertLabelKey(ctx, store.LabelKey{Key: fileACLKey, Kind: store.LabelKindDimension, Controlled: true, Description: "分区"}))
	must(st.UpsertLabelValue(ctx, store.LabelValue{Key: fileACLKey, Value: "C"}))
	must(st.UpsertLabelKey(ctx, store.LabelKey{Key: "fixture-view-label", Kind: store.LabelKindDimension, Controlled: true}))
	must(st.UpsertLabelValue(ctx, store.LabelValue{Key: "fixture-view-label", Value: "浏览器回读标签"}))
	must(st.UpsertLabelValue(ctx, store.LabelValue{Key: "fixture-view-label", Value: "批量归组回读"}))
	must(st.UpsertLabelKey(ctx, store.LabelKey{Key: "fixture-empty-label", Kind: store.LabelKindDimension, Controlled: true}))
	must(st.UpdateDeviceStatus(dashboardReleaseDeviceA2, device.StatusOffline))
	must(st.UpdateDeviceCapabilities(dashboardReleaseDeviceA, device.DeviceCapability{
		FirmwareVersion: "fixture-1.2", ProtoVersion: 2,
		SupportedFeatures: []string{"capability_manifest_v1", "heartbeat_metrics", "remote_desktop_vnc", "release_install_attended"},
	}))
	now := time.Now().UTC().Truncate(time.Second)
	cpuName, cpuLoad := "Fixture CPU", float32(0)
	_, err := st.PersistDeviceObservability(ctx, store.DeviceObservabilityReport{
		DeviceID: dashboardReleaseDeviceA, Platform: "windows", OSArch: "x86_64", ReceivedAt: now,
		Inventory: &store.DeviceInventory{CPUModel: &cpuName},
		Metrics:   &store.DeviceTelemetrySample{CPUPercent: &cpuLoad},
	})
	must(err)
	uptime := int32(0)
	_, err = st.PersistDeviceObservability(ctx, store.DeviceObservabilityReport{
		DeviceID: dashboardReleaseDeviceA2, Platform: "windows", OSArch: "x86_64", ReceivedAt: now.Add(-time.Hour),
		Metrics: &store.DeviceTelemetrySample{UptimeSeconds: &uptime},
	})
	must(err)
	started, confirmed, duration := now.Add(-time.Minute), now.Add(-15*time.Second), int64(15000)
	must(st.CreateRemoteDesktopSession(ctx, store.RemoteDesktopSession{
		ID: "6b1e2e86-799c-42f9-a4cd-797140235b63", DeviceID: dashboardReleaseDeviceA,
		Entry: "dashboard", Status: store.RemoteDesktopStatusEnded, EndReason: store.RemoteDesktopReasonManual,
		StartedAt: started, ConfirmedAt: &confirmed, EndedAt: &now, DurationMs: &duration, CreatedAt: now,
		InitiatorUsername: "fixture-hidden-audit-actor", ClientIP: "192.0.2.99",
	}))
	must(st.CreateRemoteDesktopSession(ctx, store.RemoteDesktopSession{
		ID: "6b1e2e86-799c-42f9-a4cd-797140235b64", DeviceID: dashboardReleaseDeviceA,
		Entry: "chat", Status: store.RemoteDesktopStatusEnded, EndReason: "CAPABILITY_PLATFORM_UNKNOWN",
		StartedAt: started, EndedAt: &now, CreatedAt: now,
	}))
	must(st.CreateFaultLog(device.FaultLog{
		ID: "shell-fixture-log", DeviceID: dashboardReleaseDeviceA, Type: device.LogSoftware,
		Timestamp: now, Severity: device.SeverityHigh, Message: "浏览器合成设备日志",
	}))
}
