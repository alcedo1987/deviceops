package store

import (
	"crypto/sha256"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"strings"
	"testing"
)

func TestStrictDownloadPlan(t *testing.T) {
	fixture := func() releasePlanRow {
		return releasePlanRow{plan: releasePlan{UpgradeKind: FilePurposeBusinessApp, FileType: "system", Batches: []releasePlanBatch{{Members: []string{"test"}}}},
			file: &File{FileName: "sample.txt", FileSize: 3, FileType: "system", FileMetadata: FileMetadata{Purpose: FilePurposeBusinessApp, Platform: "macos"}, StorageMode: "local", HTTPURL: "forbidden"}}
	}
	if !strictPlan(fixture()) || strings.Contains(strictManifest(fixture()), "forbidden") {
		t.Fatal("invalid manifest")
	}
	for name, mutate := range map[string]func(*releasePlanRow){
		"install":       func(r *releasePlanRow) { r.plan.InstallArgs = "install" },
		"uninstall":     func(r *releasePlanRow) { r.plan.PreUninstallCommand = "remove" },
		"wrong-purpose": func(r *releasePlanRow) { r.file.Purpose = FilePurposeBusinessConfig },
		"setup":         func(r *releasePlanRow) { r.file.SetupOnly = true },
		"seed":          func(r *releasePlanRow) { r.plan.Batches[0].Seed = true },
		"multiple":      func(r *releasePlanRow) { r.plan.Batches[0].Members = []string{"a", "b"} },
		"size":          func(r *releasePlanRow) { r.file.FileSize = DownloadLimit + 1 },
		"executable":    func(r *releasePlanRow) { r.file.FileName = "sample.pkg" },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture()
			mutate(&r)
			if strictPlan(r) {
				t.Fatal("unsafe plan")
			}
		})
	}
}
func TestStrictDownloadReceipt(t *testing.T) {
	g := DownloadGrant{Size: 3, Digest: sha256.Sum256([]byte("abc"))}
	if !(DownloadResult{"DOWNLOADED", 3, g.Digest[:]}).validate(g) {
		t.Fatal("valid receipt rejected")
	}
	for _, r := range []DownloadResult{{"DOWNLOADED", 2, g.Digest[:]}, {"DOWNLOADED", 3, nil}, {"INSTALLED", 3, g.Digest[:]}, {"IO_ERROR", 3, g.Digest[:]}, {"", 0, nil}} {
		if r.validate(g) {
			t.Fatal("unexpected outcome accepted")
		}
	}
}
func TestStrictDownloadCapability(t *testing.T) {
	d := &device.Device{Platform: "macos", Status: device.StatusOnline}
	d.Capabilities.SupportedFeatures = []string{"release_download"}
	if strictCapable(d) {
		t.Fatal("legacy capability accepted")
	}
	d.Capabilities.SupportedFeatures = append(d.Capabilities.SupportedFeatures, StrictDownload)
	if !strictCapable(d) {
		t.Fatal("v1 capability rejected")
	}
	d.Platform = "mac"
	if !strictCapable(d) {
		t.Fatal("registered macOS alias rejected")
	}
	d.Platform = "windows"
	if strictCapable(d) {
		t.Fatal("unimplemented OS")
	}
	d.Platform = "macos"
	d.Status = device.StatusOffline
	if strictCapable(d) {
		t.Fatal("offline target")
	}
}
