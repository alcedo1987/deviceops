package store

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPhase1FileMetadataNormalization(t *testing.T) {
	meta, err := NormalizeFileMetadataForType(FileMetadata{
		Purpose: FilePurposeOTAFirmware, Platform: "win", TargetModels: []string{" M1 ", "M2"}, ArtifactVersion: " 1.2.3 ",
	}, "system")
	if err != nil || meta.Platform != "windows" || meta.ArtifactVersion != "1.2.3" || !slices.Equal(meta.TargetModels, []string{"M1", "M2"}) {
		t.Fatalf("normalized OTA metadata = %+v, %v", meta, err)
	}
	meta, err = NormalizeFileMetadataForType(FileMetadata{TargetModels: []string{}}, "system")
	if err != nil || meta.TargetModels != nil {
		t.Fatalf("empty models should normalize to NULL: %+v, %v", meta, err)
	}
	for _, tc := range []struct {
		name     string
		fileType string
		metadata FileMetadata
	}{
		{"purpose typo", "system", FileMetadata{Purpose: "install_bundle"}},
		{"platform typo", "system", FileMetadata{Platform: "other"}},
		{"OTA platform required", "system", FileMetadata{Purpose: FilePurposeOTAFirmware, TargetModels: []string{"M"}}},
		{"OTA models required", "system", FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux"}},
		{"models on non-OTA", "system", FileMetadata{Purpose: FilePurposeInstallerBundle, TargetModels: []string{"M"}}},
		{"models without purpose", "system", FileMetadata{TargetModels: []string{"M"}}},
		{"duplicate trimmed models", "system", FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModels: []string{"M", " M "}}},
		{"empty model", "system", FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModels: []string{" "}}},
		{"control in model", "system", FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModels: []string{"\nM"}}},
		{"version too long in bytes", "system", FileMetadata{ArtifactVersion: strings.Repeat("测", 43)}},
		{"APK platform mismatch", "apk", FileMetadata{Purpose: FilePurposeBusinessApp, Platform: "windows"}},
		{"Windows platform mismatch", "windows_app", FileMetadata{Purpose: FilePurposeDeviceAgent, Platform: "android"}},
		{"config needs system", "apk", FileMetadata{Purpose: FilePurposeBusinessConfig}},
		{"OTA needs system", "windows_app", FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "win", TargetModels: []string{"M"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeFileMetadataForType(tc.metadata, tc.fileType); !errors.Is(err, ErrInvalidFileMetadata) {
				t.Fatalf("expected invalid metadata, got %v", err)
			}
		})
	}
}

func TestPhase1FileMetadataLegacyFallback(t *testing.T) {
	for _, tc := range []struct {
		name         string
		file         File
		wantPurpose  string
		wantPlatform string
		wantSource   string
	}{
		{"APK", File{FileType: "apk"}, FilePurposeBusinessApp, "android", FilePurposeLegacyFallback},
		{"Windows", File{FileType: "windows_app"}, FilePurposeBusinessApp, "windows", FilePurposeLegacyFallback},
		{"System", File{FileType: "system"}, FilePurposeInstallerBundle, "", FilePurposeLegacyFallback},
		{"Unknown", File{FileType: "legacy-unknown"}, "", "", FilePurposeUnknown},
		{"Explicit purpose", File{FileType: "apk", FileMetadata: FileMetadata{Purpose: FilePurposeDeviceAgent}},
			FilePurposeDeviceAgent, "android", FilePurposeExplicit},
		{"Explicit platform", File{FileType: "system", FileMetadata: FileMetadata{Platform: "macos"}},
			FilePurposeInstallerBundle, "macos", FilePurposeLegacyFallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta, source := tc.file.EffectiveMetadata()
			if meta.Purpose != tc.wantPurpose || meta.Platform != tc.wantPlatform || source != tc.wantSource {
				t.Fatalf("effective metadata = %+v, %q", meta, source)
			}
		})
	}
}

func TestPhase1FileMetadataScopedPatchAndList(t *testing.T) {
	st := NewMockStore()
	ctx := t.Context()
	if err := st.UpsertLabelKey(ctx, LabelKey{Key: "fixture-partition", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"A", "B"} {
		if err := st.UpsertLabelValue(ctx, LabelValue{Key: "fixture-partition", Value: value}); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []File{
		{FileID: "private-legacy", FileName: "legacy.apk", FileType: "apk"},
		{FileID: "shared", FileName: "shared.exe", FileType: "windows_app", ScopeMode: FileGlobalShared, OwnerUserID: "owner"},
		{FileID: "own", FileName: "Fixture_100%.bin", FileType: "system", SHA256: strings.Repeat("a", 64), StoragePath: "/synthetic/own",
			ScopeMode: FileRestricted, ScopeKey: "fixture-partition", ScopeValue: "A", OwnerUserID: "owner",
			FileMetadata: FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModels: []string{"M1"}, ArtifactVersion: "1.0"}},
		{FileID: "other", FileName: "other.bin", FileType: "system", ScopeMode: FileRestricted, ScopeKey: "fixture-partition", ScopeValue: "B", OwnerUserID: "owner",
			FileMetadata: FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModels: []string{"M1"}}},
	} {
		if file.Purpose == FilePurposeOTAFirmware {
			if err := st.CreateFile(&file); !errors.Is(err, ErrFileMetadataForbidden) {
				t.Fatalf("generic OTA create: %v", err)
			}
			st.files[file.FileID] = file // fixture for a pre-W3d stored row
			continue
		}
		if err := st.CreateFile(&file); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateFile(&File{FileID: "ordinary", FileName: "ordinary.bin", FileType: "system", ScopeMode: FileRestricted,
		ScopeKey: "fixture-partition", ScopeValue: "A", OwnerUserID: "owner",
		FileMetadata: FileMetadata{Purpose: FilePurposeBusinessApp, Platform: "linux"}}); err != nil {
		t.Fatal(err)
	}
	scope := FileCatalogScope{Grants: []UserLabelGrant{{Key: "fixture-partition", Value: "A"}}}
	global := FileCatalogScope{Global: true}
	filter := FileCatalogQuery{Purpose: FilePurposeOTAFirmware, Platform: "linux", TargetModel: "M1", Query: "_100%"}
	rows, count, err := st.ListFilteredFilesForScope(ctx, scope, filter, 1, 10)
	if err != nil || count != 1 || len(rows) != 1 || rows[0].FileID != "own" {
		t.Fatalf("visible OTA rows=%v count=%d err=%v", rows, count, err)
	}
	rows[0].TargetModels[0] = "mutated copy"
	filter.Query, filter.ScopeMode, filter.ScopeKey, filter.ScopeValue = "", FileRestricted, "fixture-partition", "B"
	rows, count, err = st.ListFilteredFilesForScope(ctx, scope, filter, 1, 10)
	if err != nil || count != 0 || len(rows) != 0 {
		t.Fatalf("other partition rows=%v count=%d err=%v", rows, count, err)
	}
	filter = FileCatalogQuery{Purpose: FilePurposeBusinessApp, Platform: "android"}
	rows, count, err = st.ListFilteredFilesForScope(ctx, global, filter, 1, 10)
	if err != nil || count != 1 || len(rows) != 1 || rows[0].FileID != "private-legacy" {
		t.Fatalf("legacy fallback rows=%v count=%d err=%v", rows, count, err)
	}

	version := " 2.0 "
	patch := FileMetadataPatch{ArtifactVersion: &version}
	if _, err := st.UpdateFileMetadata(ctx, scope, "shared", patch); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("restricted patch on global_shared: %v", err)
	}
	for _, id := range []string{"other", "private-legacy", "unknown"} {
		if _, err := st.UpdateFileMetadata(ctx, scope, id, patch); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("invisible %s patch: %v", id, err)
		}
	}
	if _, err := st.UpdateFileMetadata(ctx, scope, "own", patch); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("legacy OTA metadata edit: %v", err)
	}
	businessApp := FilePurposeBusinessApp
	if _, err := st.UpdateFileMetadata(ctx, scope, "own", FileMetadataPatch{Purpose: &businessApp}); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("legacy OTA purpose change: %v", err)
	}
	if len(st.files["own"].TargetModels) != 1 || st.files["own"].TargetModels[0] != "M1" {
		t.Fatal("catalog projection mutated legacy evidence")
	}

	st.releaseTasks = []ReleaseTask{
		{FileID: "ordinary", UpgradeKind: FilePurposeBusinessApp, Status: "draft"},
	}
	deviceAgent := FilePurposeDeviceAgent
	if _, err := st.UpdateFileMetadata(ctx, scope, "ordinary", FileMetadataPatch{Purpose: &deviceAgent}); !errors.Is(err, ErrFileMetadataInUse) {
		t.Fatalf("changing typed release purpose: %v", err)
	}
	st.releaseTasks = []ReleaseTask{{FileID: "ordinary", Status: "draft"}}
	ota, otaModels := FilePurposeOTAFirmware, []string{"M1"}
	if _, err := st.UpdateFileMetadata(ctx, scope, "ordinary", FileMetadataPatch{Purpose: &ota, TargetModels: &otaModels}); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("changing legacy release to catalog-only purpose: %v", err)
	}
	if _, err := st.UpdateFileMetadata(ctx, scope, "ordinary", FileMetadataPatch{ArtifactVersion: new(string)}); err != nil {
		t.Fatalf("updating version should preserve binding: %v", err)
	}

	if err := st.DeleteLabelValue(ctx, "fixture-partition", "B"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateFileMetadata(ctx, global, "other", patch); !errors.Is(err, ErrFileMetadataForbidden) {
		t.Fatalf("global writer patch on retired partition: %v", err)
	}
}

func TestFileMetadataPatchProtectsPrivateConfigurationPurpose(t *testing.T) {
	config, ordinary, clear := FilePurposeBusinessConfig, FilePurposeBusinessApp, ""
	for _, tc := range []struct {
		name    string
		current string
		next    string
	}{
		{"legacy fallback to private", "", config},
		{"explicit public to private", ordinary, config},
		{"private to explicit public", config, ordinary},
		{"private purpose cleared", config, clear},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := FileMetadata{Purpose: tc.current, Platform: "linux", ArtifactVersion: "1"}
			patch := FileMetadataPatch{Purpose: &tc.next}
			if _, err := patch.apply(current, "system"); !errors.Is(err, ErrFileMetadataForbidden) {
				t.Fatalf("classification transition returned %v", err)
			}
		})
	}
	version := "2"
	current := FileMetadata{Purpose: config, Platform: "linux", ArtifactVersion: "1"}
	got, err := (FileMetadataPatch{Purpose: &config, ArtifactVersion: &version}).apply(current, "system")
	if err != nil || got.Purpose != config || got.ArtifactVersion != version {
		t.Fatalf("preserving classification: %+v, %v", got, err)
	}
}

func TestPhase1ReleaseFileBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		file File
		kind string
		ok   bool
	}{
		{"legacy implicit", File{FileType: "system"}, "", true},
		{"legacy app APK", File{FileType: "apk"}, FilePurposeBusinessApp, true},
		{"legacy app Windows", File{FileType: "windows_app"}, FilePurposeBusinessApp, true},
		{"legacy fallback does not authorize agent", File{FileType: "system"}, FilePurposeDeviceAgent, false},
		{"legacy unknown no inferred app", File{FileType: "unknown"}, FilePurposeBusinessApp, false},
		{"explicit agent", File{FileType: "apk", FileMetadata: FileMetadata{Purpose: FilePurposeDeviceAgent}}, FilePurposeDeviceAgent, true},
		{"agent refused as business", File{FileType: "apk", FileMetadata: FileMetadata{Purpose: FilePurposeDeviceAgent}}, FilePurposeBusinessApp, false},
		{"config blocked for old CLI", File{FileType: "system", FileMetadata: FileMetadata{Purpose: FilePurposeBusinessConfig}}, "", false},
		{"OTA blocked for old CLI", File{FileType: "system", FileMetadata: FileMetadata{Purpose: FilePurposeOTAFirmware}}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateReleaseFileBinding(&tc.file, tc.kind)
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrInvalidReleaseFileBinding) {
				t.Fatalf("valid = %v err = %v, expected valid = %v", err == nil, err, tc.ok)
			}
		})
	}
}
