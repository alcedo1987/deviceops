package store

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/capability"
)

const (
	FilePurposeInstallerBundle = "installer_bundle"
	FilePurposeBusinessApp     = "business_app"
	FilePurposeDeviceAgent     = "device_agent"
	FilePurposeBusinessConfig  = "business_config"
	FilePurposeOTAFirmware     = "ota_firmware"

	FilePurposeExplicit       = "explicit"
	FilePurposeLegacyFallback = "legacy_fallback"
	FilePurposeUnknown        = "unknown"
)

var (
	ErrInvalidFileMetadata       = errors.New("invalid file metadata")
	ErrFileMetadataForbidden     = errors.New("file metadata update forbidden")
	ErrFileMetadataInUse         = errors.New("file metadata referenced by a release")
	ErrInvalidReleaseFileBinding = errors.New("invalid release file binding")
)

// FileMetadata holds registered values. Empty strings and a nil model list
// represent SQL NULL. A legacy display fallback is never stored in these fields.
type FileMetadata struct {
	Purpose         string
	Platform        string
	TargetModels    []string
	ArtifactVersion string
}

// FileMetadataPatch leaves nil fields unchanged. A pointer to an empty string
// or a nil model slice clears the corresponding value.
type FileMetadataPatch struct {
	Purpose         *string
	Platform        *string
	TargetModels    *[]string
	ArtifactVersion *string
}

type FileMetadataUpdater interface {
	UpdateFileMetadata(context.Context, FileCatalogScope, string, FileMetadataPatch) (*File, error)
}

func ValidFilePurpose(purpose string) bool {
	switch purpose {
	case FilePurposeInstallerBundle, FilePurposeBusinessApp, FilePurposeDeviceAgent, FilePurposeBusinessConfig, FilePurposeOTAFirmware:
		return true
	}
	return false
}

func ValidFileUpgradeKind(kind string) bool {
	return kind == FilePurposeBusinessApp || kind == FilePurposeDeviceAgent
}

func NormalizeFilePlatform(raw string) string {
	platform := capability.NormalizePlatform(raw)
	if platform == capability.PlatformUnknown {
		return ""
	}
	return string(platform)
}

func NormalizeFileMetadata(metadata FileMetadata) (FileMetadata, error) {
	if metadata.Purpose != "" && !ValidFilePurpose(metadata.Purpose) {
		return FileMetadata{}, ErrInvalidFileMetadata
	}
	if metadata.Platform != "" {
		metadata.Platform = NormalizeFilePlatform(metadata.Platform)
		if metadata.Platform == "" {
			return FileMetadata{}, ErrInvalidFileMetadata
		}
	}
	if len(metadata.TargetModels) > 64 ||
		(metadata.Purpose == FilePurposeOTAFirmware && (metadata.Platform == "" || len(metadata.TargetModels) == 0)) ||
		(metadata.Purpose != FilePurposeOTAFirmware && len(metadata.TargetModels) != 0) {
		return FileMetadata{}, ErrInvalidFileMetadata
	}
	models := metadata.TargetModels
	metadata.TargetModels = nil
	seen := make(map[string]bool, len(models))
	for _, raw := range models {
		model := strings.TrimSpace(raw)
		if model == "" || len(model) > 128 || !utf8.ValidString(model) || strings.ContainsFunc(raw, unicode.IsControl) || seen[model] {
			return FileMetadata{}, ErrInvalidFileMetadata
		}
		seen[model] = true
		metadata.TargetModels = append(metadata.TargetModels, model)
	}
	version := strings.TrimSpace(metadata.ArtifactVersion)
	if len(version) > 128 || !utf8.ValidString(version) || strings.ContainsFunc(metadata.ArtifactVersion, unicode.IsControl) {
		return FileMetadata{}, ErrInvalidFileMetadata
	}
	metadata.ArtifactVersion = version
	return metadata, nil
}

func NormalizeFileMetadataForType(metadata FileMetadata, fileType string) (FileMetadata, error) {
	normalized, err := NormalizeFileMetadata(metadata)
	if err != nil {
		return FileMetadata{}, err
	}
	switch fileType {
	case "apk":
		if normalized.Platform != "" && normalized.Platform != string(capability.PlatformAndroid) {
			return FileMetadata{}, ErrInvalidFileMetadata
		}
	case "windows_app":
		if normalized.Platform != "" && normalized.Platform != string(capability.PlatformWindows) {
			return FileMetadata{}, ErrInvalidFileMetadata
		}
	}
	if fileType != "system" && (normalized.Purpose == FilePurposeBusinessConfig || normalized.Purpose == FilePurposeOTAFirmware) {
		return FileMetadata{}, ErrInvalidFileMetadata
	}
	return normalized, nil
}

func (patch FileMetadataPatch) apply(current FileMetadata, fileType string) (FileMetadata, error) {
	if current.Purpose == FilePurposeOTAFirmware || patch.Purpose != nil && *patch.Purpose == FilePurposeOTAFirmware {
		return FileMetadata{}, ErrFileMetadataForbidden
	}
	if patch.Purpose != nil {
		// Creating or leaving the private configuration class requires the
		// dedicated artifact lifecycle rather than a catalog metadata patch.
		if (current.Purpose == FilePurposeBusinessConfig) != (*patch.Purpose == FilePurposeBusinessConfig) {
			return FileMetadata{}, ErrFileMetadataForbidden
		}
		current.Purpose = *patch.Purpose
	}
	if patch.Platform != nil {
		current.Platform = *patch.Platform
	}
	if patch.TargetModels != nil {
		current.TargetModels = *patch.TargetModels
	}
	if patch.ArtifactVersion != nil {
		current.ArtifactVersion = *patch.ArtifactVersion
	}
	return NormalizeFileMetadataForType(current, fileType)
}

func (f File) EffectiveMetadata() (FileMetadata, string) {
	metadata := f.FileMetadata
	var legacyPurpose, legacyPlatform string
	switch f.FileType {
	case "apk":
		legacyPurpose, legacyPlatform = FilePurposeBusinessApp, string(capability.PlatformAndroid)
	case "windows_app":
		legacyPurpose, legacyPlatform = FilePurposeBusinessApp, string(capability.PlatformWindows)
	case "system":
		legacyPurpose = FilePurposeInstallerBundle
	}
	if metadata.Platform == "" {
		metadata.Platform = legacyPlatform
	}
	if metadata.Purpose != "" {
		return metadata, FilePurposeExplicit
	}
	if legacyPurpose != "" {
		metadata.Purpose = legacyPurpose
		return metadata, FilePurposeLegacyFallback
	}
	return metadata, FilePurposeUnknown
}

func ValidateReleaseFileBinding(f *File, upgradeKind string) error {
	if f == nil || f.SetupOnly || f.Purpose == FilePurposeBusinessConfig || f.Purpose == FilePurposeOTAFirmware {
		return ErrInvalidReleaseFileBinding
	}
	if upgradeKind != "" {
		metadata, _ := f.EffectiveMetadata()
		if !ValidFileUpgradeKind(upgradeKind) || metadata.Purpose != upgradeKind {
			return ErrInvalidReleaseFileBinding
		}
	}
	return nil
}

func validateSetupFile(f *File, metadata FileMetadata) error {
	if !f.SetupOnly {
		return nil
	}
	if metadata.Purpose != FilePurposeInstallerBundle || !setupPlatform(metadata.Platform) ||
		metadata.ArtifactVersion == "" || !setupHex(f.SHA256, 64) || f.FileSize <= 0 || f.FileSize > 100<<20 ||
		f.StorageMode != "local" || f.ExpiresAt != nil ||
		f.CatalogMode() != FileGlobalShared && f.CatalogMode() != FileRestricted ||
		f.HTTPURL != "" || f.InternalURL != "" || f.TorrentPath != "" || f.InfoHash != "" {
		return ErrInvalidFileMetadata
	}
	return nil
}
