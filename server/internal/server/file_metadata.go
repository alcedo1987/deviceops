package server

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func consoleFileCatalogItem(f *store.File) map[string]any {
	result := fileCatalogItem(f)
	metadata, source := f.EffectiveMetadata()
	result["purpose"] = nullableFileText(metadata.Purpose)
	result["purpose_source"] = source
	if metadata.Purpose == store.FilePurposeOTAFirmware {
		if strings.HasPrefix(f.StoragePath, "ota:") {
			result["ota_trust_state"] = "dedicated"
		} else {
			result["ota_trust_state"] = "legacy_unverified"
		}
	}
	result["platform"] = nullableFileText(metadata.Platform)
	result["target_models"] = metadata.TargetModels
	result["artifact_version"] = nullableFileText(metadata.ArtifactVersion)
	return result
}

func nullableFileText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (srv *Server) handleConsoleFileList(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireFileReader(w, p) {
		return
	}
	query, values, ok := consoleFileQuery(r.URL.RawQuery)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_FILTER", "文件目录筛选条件无效")
		return
	}
	catalog, ok := srv.store.(store.FilteredFileCatalog)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件目录暂不可验证")
		return
	}
	page, size := fileCatalogPagination(values)
	files, total, err := catalog.ListFilteredFilesForScope(r.Context(), fileCatalogScope(p), query, page, size)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "查询文件失败")
		return
	}
	list := make([]map[string]any, 0, len(files))
	for _, file := range files {
		list = append(list, consoleFileCatalogItem(file))
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": list, "total": total, "page": page, "page_size": size})
}

func fileCatalogPagination(values url.Values) (page, size int) {
	page, _ = strconv.Atoi(values.Get("page"))
	size, _ = strconv.Atoi(values.Get("page_size"))
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	return page, size
}

func consoleFileQuery(raw string) (store.FileCatalogQuery, url.Values, bool) {
	values, err := url.ParseQuery(raw)
	query := store.FileCatalogQuery{}
	if err != nil {
		return query, nil, false
	}
	for key, fields := range values {
		switch key {
		case "file_type", "purpose", "platform", "target_model", "q", "scope_mode", "scope_key", "scope_value", "page", "page_size":
			if len(fields) != 1 || !validFileFilterText(fields[0], 256) {
				return query, nil, false
			}
		default:
			return query, nil, false
		}
	}
	query = store.FileCatalogQuery{
		FileType: values.Get("file_type"), Purpose: values.Get("purpose"), Platform: values.Get("platform"),
		TargetModel: values.Get("target_model"), Query: strings.TrimSpace(values.Get("q")),
		ScopeMode: values.Get("scope_mode"), ScopeKey: values.Get("scope_key"), ScopeValue: values.Get("scope_value"),
	}
	if query.Purpose != "" && !store.ValidFilePurpose(query.Purpose) {
		return query, nil, false
	}
	if query.Platform != "" {
		query.Platform = store.NormalizeFilePlatform(query.Platform)
		if query.Platform == "" {
			return query, nil, false
		}
	}
	switch query.ScopeMode {
	case "", store.FileRestricted, store.FileLegacyGlobal, store.FileGlobalShared:
	default:
		return query, nil, false
	}
	if !validFileFilterText(query.TargetModel, 128) || !validFileFilterText(query.ScopeKey, 64) ||
		!validFileFilterText(query.ScopeValue, 128) || query.ScopeValue != "" && query.ScopeKey == "" ||
		(query.ScopeMode == store.FileLegacyGlobal || query.ScopeMode == store.FileGlobalShared) && query.ScopeKey != "" {
		return query, nil, false
	}
	return query, values, true
}

func validFileFilterText(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func consoleUploadMetadata(f *store.File, name string, values url.Values) ([]byte, error) {
	for _, field := range []string{"purpose", "platform", "target_models", "artifact_version", "sha256"} {
		if len(values[field]) > 1 {
			return nil, store.ErrInvalidFileMetadata
		}
	}
	metadata := store.FileMetadata{
		Purpose: values.Get("purpose"), Platform: values.Get("platform"), ArtifactVersion: values.Get("artifact_version"),
	}
	if values.Has("target_models") {
		raw := values.Get("target_models")
		if json.Unmarshal([]byte(raw), &metadata.TargetModels) != nil || metadata.TargetModels == nil {
			return nil, store.ErrInvalidFileMetadata
		}
	}
	metadata, err := store.NormalizeFileMetadata(metadata)
	if err != nil {
		return nil, err
	}
	if metadata.Purpose != "" {
		expected, ok := catalogDeliveryFileType(name, metadata, f.FileType)
		if !ok || f.FileType != "" && f.FileType != expected {
			return nil, store.ErrInvalidFileMetadata
		}
		if f.FileType == "" {
			f.FileType = expected
		}
	}
	metadata, err = store.NormalizeFileMetadataForType(metadata, f.FileType)
	if err != nil {
		return nil, err
	}
	f.FileMetadata = metadata
	if !values.Has("sha256") {
		return nil, nil
	}
	value, err := hex.DecodeString(values.Get("sha256"))
	if err != nil || len(value) != 32 {
		return nil, store.ErrInvalidFileMetadata
	}
	return value, nil
}

func catalogDeliveryFileType(name string, metadata store.FileMetadata, requested string) (string, bool) {
	if metadata.Purpose == store.FilePurposeOTAFirmware {
		return "", false
	}
	if metadata.Purpose == store.FilePurposeBusinessConfig {
		return "system", true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".apk":
		return "apk", metadata.Platform == "" || metadata.Platform == "android"
	case ".exe", ".msi", ".msix", ".msixbundle":
		return "windows_app", metadata.Platform == "" || metadata.Platform == "windows"
	case ".zip":
		// Keep the existing system ZIP used by the bootstrap contract.
		if requested == "system" && metadata.Purpose == store.FilePurposeInstallerBundle {
			return "system", true
		}
		if metadata.Platform == "windows" || metadata.Platform == "" && requested == "windows_app" {
			return "windows_app", true
		}
	}
	return "system", true
}

func decodeFileMetadataPatch(w http.ResponseWriter, r *http.Request) (store.FileMetadataPatch, bool) {
	var patch store.FileMetadataPatch
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return patch, false
	}
	seen := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return patch, false
		}
		seen[name] = true
		switch name {
		case "purpose", "platform", "artifact_version":
			var value string
			if d.Decode(&value) != nil {
				return patch, false
			}
			switch name {
			case "purpose":
				patch.Purpose = &value
			case "platform":
				patch.Platform = &value
			case "artifact_version":
				patch.ArtifactVersion = &value
			}
		case "target_models":
			var values []string
			if d.Decode(&values) != nil {
				return patch, false
			}
			patch.TargetModels = &values
		default:
			return patch, false
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return patch, false
	}
	return patch, true
}

func (srv *Server) handleConsoleFileMetadataPatch(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	id := query.Get("file_id")
	if err != nil || len(query) != 1 || len(query["file_id"]) != 1 || !validManagementID(id) {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "需要一个有效的文件 ID")
		return
	}
	patch, ok := decodeFileMetadataPatch(w, r)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_METADATA", "文件元数据无效")
		return
	}
	updater, ok := srv.store.(store.FileMetadataUpdater)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件分区暂不可验证")
		return
	}
	file, err := updater.UpdateFileMetadata(r.Context(), fileCatalogScope(p), id, patch)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		fileNotFound(w)
	case errors.Is(err, store.ErrFileMetadataForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "没有该文件分区的写权限")
	case errors.Is(err, store.ErrInvalidFileMetadata):
		writeError(w, http.StatusBadRequest, "INVALID_FILE_METADATA", "文件元数据或用途与交付格式不匹配")
	case errors.Is(err, store.ErrFileMetadataInUse):
		writeError(w, http.StatusConflict, "FILE_METADATA_IN_USE", "文件已被发布任务绑定")
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "无法安全确认文件元数据更新")
	default:
		writeJSON(w, http.StatusOK, consoleFileCatalogItem(file))
	}
}
