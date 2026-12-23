// ============================================================
// file_handler.go - 文件上传下载 HTTP Handler
// ============================================================

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/torrent"
	"github.com/google/uuid"
)

var (
	activeDownloads atomic.Int64
	bytesServed     atomic.Int64
)

const maxUploadFileBytes = 100 << 20
const dashboardPackageUploadPath = "/api/v1/ops/bootstrap-links/package-upload"

var safeUploadExtension = regexp.MustCompile(`^\.[A-Za-z0-9]{1,16}$`)

func uploadFileExtension(name, typ string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(name))
	if name == "" || name == "." || name == ".." || len(name) > 255 ||
		strings.ContainsAny(name, "/\\\x00\r\n\"") || strings.ContainsFunc(name, unicode.IsControl) ||
		(ext != "" && !safeUploadExtension.MatchString(ext)) {
		return "", false
	}
	switch typ {
	case "apk":
		return ext, ext == ".apk"
	case "windows_app":
		return ext, ext == ".exe" || ext == ".msi" || ext == ".msix" || ext == ".msixbundle" || ext == ".zip"
	case "system":
		return ext, true
	}
	return "", false
}

// handleFileUpload - POST /api/v1/files/upload
func (srv *Server) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	srv.uploadFile(w, r, false, false)
}

// This route is only for the existing Dashboard form. Bearer clients use
// /api/v1/files/upload, and login cookies keep their existing /api/v1/ops path.
func (srv *Server) handleDashboardPackageUpload(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Authorization")) != 0 || !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "DASHBOARD_SESSION_REQUIRED", "装机套件上传需要同源 Dashboard 会话")
		return
	}
	srv.uploadFile(w, r, true, false)
}

func (srv *Server) uploadSetupFile(w http.ResponseWriter, r *http.Request) {
	if srv.setup == nil {
		http.NotFound(w, r)
		return
	}
	srv.uploadFile(w, r, false, true)
}

type setupFilePublisher interface {
	CreateSetupFile(context.Context, string, store.EnrollmentOrganization, *store.File) error
}

func (srv *Server) uploadFile(w http.ResponseWriter, r *http.Request, dashboardPackage, setupOnly bool) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// 100 MiB for the artifact and up to 1 MiB for the multipart envelope.
	if r.ContentLength > maxUploadFileBytes+(1<<20) {
		writeError(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件不能超过 100 MiB")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadFileBytes+(1<<20))
	if setupOnly {
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(time.Now().Add(5*time.Minute)) == nil {
			defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
		}
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件不能超过 100 MiB")
		} else {
			writeError(w, http.StatusBadRequest, "PARSE_ERROR", "无法解析上传表单")
		}
		return
	}
	defer r.MultipartForm.RemoveAll()
	for _, purpose := range r.MultipartForm.Value["purpose"] {
		if strings.EqualFold(strings.TrimSpace(purpose), store.FilePurposeOTAFirmware) {
			writeError(w, http.StatusForbidden, "OTA_ARTIFACT_ONLY", "OTA 制品必须通过专用上架入口")
			return
		}
	}

	var target store.EnrollmentOrganization
	if setupOnly {
		if r.Context().Value(managementCookieKey{}) != true || !p.human || p.share || !p.hasScope() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "装机套件仅接受已授权的控制台用户")
			return
		}
		var ok bool
		target, ok = setupUploadOrganization(r.MultipartForm.Value)
		if !ok {
			writeError(w, http.StatusBadRequest, "SETUP_INVALID", "装机套件组织无效")
			return
		}
	}
	u := UserFromContext(r)
	f := &store.File{FileType: r.PostFormValue("file_type"), OwnerUserID: u.ID, CreatedBy: u.Username, SetupOnly: setupOnly}
	if !srv.uploadFileScope(w, r, p, f) {
		return
	}
	consoleCatalog := setupOnly || r.URL.Path == consoleCatalogPrefix+"files" && r.Context().Value(managementCookieKey{}) == true
	if !(consoleCatalog && f.FileType == "") && f.FileType != "apk" && f.FileType != "system" && f.FileType != "windows_app" {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_TYPE", "file_type 必须是 apk、system 或 windows_app")
		return
	}
	if dashboardPackage && (f.FileType != "system" || f.CatalogMode() == store.FileRestricted) {
		writeError(w, http.StatusBadRequest, "INVALID_BOOTSTRAP_PACKAGE", "装机套件须为 system 类型，并选择 legacy_global 或 global_shared")
		return
	}

	if len(r.MultipartForm.File["file"]) != 1 || setupOnly && len(r.MultipartForm.File) != 1 {
		writeError(w, http.StatusBadRequest, "NO_FILE", "必须提交一个文件")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "NO_FILE", "未找到上传文件")
		return
	}
	defer file.Close()
	var fixtureHeader [len(otaFixtureHeader)]byte
	_, _ = file.ReadAt(fixtureHeader[:], 0)
	if string(fixtureHeader[:]) == otaFixtureHeader || strings.EqualFold(filepath.Ext(header.Filename), ".ota") {
		writeError(w, http.StatusForbidden, "OTA_ARTIFACT_ONLY", "OTA 制品必须通过专用上架入口")
		return
	}
	if header.Size > maxUploadFileBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "文件不能超过 100 MiB")
		return
	}
	var expectedSHA []byte
	if consoleCatalog {
		expectedSHA, err = consoleUploadMetadata(f, header.Filename, r.MultipartForm.Value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_METADATA", "文件元数据或用途与交付格式不匹配")
			return
		}
		if f.FileType == "" {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_TYPE", "需指定 file_type 或明确的文件用途")
			return
		}
	}
	ext, ok := uploadFileExtension(header.Filename, f.FileType)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_FILENAME", "文件名或扩展名无效")
		return
	}
	if dashboardPackage && ext != ".zip" {
		writeError(w, http.StatusBadRequest, "INVALID_BOOTSTRAP_PACKAGE", "装机套件须为 ZIP 文件")
		return
	}

	if setupOnly {
		if header.Size <= 0 || len(expectedSHA) != sha256.Size || f.Purpose != store.FilePurposeInstallerBundle ||
			f.ArtifactVersion == "" || !setupArtifactExtension(f.Platform, header.Filename) ||
			f.CatalogMode() != store.FileRestricted && f.CatalogMode() != store.FileGlobalShared {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_METADATA", "装机套件需要明确平台、版本、分区和 SHA-256")
			return
		}
		signer := srv.setup.config.TrustedKitSigner
		if len(signer) != ed25519.PublicKeySize {
			writeError(w, http.StatusServiceUnavailable, "SETUP_UNAVAILABLE", "装机套件签名验证暂不可用")
			return
		}
		if !validSetupKitSignature(signer, r.PostFormValue("artifact_signature"), f.Platform,
			f.ArtifactVersion, hex.EncodeToString(expectedSHA)) {
			writeError(w, http.StatusBadRequest, "INVALID_KIT_SIGNATURE", "装机套件签名未通过发布信任校验")
			return
		}
		if !validSetupKitFormat(file, header.Size, ext) {
			writeError(w, http.StatusBadRequest, "INVALID_KIT_FORMAT", "装机套件与批准的文件格式不匹配")
			return
		}
		srv.storeSetupUpload(w, r, f, target, file, header.Filename, header.Size, expectedSHA)
		return
	}
	if consoleCatalog && f.Purpose == store.FilePurposeBusinessConfig {
		if header.Size > TerminalConfigMaxContent {
			writeConfigError(w, errConfigSize)
			return
		}
		data, err := io.ReadAll(io.LimitReader(file, TerminalConfigMaxContent+1))
		if err == nil {
			err = srv.persistConfigArtifact(r.Context(), f, header.Filename, data, expectedSHA)
		}
		if err != nil {
			if errors.Is(err, errConfigDigest) {
				writeError(w, http.StatusBadRequest, "SHA256_MISMATCH", "文件 SHA-256 与预检值不一致")
				return
			}
			writeConfigError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, consoleFileCatalogItem(f))
		return
	}
	storageDir, err := FileStorageDir()
	if err == nil {
		err = os.MkdirAll(storageDir, 0755)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "WRITE_ERROR", "保存文件失败")
		return
	}
	f.FileID, f.FileName = uuid.New().String(), header.Filename
	f.StoragePath = filepath.Join(storageDir, f.FileID+ext)
	f.StorageMode, f.UploadMode, f.HTTPURL = "local", "http", srv.fileDownloadURL(f.FileID)
	dest, err := os.OpenFile(f.StoragePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "WRITE_ERROR", "保存文件失败")
		return
	}
	persisted := false
	defer func() {
		if !persisted {
			_ = os.Remove(f.StoragePath)
		}
	}()
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(dest, hash), io.LimitReader(file, maxUploadFileBytes+1))
	closeErr := dest.Close()
	if copyErr != nil || closeErr != nil || size != header.Size || r.Context().Err() != nil {
		writeError(w, http.StatusInternalServerError, "WRITE_ERROR", "保存文件失败")
		return
	}
	digest := hash.Sum(nil)
	if expectedSHA != nil && !bytes.Equal(digest, expectedSHA) {
		writeError(w, http.StatusBadRequest, "SHA256_MISMATCH", "文件 SHA-256 与预检值不一致")
		return
	}
	f.FileSize, f.SHA256 = size, hex.EncodeToString(digest)
	if err := srv.store.CreateFile(f); err != nil {
		log.Printf("[FileUpload] 创建文件记录失败: %v", err)
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "创建文件记录失败")
		return
	}
	persisted = true
	if consoleCatalog {
		writeJSON(w, http.StatusCreated, consoleFileCatalogItem(f))
		return
	}
	writeJSON(w, http.StatusCreated, fileCatalogItem(f))
}

func setupUploadOrganization(values map[string][]string) (store.EnrollmentOrganization, bool) {
	var target store.EnrollmentOrganization
	for key, value := range values {
		switch key {
		case "file_type", "scope_mode", "scope_key", "scope_value", "purpose", "platform",
			"artifact_version", "sha256", "artifact_signature", "org_node_id", "project_id", "org_path":
			if len(value) == 1 {
				continue
			}
		}
		return target, false
	}
	if len(values["org_node_id"]) != 1 || len(values["project_id"]) != 1 || len(values["org_path"]) != 1 {
		return target, false
	}
	target.NodeID, target.ProjectID = values["org_node_id"][0], values["project_id"][0]
	raw := []byte(values["org_path"][0])
	if !store.IsOrganizationNodeID(target.NodeID) || !validOrganizationProjectID(target.ProjectID) ||
		len(raw) > 16<<10 || !strictPolicyJSON(raw) {
		return target, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&target.Path) != nil || dec.Decode(new(any)) != io.EOF ||
		len(target.Path) == 0 || len(target.Path) > 64 ||
		store.OrganizationNodeID(target.ProjectID, target.Path) != target.NodeID {
		return target, false
	}
	return target, true
}

func setupArtifactExtension(platform, name string) bool {
	lower := strings.ToLower(name)
	switch platform {
	case "android":
		return strings.HasSuffix(lower, ".apk")
	case "windows":
		return strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".msi")
	case "linux":
		return strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".deb") || strings.HasSuffix(lower, ".rpm")
	case "macos":
		return strings.HasSuffix(lower, ".pkg") || strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".zip")
	}
	return false
}

func validSetupKitFormat(src io.ReaderAt, size int64, ext string) bool {
	matches := func(offset int64, magic string) bool {
		if offset < 0 {
			return false
		}
		buf := make([]byte, len(magic))
		_, err := src.ReadAt(buf, offset)
		return err == nil && string(buf) == magic
	}
	switch ext {
	case ".apk", ".zip":
		r, err := zip.NewReader(src, size)
		if err != nil || len(r.File) == 0 {
			return false
		}
		if ext == ".zip" {
			return true
		}
		for _, entry := range r.File {
			if entry.Name == "AndroidManifest.xml" && entry.FileInfo().Mode().IsRegular() && entry.UncompressedSize64 > 0 {
				return true
			}
		}
	case ".msi":
		return matches(0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	case ".gz":
		return matches(0, "\x1f\x8b\x08")
	case ".deb":
		return matches(0, "!<arch>\n")
	case ".rpm":
		return matches(0, "\xed\xab\xee\xdb")
	case ".pkg":
		return matches(0, "xar!")
	case ".dmg":
		return matches(size-512, "koly")
	}
	return false
}

// setupKitSignatureMessage is the detached release signature contract. The
// caller supplies the normalized platform, trimmed version and lower-case SHA.
func setupKitSignatureMessage(platform, version, digest string) []byte {
	return []byte("deviceops-setup-kit-v1\n" + platform + "\n" + version + "\n" + digest + "\n")
}

func validSetupKitSignature(key ed25519.PublicKey, encoded, platform, version, digest string) bool {
	encoding := base64.RawURLEncoding.Strict()
	if len(encoded) != encoding.EncodedLen(ed25519.SignatureSize) || len(key) != ed25519.PublicKeySize {
		return false
	}
	signature, err := encoding.DecodeString(encoded)
	return err == nil && len(signature) == ed25519.SignatureSize && encoding.EncodeToString(signature) == encoded &&
		ed25519.Verify(key, setupKitSignatureMessage(platform, version, digest), signature)
}

func (srv *Server) storeSetupUpload(w http.ResponseWriter, r *http.Request, f *store.File,
	target store.EnrollmentOrganization, src io.Reader, name string, expectedSize int64, expectedSHA []byte) {
	publisher, ok := srv.store.(setupFilePublisher)
	if !ok {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	storage := filepath.Clean(srv.setup.config.ArtifactRoot)
	if err := os.MkdirAll(storage, 0700); err != nil {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	info, err := os.Lstat(storage)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	root, err := os.OpenRoot(storage)
	if err != nil {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	defer root.Close()
	rootInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, rootInfo) {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}

	f.FileID, f.FileName = uuid.NewString(), name
	objectName := f.FileID + strings.ToLower(filepath.Ext(name))
	f.StoragePath = filepath.Join(storage, objectName)
	f.StorageMode, f.UploadMode = "local", "http"
	dest, err := root.OpenFile(objectName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	persisted := false
	defer func() {
		if !persisted {
			_ = root.Remove(objectName)
		}
	}()
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(dest, hash), io.LimitReader(src, maxUploadFileBytes+1))
	digest := hash.Sum(nil)
	if copyErr != nil || size != expectedSize || r.Context().Err() != nil {
		_ = dest.Close()
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	if !bytes.Equal(digest, expectedSHA) {
		_ = dest.Close()
		writeError(w, http.StatusBadRequest, "SHA256_MISMATCH", "文件 SHA-256 与预检值不一致")
		return
	}
	syncErr := dest.Sync()
	closeErr := dest.Close()
	if syncErr != nil || closeErr != nil {
		setupError(w, store.ErrSetupUnavailable, false)
		return
	}
	f.FileSize, f.SHA256 = size, hex.EncodeToString(digest)
	if err := publisher.CreateSetupFile(r.Context(), UserFromContext(r).ID, target, f); err != nil {
		// A lost commit response is not a safe reason to remove its object.
		persisted = errors.Is(err, store.ErrSetupUploadCommitUnknown)
		setupError(w, err, false)
		return
	}
	persisted = true
	writeJSON(w, http.StatusCreated, consoleFileCatalogItem(f))
}

func fileCatalogItem(f *store.File) map[string]any {
	result := map[string]any{
		"file_id": f.FileID, "file_name": f.FileName, "file_size": f.FileSize,
		"file_type": f.FileType, "sha256": f.SHA256, "http_url": f.HTTPURL,
		"created_by": f.CreatedBy, "scope_mode": f.CatalogMode(),
	}
	if f.Purpose == store.FilePurposeOTAFirmware {
		delete(result, "http_url")
	}
	if f.SetupOnly {
		result["setup_only"] = true
	}
	if !f.CreatedAt.IsZero() {
		result["created_at"] = f.CreatedAt
	}
	if f.CatalogMode() == store.FileRestricted {
		result["scope_key"], result["scope_value"] = f.ScopeKey, f.ScopeValue
	}
	return result
}

// handleListFiles - GET /api/v1/files
func (srv *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}
	p := principalFromRequest(r)
	if !requireFileReader(w, p) {
		return
	}
	catalog, ok := srv.store.(store.ScopedFileCatalog)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件目录暂不可验证")
		return
	}
	fileType := r.URL.Query().Get("file_type")
	page, size := fileCatalogPagination(r.URL.Query())
	files, total, err := catalog.ListFilesForScope(r.Context(), fileCatalogScope(p), fileType, page, size)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "查询文件失败")
		return
	}
	fileList := make([]map[string]any, 0, len(files))
	for _, f := range files {
		fileList = append(fileList, fileCatalogItem(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": fileList, "total": total, "page": page, "page_size": size})
}

// handleGetFile - GET /api/v1/files/{file_id}
func (srv *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}
	p := principalFromRequest(r)
	if !requireFileReader(w, p) {
		return
	}
	f, err := srv.store.GetFileByID(r.PathValue("file_id"))
	if err != nil {
		fileNotFound(w)
		return
	}
	visible, err := srv.fileAllowed(r.Context(), p, f)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件范围暂不可验证")
		return
	}
	if !visible {
		fileNotFound(w)
		return
	}
	response := fileCatalogItem(f)
	response["md5"], response["info_hash"] = f.MD5, f.InfoHash
	if p.global {
		response["storage_path"], response["torrent_path"] = f.StoragePath, f.TorrentPath
	}
	writeJSON(w, http.StatusOK, response)
}

// handleFileTorrent - GET /api/v1/files/{file_id}/torrent
func (srv *Server) handleFileTorrent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	fileID := extractPathVar(r.URL.Path, 4) // /api/v1/files/{file_id}/torrent
	if fileID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_FILE_ID", "缺少 file_id")
		return
	}

	f, err := srv.store.GetFileByID(fileID)
	if err != nil || f == nil || f.SetupOnly || privateConfigArtifact(f) || f.Purpose == store.FilePurposeOTAFirmware {
		writeError(w, http.StatusNotFound, "FILE_NOT_FOUND", fmt.Sprintf("文件不存在: %s", fileID))
		return
	}
	if f.TorrentPath == "" {
		writeError(w, http.StatusNotFound, "TORRENT_NOT_READY", "torrent 尚未生成")
		return
	}

	data, err := os.ReadFile(f.TorrentPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "TORRENT_NOT_FOUND", "torrent 文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/x-bittorrent")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.torrent"`, f.FileID))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (srv *Server) ensureFileTorrent(f *store.File) string {
	if f == nil || f.SetupOnly || privateConfigArtifact(f) || f.Purpose == store.FilePurposeOTAFirmware {
		return ""
	}
	if f.TorrentPath != "" && f.InfoHash != "" {
		if _, err := os.Stat(f.TorrentPath); err == nil {
			return srv.fileTorrentURL(f.FileID)
		}
	}

	webSeedURL := f.HTTPURL
	if webSeedURL == "" {
		webSeedURL = srv.fileDownloadURL(f.FileID)
	}
	pieceLen := torrent.PieceLength(f.FileSize)
	result, err := torrent.BuildSingleFileTorrent(f.StoragePath, pieceLen, webSeedURL, srv.trackerAnnounceURL(), f.FileName)
	if err != nil {
		log.Printf("[Torrent] 生成失败: file_id=%s path=%s err=%v", f.FileID, f.StoragePath, err)
		return ""
	}

	storageDir, err := torrentStorageDir(f.StoragePath)
	if err != nil {
		log.Printf("[Torrent] 无法确定存储目录: %v", err)
		return ""
	}
	if err := os.MkdirAll(storageDir, 0755); err != nil {
		log.Printf("[Torrent] 创建目录失败: file_id=%s dir=%s err=%v", f.FileID, storageDir, err)
		return ""
	}
	torrentPath := filepath.Join(storageDir, f.FileID+".torrent")
	if err := os.WriteFile(torrentPath, result.Bytes, 0644); err != nil {
		log.Printf("[Torrent] 写入失败: file_id=%s path=%s err=%v", f.FileID, torrentPath, err)
		return ""
	}
	if err := srv.store.UpdateFileTorrent(f.FileID, torrentPath, result.InfoHash); err != nil {
		_ = os.Remove(torrentPath)
		log.Printf("[Torrent] 回填缓存失败: file_id=%s err=%v", f.FileID, err)
		return ""
	}
	f.TorrentPath = torrentPath
	f.InfoHash = result.InfoHash
	log.Printf("[Torrent] 已生成: file_id=%s info_hash=%s piece_len=%d path=%s", f.FileID, result.InfoHash, pieceLen, torrentPath)
	return srv.fileTorrentURL(f.FileID)
}

func (srv *Server) fileDownloadURL(fileID string) string {
	host := os.Getenv("FILE_HTTP_HOST")
	if host == "" {
		host = srv.baseURL
	}
	return fmt.Sprintf("%s/api/v1/files/%s/download", strings.TrimRight(host, "/"), fileID)
}

func (srv *Server) fileTorrentURL(fileID string) string {
	host := os.Getenv("FILE_HTTP_HOST")
	if host == "" {
		host = srv.baseURL
	}
	return fmt.Sprintf("%s/api/v1/files/%s/torrent", strings.TrimRight(host, "/"), fileID)
}

// trackerAnnounceURL - 自建 BEP-3 tracker announce 地址(ADR-20260613-01);写入 torrent announce 键。
func (srv *Server) trackerAnnounceURL() string {
	host := os.Getenv("FILE_HTTP_HOST")
	if host == "" {
		host = srv.baseURL
	}
	if strings.TrimSpace(host) == "" {
		return "" // 无 base → 不注入 announce,行为同今天(纯 web seed/LSD)
	}
	return fmt.Sprintf("%s/api/v1/tracker/announce", strings.TrimRight(host, "/"))
}

// handleFileDownload - GET /api/v1/files/{file_id}/download
// 支持 Range 头断点续传，全局限流 15Mbps
func (srv *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	fileID := extractPathVar(r.URL.Path, 4) // /api/v1/files/{file_id}/download
	if fileID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_FILE_ID", "缺少 file_id")
		return
	}

	f, err := srv.store.GetFileByID(fileID)
	if err != nil || f == nil || f.SetupOnly || privateConfigArtifact(f) || f.Purpose == store.FilePurposeOTAFirmware {
		writeError(w, http.StatusNotFound, "FILE_NOT_FOUND", fmt.Sprintf("文件不存在: %s", fileID))
		return
	}

	// 打开文件
	file, err := os.Open(f.StoragePath)
	if err != nil {
		writeError(w, http.StatusNotFound, "FILE_NOT_FOUND", "文件存储不存在")
		return
	}
	defer file.Close()

	fileInfo, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "FILE_ERROR", "无法读取文件信息")
		return
	}

	fileSize := fileInfo.Size()
	deviceID := r.Header.Get("X-Device-ID")
	taskID := r.URL.Query().Get("task_id")
	batchID := r.URL.Query().Get("batch_id")

	// 解析 Range 头
	rangeHeader := r.Header.Get("Range")
	var start, end int64 = 0, fileSize - 1

	if rangeHeader != "" {
		// 格式: bytes=start-end
		rangeHeader = strings.TrimPrefix(rangeHeader, "bytes=")
		parts := strings.Split(rangeHeader, "-")
		if len(parts) == 2 {
			if parts[0] != "" {
				start, _ = strconv.ParseInt(parts[0], 10, 64)
			}
			if parts[1] != "" {
				end, _ = strconv.ParseInt(parts[1], 10, 64)
			}
		}
	}

	if start < 0 {
		start = 0
	}
	if end >= fileSize {
		end = fileSize - 1
	}
	if start > end {
		start = end
	}

	contentLength := end - start + 1

	// 限流：使用令牌桶
	limiter := GetGlobalLimiter()
	activeDownloads.Add(1)
	defer activeDownloads.Add(-1)
	downloadActiveDevices.WithLabelValues(taskID, batchID).Inc()
	defer downloadActiveDevices.WithLabelValues(taskID, batchID).Dec()

	// 设置响应头
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", contentLength))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, f.FileName))
	w.Header().Set("X-File-Size", fmt.Sprintf("%d", fileSize))
	w.Header().Set("X-File-SHA256", f.SHA256)

	if rangeHeader != "" {
		// Partial Content
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, fileSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	// 跳到起始位置
	file.Seek(start, io.SeekStart)

	// 流式传输，带限流
	buf := make([]byte, 32*1024) // 32KB buffer
	remaining := contentLength
	startTime := time.Now()
	var totalWritten int64

	for remaining > 0 {
		readSize := int64(len(buf))
		if readSize > remaining {
			readSize = remaining
		}

		// 限流：等待令牌足够
		limiter.WaitFor(readSize)

		readN, readErr := file.Read(buf[:int(readSize)])
		if readN > 0 {
			written, writeErr := w.Write(buf[:readN])
			totalWritten += int64(written)
			bytesServed.Add(int64(written))
			if writeErr != nil {
				// 客户端断开连接
				break
			}
		}

		remaining -= int64(readN)
		if readErr != nil {
			break
		}
		if err != nil {
			break
		}
	}

	// 整次下载完成后写入一条摘要日志（异步）
	if deviceID != "" {
		written := totalWritten
		duration := int(time.Since(startTime).Milliseconds())
		go func() {
			srv.store.CreateFileDownloadLog(&store.FileDownloadLog{
				FileID:          fileID,
				DeviceID:        deviceID,
				BatchID:         batchID,
				BytesDownloaded: written,
				TotalBytes:      fileSize,
				DurationMs:      duration,
				Source:          "center",
			})
		}()
	}
}

// extractPathVar - 从路径提取第 N 段
func extractPathVar(path string, segment int) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if segment > 0 && segment <= len(parts) {
		return parts[segment-1]
	}
	return ""
}

// writeError - 统一错误响应
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"error":   code,
		"message": message,
	})
}

// writeJSON - 统一 JSON 响应
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// ChunkSize - 计算分片大小
func chunkSize(total int64, chunkIdx, chunkCount int) (start, end int64) {
	chunkSize := int64(math.Ceil(float64(total) / float64(chunkCount)))
	start = int64(chunkIdx) * chunkSize
	end = start + chunkSize - 1
	if end >= total {
		end = total - 1
	}
	return start, end
}
