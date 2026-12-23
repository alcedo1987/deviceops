package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const configArtifactDirectory = "terminal-config"

func privateConfigArtifact(f *store.File) bool {
	return f != nil && (f.Purpose == store.FilePurposeBusinessConfig || f.StorageMode == store.FileStorageConfigPrivate)
}

func configArtifactExtension(name string) string {
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".json", ".yaml", ".yml", ".xml", ".ini", ".conf":
		return ext
	default:
		return ""
	}
}

func (srv *Server) configArtifactReader(ctx context.Context, p principal) (principal, error) {
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return p, nil
	}
	scope, err := pg.ReadRBACNodeProjection(ctx, p.id, "file.read")
	p.global = scope.Global
	p.explicit = &rbacRouteScope{scope: scope}
	return p, err
}

func (srv *Server) configArtifact(ctx context.Context, p principal, id, platform, targetPath string,
	labels map[string]string) (*store.File, []byte, error) {
	var f *store.File
	var err error
	if contextStore, ok := srv.store.(interface {
		GetFileByIDContext(context.Context, string) (*store.File, error)
	}); ok {
		f, err = contextStore.GetFileByIDContext(ctx, id)
	} else {
		f, err = srv.store.GetFileByID(id)
	}
	if err != nil {
		return nil, nil, err
	}
	if f == nil || f.Purpose != store.FilePurposeBusinessConfig || f.SetupOnly ||
		(f.Platform != "" && f.Platform != platform) || f.FileID != id {
		return nil, nil, errConfigArtifactHidden
	}
	allowed, err := srv.fileAllowed(ctx, p, f)
	if err != nil {
		return nil, nil, err
	}
	if !allowed || !configArtifactCovers(f, labels) {
		return nil, nil, errConfigArtifactHidden
	}
	reader, err := srv.configArtifactReader(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	allowed, err = srv.fileAllowed(ctx, reader, f)
	if err != nil {
		return nil, nil, err
	}
	if !allowed {
		return nil, nil, errConfigArtifactHidden
	}
	data, err := readConfigArtifact(f, targetPath)
	return f, data, err
}

var errConfigArtifactHidden = errors.New("configuration artifact unavailable in scope")

func configArtifactCovers(f *store.File, labels map[string]string) bool {
	switch f.CatalogMode() {
	case store.FileRestricted:
		return f.ScopeKey != "" && f.ScopeValue != "" && labels[f.ScopeKey] == f.ScopeValue
	case store.FileGlobalShared, store.FileLegacyGlobal:
		return true
	default:
		return false
	}
}

func readConfigArtifact(f *store.File, targetPath string) ([]byte, error) {
	if f.FileSize > TerminalConfigMaxContent {
		return nil, errConfigSize
	}
	ext := configArtifactExtension(targetPath)
	sourceExt := configArtifactExtension(f.FileName)
	if ext == "" || sourceExt == "" || !equivalentConfigExtension(ext, sourceExt) || !validTerminalFileUUID(f.FileID) {
		return nil, errConfigFormat
	}
	relative := f.FileID + sourceExt
	if f.StorageMode == store.FileStorageConfigPrivate {
		relative = filepath.Join(configArtifactDirectory, relative)
	}
	var err error
	published, err := filepath.Abs(f.StoragePath)
	if err != nil {
		return nil, errConfigArtifactHidden
	}
	rootPath, err := FileStorageDir()
	if err != nil {
		return nil, errConfigArtifactHidden
	}
	rootPath, err = filepath.Abs(rootPath)
	if err != nil || published != filepath.Join(rootPath, relative) {
		return nil, errConfigArtifactHidden
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, errConfigArtifactHidden
	}
	defer root.Close()
	if f.StorageMode == store.FileStorageConfigPrivate {
		dir, err := root.Lstat(configArtifactDirectory)
		if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
			return nil, errConfigArtifactHidden
		}
	}
	st, err := root.Lstat(relative)
	if err != nil || !st.Mode().IsRegular() ||
		f.StorageMode == store.FileStorageConfigPrivate && st.Mode().Perm()&0077 != 0 {
		return nil, errConfigArtifactHidden
	}
	if st.Size() > TerminalConfigMaxContent {
		return nil, errConfigSize
	}
	file, err := root.Open(relative)
	if err != nil {
		return nil, errConfigArtifactHidden
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(st, opened) {
		return nil, errConfigArtifactHidden
	}
	data, err := io.ReadAll(io.LimitReader(file, TerminalConfigMaxContent+1))
	if err != nil {
		return nil, errConfigArtifactHidden
	}
	if err = validateConfigArtifact(targetPath, data); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != f.FileSize || hex.EncodeToString(digest[:]) != f.SHA256 {
		return nil, errConfigDigest
	}
	return data, nil
}

func equivalentConfigExtension(a, b string) bool {
	return a == b || (a == ".yaml" || a == ".yml") && (b == ".yaml" || b == ".yml")
}

func (srv *Server) saveInlineConfig(ctx context.Context, actor *store.User, p principal,
	platform, targetPath string, data []byte, targets []map[string]string) (*store.File, error) {
	if err := validateConfigArtifact(targetPath, data); err != nil {
		return nil, err
	}
	if actor == nil || len(targets) == 0 {
		return nil, errConfigArtifactHidden
	}
	reader, err := srv.configArtifactReader(ctx, p)
	if err != nil {
		return nil, err
	}
	scope := intersectFileCatalogScopes(fileCatalogScope(p), fileCatalogScope(reader))
	f := &store.File{FileType: "system", OwnerUserID: actor.ID, CreatedBy: actor.Username}
	f.Purpose, f.Platform = store.FilePurposeBusinessConfig, platform
	f.ScopeMode = store.FileLegacyGlobal
	if !scope.Global {
		f.ScopeMode = store.FileRestricted
		for _, grant := range scope.Grants {
			candidate := targets[0][grant.Key]
			if candidate == "" || grant.Value != "" && grant.Value != candidate {
				continue
			}
			f.ScopeKey, f.ScopeValue = grant.Key, candidate
			for _, labels := range targets {
				if !configArtifactCovers(f, labels) {
					f.ScopeKey, f.ScopeValue = "", ""
					break
				}
			}
			if f.ScopeKey != "" {
				valid, err := srv.filePartitionValid(ctx, f.ScopeKey, f.ScopeValue)
				if err != nil {
					return nil, err
				}
				if valid {
					break
				}
				f.ScopeKey, f.ScopeValue = "", ""
			}
		}
		if f.ScopeKey == "" {
			return nil, errConfigArtifactHidden
		}
	}
	return f, srv.persistConfigArtifact(ctx, f, "configuration"+configArtifactExtension(targetPath), data, nil)
}

func (srv *Server) persistConfigArtifact(ctx context.Context, f *store.File, filename string, data, expected []byte) error {
	if err := validateConfigArtifact(filename, data); err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if expected != nil && !bytes.Equal(digest[:], expected) {
		return errConfigDigest
	}
	f.FileID, f.FileName = uuid.NewString(), filename
	f.SHA256, f.FileSize = hex.EncodeToString(digest[:]), int64(len(data))
	f.StorageMode, f.UploadMode = store.FileStorageConfigPrivate, "http"
	relative := filepath.Join(configArtifactDirectory, f.FileID+configArtifactExtension(filename))
	rootPath, err := FileStorageDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(rootPath, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = root.Mkdir(configArtifactDirectory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := root.Lstat(configArtifactDirectory)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return errConfigArtifactHidden
	}
	file, err := root.OpenFile(relative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	err = errors.Join(writeErr, file.Sync(), file.Close(), ctx.Err())
	if err != nil {
		_ = root.Remove(relative)
		return err
	}
	f.StoragePath = filepath.Join(rootPath, relative)
	if err := srv.store.CreateFile(f); err != nil {
		_ = root.Remove(relative)
		return err
	}
	return nil
}
