package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func isFileCatalogManagement(r *http.Request) bool {
	path := r.URL.Path
	return path == "/api/v1/files" ||
		(strings.HasPrefix(path, "/api/v1/files/") && !isDeviceFileException(r.Method, path)) ||
		(path == "/api/v1/releases" && r.Method == http.MethodPost)
}

func fileCatalogScope(p principal) store.FileCatalogScope {
	if p.explicit != nil {
		return store.FileCatalogScopeForRBAC(p.explicit.scope)
	}
	return store.FileCatalogScope{Global: p.global, Grants: p.labelGrants}
}

func intersectFileCatalogScopes(left, right store.FileCatalogScope) store.FileCatalogScope {
	if left.Global {
		return right
	}
	if right.Global {
		return left
	}
	// Shared files are visible to scoped readers. A restricted partition
	// must be authorized by both actions.
	scope := store.FileCatalogScope{
		Nodes: (left.Nodes || len(left.Grants) != 0) && (right.Nodes || len(right.Grants) != 0),
	}
	for _, a := range left.Grants {
		for _, b := range right.Grants {
			if a.Key != b.Key || a.Value != "" && b.Value != "" && a.Value != b.Value {
				continue
			}
			grant := a
			if a.Value == "" {
				grant = b
			}
			scope.Grants = append(scope.Grants, grant)
		}
	}
	return scope
}

func requireFileReader(w http.ResponseWriter, p principal) bool {
	w.Header().Set("Cache-Control", "no-store")
	if p.human && !p.share && p.hasScope() && (p.explicit != nil || validRoles[p.role]) {
		return true
	}
	writeError(w, http.StatusForbidden, "FORBIDDEN", "文件目录需要有范围授权的人工账号")
	return false
}

func (srv *Server) filePartitionValid(ctx context.Context, key, value string) (bool, error) {
	label, err := srv.store.GetLabelKey(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return label != nil && label.Kind == store.LabelKindDimension &&
		(!label.Controlled || slices.Contains(label.Values, value)), nil
}

func (srv *Server) fileAllowed(ctx context.Context, p principal, f *store.File) (bool, error) {
	if !p.human || p.share || f == nil || !fileCatalogScope(p).Allows(*f) {
		return false, nil
	}
	if f.CatalogMode() == store.FileRestricted && !p.global {
		return srv.filePartitionValid(ctx, f.ScopeKey, f.ScopeValue)
	}
	return true, nil
}

func fileNotFound(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "FILE_NOT_FOUND", "文件不存在")
}

func (srv *Server) uploadFileScope(w http.ResponseWriter, r *http.Request, p principal, f *store.File) bool {
	fields := r.MultipartForm.Value
	for _, name := range []string{"scope_mode", "scope_key", "scope_value", "file_type"} {
		if len(fields[name]) > 1 {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_SCOPE", "表单字段不能重复")
			return false
		}
	}
	mode, key, value := r.PostFormValue("scope_mode"), r.PostFormValue("scope_key"), r.PostFormValue("scope_value")
	if mode == "" && p.global {
		mode = store.FileLegacyGlobal
	}
	switch mode {
	case store.FileRestricted:
		if key == "" || value == "" || len(key) > 64 || len(value) > 128 ||
			key != strings.TrimSpace(key) || value != strings.TrimSpace(value) ||
			strings.ContainsFunc(key, unicode.IsControl) || strings.ContainsFunc(value, unicode.IsControl) {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_SCOPE", "需提供有效的分区键和值")
			return false
		}
		if !fileCatalogScope(p).AllowsPartition(key, value) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "未获该文件分区授权")
			return false
		}
		valid, err := srv.filePartitionValid(r.Context(), key, value)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件分区暂不可验证")
			return false
		}
		if !valid {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_SCOPE", "文件分区无效")
			return false
		}
	case "", store.FileLegacyGlobal, store.FileGlobalShared:
		if !p.global {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "受限账号须显式选择获授权的文件分区")
			return false
		}
		if key != "" || value != "" {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_SCOPE", "全局文件不能指定分区")
			return false
		}
	default:
		writeError(w, http.StatusBadRequest, "INVALID_FILE_SCOPE", "文件范围类型无效")
		return false
	}
	f.ScopeMode, f.ScopeKey, f.ScopeValue = mode, key, value
	return true
}
