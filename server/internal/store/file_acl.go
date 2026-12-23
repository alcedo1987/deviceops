package store

import (
	"context"
	"fmt"
	"strings"
)

const (
	FileLegacyGlobal = "legacy_global"
	FileGlobalShared = "global_shared"
	FileRestricted   = "restricted"
)

func (f File) CatalogMode() string {
	if f.ScopeMode == "" {
		return FileLegacyGlobal
	}
	return f.ScopeMode
}

func (f File) validateCatalogFields() error {
	hasPartition := f.ScopeKey != "" || f.ScopeValue != ""
	hasOwner := strings.TrimSpace(f.OwnerUserID) != ""
	switch f.CatalogMode() {
	case FileLegacyGlobal:
		if !hasPartition {
			return nil
		}
	case FileGlobalShared:
		if !hasPartition && hasOwner {
			return nil
		}
	case FileRestricted:
		if strings.TrimSpace(f.ScopeKey) != "" && strings.TrimSpace(f.ScopeValue) != "" && hasOwner {
			return nil
		}
	}
	return fmt.Errorf("invalid file catalog metadata")
}

// ScopedFileCatalog is the management catalog. The Store's exact file ID
// lookup remains available to the existing device distribution paths.
type ScopedFileCatalog interface {
	ListFilesForScope(context.Context, FileCatalogScope, string, int, int) ([]*File, int, error)
}

type FileCatalogQuery struct {
	FileType    string
	Purpose     string
	Platform    string
	TargetModel string
	Query       string
	ScopeMode   string
	ScopeKey    string
	ScopeValue  string
}

type FilteredFileCatalog interface {
	ListFilteredFilesForScope(context.Context, FileCatalogScope, FileCatalogQuery, int, int) ([]*File, int, error)
}

type FileCatalogScope struct {
	Global bool
	Nodes  bool
	Grants []UserLabelGrant
}

// FileCatalogScopeForRBAC projects the independent artifact partition ACL.
// Only a dimension/value fixed by an authorized path can prove a private
// partition. This projection is never used to authorize a device.
func FileCatalogScopeForRBAC(scope RBACNodeProjection) FileCatalogScope {
	out := FileCatalogScope{Global: scope.Global, Nodes: len(scope.Nodes) != 0}
	for _, node := range scope.Nodes {
		for i, key := range node.PathKeys {
			out.Grants = append(out.Grants, UserLabelGrant{Key: key, Value: node.PathValues[i]})
		}
	}
	return out
}

func (s FileCatalogScope) AllowsPartition(key, value string) bool {
	if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
		return false
	}
	if s.Global {
		return true
	}
	for _, g := range s.Grants {
		if g.Key == key && (g.Value == "" || g.Value == value) {
			return true
		}
	}
	return false
}

func (s FileCatalogScope) Allows(f File) bool {
	switch f.CatalogMode() {
	case FileLegacyGlobal:
		return s.Global
	case FileGlobalShared:
		return s.Global || s.Nodes || len(s.Grants) > 0
	case FileRestricted:
		return s.AllowsPartition(f.ScopeKey, f.ScopeValue)
	default:
		return false
	}
}
