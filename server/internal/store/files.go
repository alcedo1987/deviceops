package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const fileColumns = `id, file_id, file_name, file_size, file_type, sha256, COALESCE(md5, ''),
	storage_path, storage_mode, upload_mode, COALESCE(http_url, ''), COALESCE(internal_url, ''),
	COALESCE(torrent_path, ''), COALESCE(info_hash, ''), expires_at, COALESCE(created_by, ''),
	created_at, updated_at, scope_mode, scope_key, scope_value, COALESCE(owner_user_id, ''),
	COALESCE(purpose, ''), COALESCE(platform, ''), target_models, COALESCE(artifact_version, ''), setup_only`

// Keep these fallback expressions aligned with File.EffectiveMetadata.
const filePurposeSQL = `COALESCE(f.purpose, CASE f.file_type
	WHEN 'apk' THEN '` + FilePurposeBusinessApp + `'
	WHEN 'windows_app' THEN '` + FilePurposeBusinessApp + `'
	WHEN 'system' THEN '` + FilePurposeInstallerBundle + `'
END)`
const filePlatformSQL = `COALESCE(f.platform, CASE f.file_type WHEN 'apk' THEN 'android' WHEN 'windows_app' THEN 'windows' END)`

const catalogPartitionSQL = `k.key = f.scope_key AND k.kind = 'dimension'
	AND (NOT k.controlled OR EXISTS (
		SELECT FROM fleet.label_values v WHERE v.key = k.key AND v.value = f.scope_value
	))`

// CreateFile persists the file and its immutable ownership metadata together.
func (s *PGStore) CreateFile(f *File) error {
	if f.Purpose == FilePurposeOTAFirmware {
		return ErrFileMetadataForbidden
	}
	return insertCatalogFile(context.Background(), s.db, f)
}

type fileInserter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertCatalogFile(ctx context.Context, db fileInserter, f *File) error {
	if err := f.validateCatalogFields(); err != nil {
		return err
	}
	metadata, err := NormalizeFileMetadataForType(f.FileMetadata, f.FileType)
	if err != nil {
		return err
	}
	if err := validateSetupFile(f, metadata); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO delivery.files (file_id, file_name, file_size, file_type, sha256, md5,
			storage_path, storage_mode, upload_mode, http_url, internal_url, expires_at,
			created_by, scope_mode, scope_key, scope_value, owner_user_id,
			purpose, platform, target_models, artifact_version, setup_only)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, NULLIF($17, ''),
			$18, $19, $20, $21, $22)
	`, f.FileID, f.FileName, f.FileSize, f.FileType, f.SHA256, f.MD5,
		f.StoragePath, f.StorageMode, f.UploadMode, f.HTTPURL, f.InternalURL, f.ExpiresAt,
		f.CreatedBy, f.CatalogMode(), f.ScopeKey, f.ScopeValue, f.OwnerUserID,
		nullableString(metadata.Purpose), nullableString(metadata.Platform), pq.Array(metadata.TargetModels),
		nullableString(metadata.ArtifactVersion), f.SetupOnly)
	return err
}

var ErrSetupUploadCommitUnknown = errors.New("setup upload commit result unknown")

// CreateSetupFile checks the upload against current authority and an exact
// organization path immediately before publishing the already buffered bytes.
func (s *PGStore) CreateSetupFile(ctx context.Context, actorID string, target EnrollmentOrganization, f *File) error {
	if !f.SetupOnly || setupCredentialFromContext(ctx) == "" || len(target.Path) == 0 ||
		OrganizationNodeID(target.ProjectID, target.Path) != target.NodeID {
		return ErrSetupForbidden
	}
	tx, _, err := beginSetup(ctx, s, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	actor, scope, err := setupActor(ctx, tx, actorID, "setup.kit.upload")
	if err != nil {
		return err
	}
	current, _, err := setupOrganization(ctx, tx, target.NodeID, scope, true)
	if err != nil {
		return err
	}
	if current.ProjectID != target.ProjectID || !slices.Equal(current.Path, target.Path) {
		return ErrSetupUnavailable
	}
	partitions := FileCatalogScopeForRBAC(RBACNodeProjection{Global: scope.Global, Nodes: scope.Nodes})
	switch f.CatalogMode() {
	case FileGlobalShared:
		if !scope.Global {
			return ErrSetupForbidden
		}
	case FileRestricted:
		if !partitions.AllowsPartition(f.ScopeKey, f.ScopeValue) ||
			enrollmentLabelMap(current.Path)[f.ScopeKey] != f.ScopeValue {
			return ErrSetupForbidden
		}
	default:
		return ErrSetupForbidden
	}
	f.CreatedBy, f.OwnerUserID = actor.Username, actor.ID
	if err := insertCatalogFile(ctx, tx, f); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrSetupUploadCommitUnknown, err)
	}
	return nil
}

func scanFile(row interface{ Scan(...any) error }) (*File, error) {
	var f File
	err := row.Scan(&f.ID, &f.FileID, &f.FileName, &f.FileSize, &f.FileType,
		&f.SHA256, &f.MD5, &f.StoragePath, &f.StorageMode, &f.UploadMode,
		&f.HTTPURL, &f.InternalURL, &f.TorrentPath, &f.InfoHash, &f.ExpiresAt,
		&f.CreatedBy, &f.CreatedAt, &f.UpdatedAt, &f.ScopeMode, &f.ScopeKey, &f.ScopeValue, &f.OwnerUserID,
		&f.Purpose, &f.Platform, pq.Array(&f.TargetModels), &f.ArtifactVersion, &f.SetupOnly)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// GetFileByID also serves exact device distribution. Management handlers
// separately apply the catalog ACL to the result.
func (s *PGStore) GetFileByID(fileID string) (*File, error) {
	return s.GetFileByIDContext(context.Background(), fileID)
}

func (s *PGStore) GetFileByIDContext(ctx context.Context, fileID string) (*File, error) {
	return scanFile(s.db.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id = $1`, fileID))
}

func (s *PGStore) ListFiles(fileType string, page, pageSize int) ([]*File, int, error) {
	return s.ListFilesForScope(context.Background(), FileCatalogScope{Global: true}, fileType, page, pageSize)
}

func filePage(page, size int) (limit int, offset int64) {
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if int64(page-1) > math.MaxInt64/int64(size) {
		return size, math.MaxInt64
	}
	return size, int64(page-1) * int64(size)
}

func (s *PGStore) ListFilesForScope(ctx context.Context, scope FileCatalogScope, fileType string, page, size int) ([]*File, int, error) {
	return s.ListFilteredFilesForScope(ctx, scope, FileCatalogQuery{FileType: fileType}, page, size)
}

// ListFilteredFilesForScope obtains count and page from one ACL-filtered snapshot.
func (s *PGStore) ListFilteredFilesForScope(ctx context.Context, scope FileCatalogScope, filter FileCatalogQuery, page, size int) ([]*File, int, error) {
	keys, values := make([]string, 0, len(scope.Grants)), make([]string, 0, len(scope.Grants))
	for _, grant := range scope.Grants {
		keys, values = append(keys, grant.Key), append(values, grant.Value)
	}
	args := []any{filter.FileType, scope.Global, pq.Array(keys), pq.Array(values), filter.Purpose, filter.Platform,
		filter.TargetModel, filter.Query, filter.ScopeMode, filter.ScopeKey, filter.ScopeValue, scope.Nodes}
	const predicate = ` FROM delivery.files f WHERE (
		$2::boolean OR ((cardinality($3::text[]) > 0 OR $12::boolean) AND (
			f.scope_mode = 'global_shared'
			OR (f.scope_mode = 'restricted' AND EXISTS (
				SELECT FROM unnest($3::text[], $4::text[]) AS g(key, value)
				JOIN fleet.label_keys k ON k.key = g.key
				WHERE ` + catalogPartitionSQL + ` AND (g.value = '' OR g.value = f.scope_value)
			))
		))
	) AND ($1 = '' OR f.file_type = $1)
	AND ($5 = '' OR ` + filePurposeSQL + ` = $5)
	AND ($6 = '' OR ` + filePlatformSQL + ` = $6)
	AND ($7 = '' OR $7 = ANY(f.target_models))
	AND ($8 = '' OR strpos(lower(f.file_name), lower($8)) > 0 OR strpos(f.file_id::text, lower($8)) > 0)
	AND ($9 = '' OR f.scope_mode = $9)
	AND ($10 = '' OR f.scope_key = $10)
	AND ($11 = '' OR f.scope_value = $11)`
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+predicate, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := filePage(page, size)
	if offset >= int64(total) {
		return nil, total, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+fileColumns+predicate+`
		ORDER BY created_at DESC, id DESC LIMIT $13 OFFSET $14`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var files []*File
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, 0, err
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return files, total, tx.Commit()
}

func (s *PGStore) UpdateFileMetadata(ctx context.Context, scope FileCatalogScope, fileID string, patch FileMetadataPatch) (*File, error) {
	id, err := uuid.Parse(fileID)
	if err != nil {
		return nil, sql.ErrNoRows
	}
	fileID = id.String()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Release creation takes a share lock on this same row before its insert.
	file, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id = $1 FOR UPDATE`, fileID))
	if err != nil {
		return nil, err
	}
	if !scope.Allows(*file) {
		return nil, sql.ErrNoRows
	}
	if file.SetupOnly {
		return nil, ErrFileMetadataForbidden
	}
	switch file.CatalogMode() {
	case FileRestricted:
		var valid bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT FROM delivery.files f, fleet.label_keys k WHERE f.file_id = $1 AND `+catalogPartitionSQL+`
		)`, fileID).Scan(&valid)
		if err != nil {
			return nil, err
		}
		if !valid {
			if scope.Global {
				return nil, ErrFileMetadataForbidden
			}
			return nil, sql.ErrNoRows
		}
	case FileGlobalShared:
		if !scope.Global {
			return nil, ErrFileMetadataForbidden
		}
	}
	metadata, err := patch.apply(file.FileMetadata, file.FileType)
	if err != nil {
		return nil, err
	}
	file.FileMetadata = metadata
	effective, _ := file.EffectiveMetadata()
	var breaksBinding bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT FROM delivery.release_tasks WHERE file_id = $1
		AND (NOT $2::boolean OR (upgrade_kind IS NOT NULL AND upgrade_kind <> $3))
	)`, fileID, ValidateReleaseFileBinding(file, "") == nil, effective.Purpose).Scan(&breaksBinding); err != nil {
		return nil, err
	}
	if breaksBinding {
		return nil, ErrFileMetadataInUse
	}
	updated, err := scanFile(tx.QueryRowContext(ctx, `UPDATE delivery.files SET purpose = $2, platform = $3,
		target_models = $4, artifact_version = $5, updated_at = NOW() WHERE file_id = $1 RETURNING `+fileColumns,
		fileID, nullableString(metadata.Purpose), nullableString(metadata.Platform), pq.Array(metadata.TargetModels),
		nullableString(metadata.ArtifactVersion)))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

const fileTorrentEligibleSQL = `NOT setup_only AND COALESCE(purpose,'') NOT IN ('` + FilePurposeBusinessConfig +
	`','` + FilePurposeOTAFirmware + `') AND storage_mode <> '` + FileStorageConfigPrivate + `'`

// UpdateFileTorrent - 缓存文件对应的 torrent 元数据
func (s *PGStore) UpdateFileTorrent(fileID, torrentPath, infoHash string) error {
	_, err := s.db.Exec(`
		UPDATE delivery.files SET torrent_path = $2, info_hash = $3, updated_at = NOW()
		WHERE file_id = $1 AND `+fileTorrentEligibleSQL, fileID, torrentPath, infoHash)
	return err
}

// TorrentInfoHashExists:该 info_hash 是否对应我方打过种的文件(tracker 白名单,ADR-20260613-01 D4)。
func (s *PGStore) TorrentInfoHashExists(ctx context.Context, infoHash string) (bool, error) {
	if infoHash == "" {
		return false, nil
	}
	var exists bool
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM delivery.files WHERE info_hash = $1 AND `+fileTorrentEligibleSQL+`)`, infoHash).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists, nil
}
