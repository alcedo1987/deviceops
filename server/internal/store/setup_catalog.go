package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func setupOrganization(ctx context.Context, tx *sql.Tx, id string, scope OrganizationScope, lock bool) (EnrollmentOrganization, Project, error) {
	if !IsOrganizationNodeID(id) {
		return EnrollmentOrganization{}, Project{}, ErrSetupUnavailable
	}
	target := EnrollmentOrganization{NodeID: id}
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT project_id,path FROM fleet.project_organization_paths
		WHERE node_id=$1 ORDER BY project_id LIMIT 1`, id).Scan(&target.ProjectID, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return target, Project{}, ErrSetupUnavailable
	}
	if err != nil {
		return target, Project{}, err
	}
	if json.Unmarshal(raw, &target.Path) != nil || len(target.Path) == 0 ||
		OrganizationNodeID(target.ProjectID, target.Path) != id || !scope.AllowsPath(target.ProjectID, target.Path) {
		return target, Project{}, ErrSetupUnavailable
	}
	if lock {
		project, err := lockOrganizationPath(ctx, tx, target.ProjectID, target.Path)
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrInvalidOrganizationPath) || errors.Is(err, ErrControlledLabelValue) {
			return target, Project{}, ErrSetupUnavailable
		}
		if err != nil {
			return target, Project{}, err
		}
		var exact bool
		err = tx.QueryRowContext(ctx, `SELECT true FROM fleet.project_organization_paths
			WHERE project_id=$1 AND node_id=$2 AND path=$3::jsonb FOR SHARE`, target.ProjectID, id, string(raw)).Scan(&exact)
		if errors.Is(err, sql.ErrNoRows) {
			err = ErrSetupUnavailable
		}
		return target, project, err
	}
	projects, err := readOrganizationProjects(ctx, tx)
	if err != nil {
		return target, Project{}, err
	}
	dictionary, err := readOrganizationDimensions(ctx, tx)
	if err != nil {
		return target, Project{}, err
	}
	project, ok := projects[target.ProjectID]
	if !ok || validateOrganizationPathShape(project, target.Path) != nil || !organizationPathAllowed(dictionary, target.Path) {
		return target, Project{}, ErrSetupUnavailable
	}
	return target, project, nil
}

const setupArtifactColumns = `file_id::text,file_name,platform,sha256,artifact_version,storage_path,file_size,updated_at,
	scope_mode,scope_key,scope_value`
const setupArtifactWhere = `setup_only AND purpose='installer_bundle' AND storage_mode='local'
	AND platform IN ('windows','linux','macos','android')
	AND expires_at IS NULL AND file_size BETWEEN 1 AND 104857600 AND artifact_version<>''
	AND scope_mode IN ('global_shared','restricted')`

type storedSetupArtifact struct {
	SetupArtifact
	scopeMode, scopeKey, scopeValue string
}

func scanSetupArtifact(row rowScanner) (storedSetupArtifact, error) {
	var f storedSetupArtifact
	err := row.Scan(&f.FileID, &f.Name, &f.Platform, &f.SHA256, &f.ArtifactVersion, &f.StoragePath,
		&f.Size, &f.UpdatedAt, &f.scopeMode, &f.scopeKey, &f.scopeValue)
	return f, err
}
func (f storedSetupArtifact) allowed(scope OrganizationScope, target EnrollmentOrganization) bool {
	if !setupHex(f.SHA256, 64) || f.StoragePath == "" {
		return false
	}
	switch f.scopeMode {
	case FileGlobalShared:
		return scope.Global || len(scope.Nodes) > 0
	case FileRestricted:
		return FileCatalogScopeForRBAC(RBACNodeProjection{Global: scope.Global, Nodes: scope.Nodes}).AllowsPartition(f.scopeKey, f.scopeValue) &&
			enrollmentLabelMap(target.Path)[f.scopeKey] == f.scopeValue
	}
	return false
}
func setupArtifactByID(ctx context.Context, tx *sql.Tx, id string, lock bool) (storedSetupArtifact, error) {
	query := "SELECT " + setupArtifactColumns + " FROM delivery.files WHERE file_id=$1 AND " + setupArtifactWhere
	if lock {
		query += " FOR SHARE"
	}
	f, err := scanSetupArtifact(tx.QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	return f, err
}
func setupKits(ctx context.Context, tx *sql.Tx, target EnrollmentOrganization, scope OrganizationScope, latest bool) ([]SetupArtifact, error) {
	pathKeys := make([]string, 0, len(target.Path))
	pathValues := make([]string, 0, len(target.Path))
	for _, entry := range target.Path {
		pathKeys = append(pathKeys, entry.Key)
		pathValues = append(pathValues, entry.Value)
	}
	keys, values := setupScopeGrants(scope)
	query := "SELECT " + setupArtifactColumns + " FROM delivery.files WHERE " + setupArtifactWhere + `
		AND (scope_mode='global_shared' OR (
			EXISTS(SELECT FROM unnest($1::text[],$2::text[]) p(k,v) WHERE p.k=scope_key AND p.v=scope_value)
			AND ($3 OR EXISTS(SELECT FROM unnest($4::text[],$5::text[]) g(k,v)
				WHERE g.k=scope_key AND (g.v='' OR g.v=scope_value)))))
		ORDER BY created_at DESC,file_id LIMIT 200`
	if latest {
		// The first scanned row for each platform is latest according to the
		// same ordering. Do not let many artifacts on one platform hide others.
		query = `SELECT DISTINCT ON(platform) ` + setupArtifactColumns + " FROM delivery.files WHERE " + setupArtifactWhere + `
		AND (scope_mode='global_shared' OR (
			EXISTS(SELECT FROM unnest($1::text[],$2::text[]) p(k,v) WHERE p.k=scope_key AND p.v=scope_value)
			AND ($3 OR EXISTS(SELECT FROM unnest($4::text[],$5::text[]) g(k,v)
				WHERE g.k=scope_key AND (g.v='' OR g.v=scope_value)))))
		ORDER BY platform, created_at DESC,file_id`
	}
	rows, err := tx.QueryContext(ctx, query, pq.Array(pathKeys), pq.Array(pathValues), scope.Global, pq.Array(keys), pq.Array(values))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SetupArtifact, 0)
	for rows.Next() {
		kit, err := scanSetupArtifact(rows)
		if err != nil {
			return nil, err
		}
		if kit.allowed(scope, target) {
			out = append(out, kit.SetupArtifact)
		}
	}
	return out, rows.Err()
}

func (s *SetupStore) ListKits(ctx context.Context, actorID, orgNodeID string) ([]SetupArtifact, error) {
	tx, _, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.read")
	if err != nil {
		return nil, err
	}
	target, _, err := setupOrganization(ctx, tx, orgNodeID, scope, false)
	if err != nil {
		return nil, err
	}
	kits, err := setupKits(ctx, tx, target, scope, false)
	if err != nil {
		return nil, err
	}
	return kits, tx.Commit()
}

func (s *SetupStore) Issue(ctx context.Context, actorID string, in SetupIssue) (SetupCode, error) {
	if in.TTLMinutes == 0 {
		in.TTLMinutes = 15
	}
	if in.ApprovalMode == "" {
		in.ApprovalMode = "manual"
	}
	if !IsOrganizationNodeID(in.OrgNodeID) || in.TTLMinutes < 1 || in.TTLMinutes > 60 || in.MaxUses < 1 || in.MaxUses > 100 ||
		(in.KitMode != "auto" && in.KitMode != "single") || (in.ApprovalMode != "auto" && in.ApprovalMode != "manual") ||
		(in.KitMode == "single" && !setupUUID(in.FileID)) || (in.KitMode == "auto" && in.FileID != "") {
		return SetupCode{}, ErrSetupInvalid
	}
	tx, now, err := beginSetup(ctx, s.pg, true)
	if err != nil {
		return SetupCode{}, err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.issue")
	if err != nil {
		return SetupCode{}, err
	}
	if !setupApprovalAllowed(scope, in.ApprovalMode) {
		return SetupCode{}, ErrSetupForbidden
	}
	target, _, err := setupOrganization(ctx, tx, in.OrgNodeID, scope, true)
	if err != nil {
		return SetupCode{}, err
	}
	var kits []SetupArtifact
	if in.KitMode == "single" {
		kit, err := setupArtifactByID(ctx, tx, in.FileID, true)
		if err != nil {
			return SetupCode{}, err
		}
		if !kit.allowed(scope, target) {
			return SetupCode{}, ErrSetupUnavailable
		}
		kits = []SetupArtifact{kit.SetupArtifact}
	} else {
		kits, err = setupKits(ctx, tx, target, scope, true)
		if err != nil {
			return SetupCode{}, err
		}
		if len(kits) == 0 {
			return SetupCode{}, ErrSetupUnavailable
		}
		for i, kit := range kits {
			current, err := setupArtifactByID(ctx, tx, kit.FileID, true)
			if err != nil {
				return SetupCode{}, err
			}
			if !current.allowed(scope, target) || !sameSetupKit(kit, current.SetupArtifact) {
				return SetupCode{}, ErrSetupUnavailable
			}
			kits[i] = current.SetupArtifact
		}
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return SetupCode{}, err
	}
	raw, _ := json.Marshal(target.Path)
	out := SetupCode{CodeID: id.String(), OrgNodeID: target.NodeID, ProjectID: target.ProjectID, OrgPath: target.Path,
		KitMode: in.KitMode, ApprovalMode: in.ApprovalMode, MaxUses: in.MaxUses, Version: 1, IssuedAt: now,
		ExpiresAt: now.Add(time.Duration(in.TTLMinutes) * time.Minute), Kits: kits}
	for range 12 {
		code, err := randomSetupCode()
		if err != nil {
			return SetupCode{}, err
		}
		var prior [][]byte
		for _, pepper := range s.peppers {
			prior = append(prior, setupMAC(pepper, "code", code))
		}
		var exists bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM fleet.setup_codes WHERE code_digest=ANY($1::bytea[]))`,
			pq.ByteaArray(prior)).Scan(&exists); err != nil {
			return SetupCode{}, err
		}
		if exists {
			continue
		}
		row, err := tx.ExecContext(ctx, `INSERT INTO fleet.setup_codes(code_id,pepper_key_id,code_digest,issuer_id,project_id,
			org_node_id,org_path,kit_mode,approval_mode,max_uses,issued_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12)
			ON CONFLICT(code_digest) DO NOTHING`, out.CodeID, s.pepperID, setupMAC(s.peppers[s.pepperID], "code", code), actorID,
			target.ProjectID, target.NodeID, string(raw), in.KitMode, in.ApprovalMode, in.MaxUses, now, out.ExpiresAt)
		if err != nil {
			return SetupCode{}, err
		}
		n, err := row.RowsAffected()
		if err != nil {
			return SetupCode{}, err
		}
		if n == 0 {
			continue
		}
		out.Code = code[:3] + "-" + code[3:]
		break
	}
	if out.Code == "" {
		return SetupCode{}, ErrSetupUnavailable
	}
	for _, kit := range kits {
		if _, err = tx.ExecContext(ctx, `INSERT INTO fleet.setup_code_kits(code_id,platform,file_id,file_sha256,file_size,artifact_version,file_updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7)`, out.CodeID, kit.Platform, kit.FileID, kit.SHA256, kit.Size, kit.ArtifactVersion, kit.UpdatedAt); err != nil {
			return SetupCode{}, err
		}
	}
	if err = setupAudit(ctx, tx, out.CodeID, "", actorID, "issued", in.ApprovalMode, "", "", 0, now); err != nil {
		return SetupCode{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupCode{}, err
	}
	return out, nil
}

func sameSetupKit(a, b SetupArtifact) bool {
	return a.FileID == b.FileID && a.Platform == b.Platform && hmac.Equal([]byte(a.SHA256), []byte(b.SHA256)) &&
		a.Size == b.Size && a.ArtifactVersion == b.ArtifactVersion && a.UpdatedAt.Equal(b.UpdatedAt)
}

func setupIssuer(ctx context.Context, tx *sql.Tx, code storedSetupCode) (User, OrganizationScope, error) {
	// The current request may carry a different human's cookie. Rechecking the
	// signed code's issuer is independent of that credential.
	actor, scope, err := readDomainRBACActor(ctx, tx, code.issuer, "setup.issue", false)
	if errors.Is(err, ErrEnrollmentForbidden) {
		return User{}, OrganizationScope{}, ErrSetupUnavailable
	}
	if err != nil {
		return User{}, OrganizationScope{}, err
	}
	if !setupApprovalAllowed(scope, code.ApprovalMode) || !scope.AllowsPath(code.ProjectID, code.OrgPath) {
		return User{}, OrganizationScope{}, ErrSetupUnavailable
	}
	return actor, scope, nil
}

func setupBoundKit(ctx context.Context, tx *sql.Tx, code storedSetupCode,
	platform string, scope OrganizationScope, target EnrollmentOrganization) (storedSetupArtifact, error) {
	var frozen SetupArtifact
	frozen.Platform = platform
	err := tx.QueryRowContext(ctx, `SELECT file_id::text,file_sha256,file_size,artifact_version,file_updated_at FROM fleet.setup_code_kits
		WHERE code_id=$1 AND platform=$2`, code.CodeID, platform).Scan(&frozen.FileID, &frozen.SHA256, &frozen.Size, &frozen.ArtifactVersion, &frozen.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	if err != nil {
		return storedSetupArtifact{}, err
	}
	current, err := setupArtifactByID(ctx, tx, frozen.FileID, true)
	if err != nil {
		return storedSetupArtifact{}, err
	}
	if !sameSetupKit(frozen, current.SetupArtifact) || !current.allowed(scope, target) {
		return storedSetupArtifact{}, ErrSetupUnavailable
	}
	return current, nil
}

func setupRevalidateKit(ctx context.Context, tx *sql.Tx, code storedSetupCode, platform string,
	issuerScope OrganizationScope) (storedSetupArtifact, error) {
	target, _, err := setupOrganization(ctx, tx, code.OrgNodeID, issuerScope, true)
	if err != nil {
		return storedSetupArtifact{}, err
	}
	if target.ProjectID != code.ProjectID {
		return storedSetupArtifact{}, ErrSetupUnavailable
	}
	return setupBoundKit(ctx, tx, code, platform, issuerScope, target)
}

func (s *SetupStore) ListCodes(ctx context.Context, actorID string) ([]SetupCode, error) {
	tx, _, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	_, scope, err := setupActor(ctx, tx, actorID, "setup.read")
	if err != nil {
		return nil, err
	}
	keys, values := setupScopeGrants(scope)
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+setupCodeColumns+` FROM fleet.setup_codes c
		WHERE ($1 OR `+rbacPathPredicate("c.project_id", "c.org_path", 2)+`)
		ORDER BY issued_at DESC,code_id LIMIT 200`, scope.Global, nodes)
	if err != nil {
		return nil, err
	}
	out := make([]SetupCode, 0)
	for rows.Next() {
		code, err := readSetupCode(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, code.SetupCode)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range out {
		code := &out[i]
		code.Kits = []SetupArtifact{}
		items, err := tx.QueryContext(ctx, `SELECT k.file_id::text,f.file_name,k.platform,k.file_sha256,k.file_size,k.artifact_version,k.file_updated_at
			FROM fleet.setup_code_kits k JOIN delivery.files f ON f.file_id=k.file_id WHERE k.code_id=$1
			AND (f.scope_mode='global_shared' OR ($2 OR EXISTS(SELECT FROM unnest($3::text[],$4::text[]) g(k,v)
			WHERE g.k=f.scope_key AND (g.v='' OR g.v=f.scope_value)))) ORDER BY k.platform`,
			code.CodeID, scope.Global, pq.Array(keys), pq.Array(values))
		if err != nil {
			return nil, err
		}
		for items.Next() {
			var k SetupArtifact
			if err = items.Scan(&k.FileID, &k.Name, &k.Platform, &k.SHA256, &k.Size, &k.ArtifactVersion, &k.UpdatedAt); err != nil {
				items.Close()
				return nil, err
			}
			code.Kits = append(code.Kits, k)
		}
		err = items.Err()
		items.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

func setupScopeGrants(scope OrganizationScope) (keys, values []string) {
	keys, values = []string{}, []string{}
	partitions := FileCatalogScopeForRBAC(RBACNodeProjection{Global: scope.Global, Nodes: scope.Nodes})
	for _, grant := range partitions.Grants {
		keys = append(keys, grant.Key)
		values = append(values, grant.Value)
	}
	return keys, values
}
