package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/lib/pq"
)

const (
	jarvisReadTimeout            = 3 * time.Second
	jarvisMaxContextContributors = 32
)

type jarvisContextContributorsKey struct{}

// WithJarvisContextContributors opts the console into bounded internal evidence
// for aggregate context reuse. Neither the result DTO nor the model receives
// these contributor identifiers.
func WithJarvisContextContributors(ctx context.Context) context.Context {
	return context.WithValue(ctx, jarvisContextContributorsKey{}, true)
}

// JarvisQueryReader executes dataset plans through the dedicated reporting login.
type JarvisQueryReader struct {
	db *sql.DB
}

func OpenJarvisQueryReader(ctx context.Context, dsn string) (*JarvisQueryReader, error) {
	connector, err := pq.NewConnector(dsn)
	if err != nil {
		return nil, errors.New("invalid Jarvis reporting connection configuration")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(2 * time.Minute)
	ctx, cancel := context.WithTimeout(ctx, jarvisReadTimeout)
	defer cancel()
	var user, login, readOnly string
	err = db.QueryRowContext(ctx, "SELECT current_user, session_user, current_setting('default_transaction_read_only')").Scan(&user, &login, &readOnly)
	if err != nil || user != "deviceops_ro" || login != user || readOnly != "on" {
		db.Close()
		return nil, errors.New("Jarvis reporting requires a reachable deviceops_ro login with read-only transactions")
	}
	return &JarvisQueryReader{db: db}, nil
}

func (r *JarvisQueryReader) Close() error {
	return r.db.Close()
}

// ValidateDatabase ensures application authority and reporting use the same
// PostgreSQL database. The postmaster start time also distinguishes clusters
// with identical database names and OIDs.
func (r *JarvisQueryReader) ValidateDatabase(ctx context.Context, app *PGStore) error {
	if r == nil || r.db == nil || app == nil || app.db == nil {
		return errors.New("Jarvis reporting and application database connections are required")
	}
	ctx, cancel := context.WithTimeout(ctx, jarvisReadTimeout)
	defer cancel()
	appDB, err := readJarvisDatabaseIdentity(ctx, app.db)
	if err != nil {
		return errors.New("cannot verify the Jarvis application database identity")
	}
	reportingDB, err := readJarvisDatabaseIdentity(ctx, r.db)
	if err != nil {
		return errors.New("cannot verify the Jarvis reporting database identity")
	}
	if appDB.oid != reportingDB.oid || appDB.name != reportingDB.name || !appDB.startedAt.Equal(reportingDB.startedAt) {
		return errors.New("Jarvis reporting and application must connect to the same PostgreSQL database")
	}
	return nil
}

type jarvisDatabaseIdentity struct {
	oid       int64
	name      string
	startedAt time.Time
}

func readJarvisDatabaseIdentity(ctx context.Context, db *sql.DB) (jarvisDatabaseIdentity, error) {
	var identity jarvisDatabaseIdentity
	err := db.QueryRowContext(ctx, `
		SELECT oid, datname, pg_postmaster_start_time()
		FROM pg_catalog.pg_database WHERE datname = current_database()
	`).Scan(&identity.oid, &identity.name, &identity.startedAt)
	return identity, err
}

// The fixed predicates consume separate action scopes. A row must satisfy
// both scopes when a second action (e.g. monitor) is required.
const jarvisScopeSelectors = `device_nodes AS MATERIALIZED (
	SELECT * FROM jsonb_to_recordset($2::jsonb) AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
), extra_scopes AS MATERIALIZED (
	SELECT * FROM jsonb_to_recordset($4::jsonb) AS s(global_scope boolean,nodes jsonb)
	 WHERE NOT $3::boolean
)`

const jarvisScopeDevicePredicate = `($1::boolean OR EXISTS (
	SELECT 1 FROM device_nodes n WHERE reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,d.id)
)) AND NOT EXISTS (
	SELECT 1 FROM extra_scopes s WHERE NOT s.global_scope AND NOT EXISTS (
		SELECT 1 FROM jsonb_to_recordset(s.nodes) AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
		WHERE reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,d.id)
	)
)`

const jarvisScopeCTE = `WITH ` + jarvisScopeSelectors + `, scoped_memberships AS NOT MATERIALIZED (
	SELECT m.device_id,m.project_id,m.path_keys,m.path_values
	FROM reporting.device_organization_memberships_v m
	WHERE ($1::boolean OR EXISTS (
		SELECT 1 FROM device_nodes n WHERE n.project_id=m.project_id AND
			reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,m.device_id)
	)) AND NOT EXISTS (
		SELECT 1 FROM extra_scopes s WHERE NOT s.global_scope AND NOT EXISTS (
			SELECT 1 FROM jsonb_to_recordset(s.nodes) AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
			WHERE n.project_id=m.project_id AND reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,m.device_id)
		)
	)
)`

func jarvisNodeArgs(global bool, nodes []jarvisquery.NodeSelector) []any {
	if nodes == nil {
		nodes = []jarvisquery.NodeSelector{}
	}
	raw, _ := json.Marshal(nodes)
	return []any{global, string(raw)}
}

func jarvisScopeArgs(scope jarvisquery.Scope) []any {
	args := jarvisNodeArgs(scope.Global, scope.Nodes)
	if len(scope.Additional) == 0 {
		return append(args, true, "[]")
	}
	raw, _ := json.Marshal(scope.Additional)
	return append(args, false, string(raw))
}

const jarvisResolveOrganizationPaths = jarvisScopeCTE + `, matching_paths AS (
	SELECT p.project_id,p.project_name,p.path_values,p.node_id
	FROM reporting.organization_bindable_paths_v p
	WHERE ($5::text = '' OR CASE WHEN cardinality(p.path_keys)=0 THEN p.project_name
		ELSE p.path_values[cardinality(p.path_values)] END COLLATE "C" = $5)
	AND ($6::text = '' OR p.project_id = $6) AND ($7::text = '' OR p.node_id = $7)
	AND (
		($1::boolean OR EXISTS (
			SELECT 1 FROM device_nodes n WHERE n.project_id=p.project_id
			AND (n.path_keys=p.path_keys AND n.path_values=p.path_values
			     OR n.descendants AND n.path_keys=p.path_keys[:cardinality(n.path_keys)]
			                      AND n.path_values=p.path_values[:cardinality(n.path_values)])
		)) AND NOT EXISTS (
			SELECT 1 FROM extra_scopes s WHERE NOT s.global_scope AND NOT EXISTS (
				SELECT 1 FROM jsonb_to_recordset(s.nodes) AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
				WHERE n.project_id=p.project_id
				AND (n.path_keys=p.path_keys AND n.path_values=p.path_values
				     OR n.descendants AND n.path_keys=p.path_keys[:cardinality(n.path_keys)]
				                      AND n.path_values=p.path_values[:cardinality(n.path_values)])
			)
		)
		OR EXISTS (
			SELECT 1 FROM scoped_memberships m WHERE m.project_id=p.project_id
			AND p.path_keys=m.path_keys[:cardinality(p.path_keys)]
			AND p.path_values=m.path_values[:cardinality(p.path_values)]
		)
	)
	UNION ALL
	SELECT m.project_id,p.project_name,m.path_values[:prefix.depth],
		reporting.organization_node_id(m.project_id,m.path_keys[:prefix.depth],m.path_values[:prefix.depth])
	FROM scoped_memberships m
	JOIN reporting.organization_bindable_paths_v p ON p.project_id=m.project_id AND cardinality(p.path_keys)=0
	CROSS JOIN LATERAL generate_series(0,cardinality(m.path_keys)) AS prefix(depth)
	WHERE ($5::text = '' OR CASE WHEN prefix.depth=0 THEN p.project_name ELSE m.path_values[prefix.depth] END COLLATE "C" = $5)
	AND ($6::text = '' OR m.project_id = $6)
	AND ($7::text = '' OR reporting.organization_node_id(m.project_id,m.path_keys[:prefix.depth],m.path_values[:prefix.depth]) = $7)
)`

const jarvisResolveOrganizationsSQL = jarvisResolveOrganizationPaths + `
SELECT DISTINCT project_id, project_name, path_values, node_id FROM matching_paths
ORDER BY project_id, path_values, node_id
LIMIT 101`

// Recheck a private, exact binding without resolving a display name, returning
// contributors, or tying authorization to a hash of the current device set.
func recheckJarvisCollectionOrganization(ctx context.Context, tx *sql.Tx, scope jarvisquery.Scope, project, node string) error {
	if !jarvisConsoleContextDeviceID(project) || !IsOrganizationNodeID(node) {
		return ErrJarvisDatasetForbidden
	}
	var allowed bool
	statement := jarvisResolveOrganizationPaths + ` SELECT EXISTS (SELECT 1 FROM matching_paths)`
	if err := tx.QueryRowContext(ctx, statement, append(jarvisScopeArgs(scope), "", project, node)...).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrJarvisDatasetForbidden
	}
	return nil
}

// ResolveOrganizations returns only exact names in the scope's business tree.
// The chosen IDs are resolved again against the scope on clarification.
func (r *JarvisQueryReader) ResolveOrganizations(ctx context.Context, scope jarvisquery.Scope, name string, choice *jarvisquery.Organization) ([]jarvisquery.Organization, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("Jarvis reporting connection is unavailable")
	}
	if name == "" || !scope.Global && len(scope.Nodes) == 0 {
		return nil, nil
	}
	var projectID, nodeID string
	if choice != nil {
		projectID, nodeID = choice.ProjectID, choice.OrgNodeID
		if projectID == "" || !IsOrganizationNodeID(nodeID) {
			return nil, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, jarvisReadTimeout)
	defer cancel()
	tx, err := r.beginReportingTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, jarvisResolveOrganizationsSQL, append(jarvisScopeArgs(scope), name, projectID, nodeID)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []jarvisquery.Organization
	for rows.Next() {
		var candidate jarvisquery.Organization
		if err := rows.Scan(&candidate.ProjectID, &candidate.ProjectName, pq.Array(&candidate.OrgPath), &candidate.OrgNodeID); err != nil {
			return nil, err
		}
		candidate.Name = name
		result = append(result, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, tx.Commit()
}

var jarvisMetricColumn = jarvisquery.Column{Field: "device_count", Label: "设备数", Unit: "台"}

var jarvisQueryColumns = map[string]jarvisquery.Column{
	"device_id":   {Field: "device_id", Label: "设备 ID"},
	"name":        {Field: "name", Label: "设备名称"},
	"platform":    {Field: "platform", Label: "系统平台"},
	"status":      {Field: "status", Label: "状态"},
	"project_id":  {Field: "project_id", Label: "项目 ID"},
	"org_node_id": {Field: "org_node_id", Label: "组织节点 ID"},
	"org_path":    {Field: "org_path", Label: "组织路径"},
}

type jarvisReadSQL struct {
	args         []any
	matchedCTE   string
	projectParam string
	groupColumns []string
}

func compileJarvisReadSQL(plan jarvisquery.AuthzQueryPlan) (jarvisReadSQL, error) {
	query, scope := plan.Query(), plan.Scope()
	if _, err := jarvisquery.NewPlan(query, scope); err != nil {
		return jarvisReadSQL{}, err
	}
	compiled := jarvisReadSQL{args: jarvisScopeArgs(scope)}
	filters := []string{jarvisScopeDevicePredicate}
	if query.RemoteSelection {
		filters = append(filters, "d.platform IN ('android','windows','linux','macos')")
	}
	var orgParam string
	for _, filter := range query.Filters {
		compiled.args = append(compiled.args, filter.Value)
		param := fmt.Sprintf("$%d", len(compiled.args))
		switch {
		case filter.Field == "device_id" && filter.Op == "eq":
			filters = append(filters, `d.id COLLATE "C" = `+param)
		case filter.Field == "platform" && filter.Op == "eq":
			filters = append(filters, "d.platform = "+param)
		case filter.Field == "status" && filter.Op == "eq":
			filters = append(filters, "d.status = "+param)
		case filter.Field == "name" && filter.Op == "eq":
			filters = append(filters, `d.name COLLATE "C" = `+param)
		case filter.Field == "name" && filter.Op == "contains":
			filters = append(filters, `strpos(d.name COLLATE "C", `+param+"::text) > 0")
		case filter.Field == "project_id" && filter.Op == "eq":
			compiled.projectParam = param
		case filter.Field == "org_node_id" && filter.Op == "eq":
			orgParam = param
		default:
			return jarvisReadSQL{}, errors.New("unsupported reporting filter")
		}
	}
	if compiled.projectParam != "" {
		member := `EXISTS (
			SELECT 1 FROM scoped_memberships m WHERE m.device_id = d.id AND m.project_id = ` + compiled.projectParam
		if orgParam != "" {
			member += ` AND EXISTS (
				SELECT 1 FROM generate_series(0, cardinality(m.path_keys)) AS prefix(depth)
				WHERE reporting.organization_node_id(m.project_id, m.path_keys[:prefix.depth], m.path_values[:prefix.depth]) = ` + orgParam + ")"
		}
		filters = append(filters, member+")")
	} else if orgParam != "" {
		return jarvisReadSQL{}, errors.New("organization filters require a project")
	}
	for _, field := range query.GroupBy {
		switch field {
		case "platform":
			compiled.groupColumns = append(compiled.groupColumns, "platform")
		case "status":
			compiled.groupColumns = append(compiled.groupColumns, "status")
		default:
			return jarvisReadSQL{}, errors.New("unsupported reporting group")
		}
	}
	compiled.matchedCTE = jarvisScopeCTE + `, matched AS (
		SELECT d.id AS device_id, d.name, d.platform, d.status
		FROM (SELECT device_id AS id, name, platform, status FROM reporting.device_current_v) d
		WHERE ` + strings.Join(filters, " AND ") + ")"
	return compiled, nil
}

func (r *JarvisQueryReader) Execute(ctx context.Context, plan jarvisquery.AuthzQueryPlan, queryID string) (jarvisquery.Result, error) {
	if r == nil || r.db == nil {
		return jarvisquery.Result{}, errors.New("Jarvis reporting connection is unavailable")
	}
	query := plan.Query()
	if capture, _ := ctx.Value(jarvisConsoleCollectionCaptureKey{}).(*JarvisConsoleCollectionCapture); capture != nil {
		capture.claim = nil
	}
	var compiled jarvisReadSQL
	var reporting jarvisReportingSQL
	var err error
	if query.DatasetID == jarvisquery.DatasetDevices {
		compiled, err = compileJarvisReadSQL(plan)
	} else {
		reporting, err = compileJarvisReportingSQL(plan)
	}
	if err != nil {
		return jarvisquery.Result{}, err
	}
	result := jarvisquery.Result{
		QueryID: queryID, DatasetID: query.DatasetID, DatasetVersion: query.DatasetVersion, MetricVersion: jarvisquery.MetricVersion,
		ResultStatus: "READY", Filters: append([]jarvisquery.Filter{}, query.Filters...), Totals: make(map[string]int64, len(query.Metrics)),
		Columns: []jarvisquery.Column{}, Rows: []map[string]any{},
	}
	ctx, cancel := context.WithTimeout(ctx, jarvisReadTimeout)
	defer cancel()
	tx, err := r.beginReportingTx(ctx)
	if err != nil {
		return jarvisquery.Result{}, err
	}
	defer tx.Rollback()

	if query.DatasetID == jarvisquery.DatasetDevices {
		err = readJarvisCurrentResult(ctx, tx, compiled, query, &result)
	} else {
		err = reporting.readResult(ctx, tx, query, &result)
	}
	var capture *JarvisConsoleCollectionCapture
	var claim *jarvisConsoleCollectionClaim
	if err == nil {
		capture, claim, err = captureJarvisConsoleCollection(ctx, tx, query)
	}
	if err != nil {
		var pgErr *pq.Error
		if errors.As(err, &pgErr) && pgErr.Code == "42501" {
			return jarvisquery.Result{}, jarvisquery.ErrForbidden
		}
		return jarvisquery.Result{}, err
	}
	if err := tx.Commit(); err != nil {
		return jarvisquery.Result{}, err
	}
	if capture != nil {
		capture.claim = claim
	}
	return result, nil
}

type jarvisReportingSnapshotKey struct{}

var jarvisSnapshotID = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{8}-[1-9][0-9]{0,9}$`)

func (r *JarvisQueryReader) beginReportingTx(ctx context.Context) (*sql.Tx, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	if snapshot, ok := ctx.Value(jarvisReportingSnapshotKey{}).(string); ok {
		if !jarvisSnapshotID.MatchString(snapshot) {
			tx.Rollback()
			return nil, ErrRBACPolicyUnavailable
		}
		// PostgreSQL's SET TRANSACTION SNAPSHOT grammar requires a literal.
		// This identifier is generated by PostgreSQL and validated above.
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION SNAPSHOT '"+snapshot+"'"); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	return tx, nil
}

// WithJarvisReportingScope compiles actions in a repeatable-read application
// transaction and exports that same snapshot to the independent read-only
// reporting connection. The callback must only use the reporting connection.
func (s *PGStore) WithJarvisReportingScope(ctx context.Context, userID string, actions []string,
	run func(context.Context, map[string]RBACNodeProjection) error) error {
	var result error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		projections := make(map[string]RBACNodeProjection, len(actions))
		for _, action := range actions {
			p, err := ReadRBACNodeProjectionTx(held, tx, userID, action)
			if err != nil {
				result = err
				return
			}
			if !p.Allowed() {
				result = ErrJarvisDatasetForbidden
				return
			}
			projections[action] = p
		}
		var snapshot string
		if err := tx.QueryRowContext(held, `SELECT pg_catalog.pg_export_snapshot()`).Scan(&snapshot); err != nil {
			result = err
			return
		}
		if !jarvisSnapshotID.MatchString(snapshot) {
			result = ErrRBACPolicyUnavailable
			return
		}
		reporting := context.WithValue(held, jarvisReportingSnapshotKey{}, snapshot)
		if capture, _ := reporting.Value(jarvisConsoleCollectionCaptureKey{}).(*JarvisConsoleCollectionCapture); capture != nil {
			reporting = context.WithValue(reporting, jarvisConsoleCollectionAuthorityKey{}, projections)
		}
		result = run(reporting, projections)
		if result == nil {
			result = tx.Commit()
		}
	})
	return errors.Join(err, result)
}

func readJarvisCurrentResult(ctx context.Context, tx *sql.Tx, compiled jarvisReadSQL, query jarvisquery.Query, result *jarvisquery.Result) error {
	var count int64
	if err := tx.QueryRowContext(ctx, compiled.matchedCTE+" SELECT CURRENT_TIMESTAMP, count(*) FROM matched", compiled.args...).Scan(&result.ObservedAt, &count); err != nil {
		return err
	}
	result.Totals[jarvisquery.DeviceCount] = count
	switch query.Action {
	case jarvisquery.Aggregate:
		if err := captureJarvisAggregateContributors(ctx, tx, compiled.matchedCTE, compiled.args, count, result); err != nil {
			return err
		}
		return readJarvisGroups(ctx, tx, compiled, query, result)
	case jarvisquery.List, jarvisquery.Lookup:
		return readJarvisDevices(ctx, tx, compiled, query.Limit, result)
	default:
		return errors.New("unsupported reporting action")
	}
}

func captureJarvisAggregateContributors(ctx context.Context, tx *sql.Tx, matched string, params []any, count int64, result *jarvisquery.Result) error {
	if capture, _ := ctx.Value(jarvisContextContributorsKey{}).(bool); !capture || count > jarvisMaxContextContributors {
		return nil
	}
	if count == 0 {
		result.ContextDeviceIDs = []string{}
		return nil
	}
	var ids []string
	args := append(params, jarvisMaxContextContributors+1)
	limit := fmt.Sprintf("$%d", len(args))
	// Delivery may contribute the same device in multiple batches. Match the
	// count(DISTINCT device_id) metric under the identical reporting snapshot.
	statement := matched + ` SELECT ARRAY(SELECT device_id FROM matched
		GROUP BY device_id ORDER BY device_id COLLATE "C" LIMIT ` + limit + `)`
	if err := tx.QueryRowContext(ctx, statement, args...).Scan(pq.Array(&ids)); err != nil {
		return err
	}
	if int64(len(ids)) == count {
		result.ContextDeviceIDs = ids
	}
	return nil
}

func readJarvisGroups(ctx context.Context, tx *sql.Tx, compiled jarvisReadSQL, query jarvisquery.Query, result *jarvisquery.Result) error {
	for _, field := range query.GroupBy {
		result.Columns = append(result.Columns, jarvisQueryColumns[field])
	}
	result.Columns = append(result.Columns, jarvisMetricColumn)
	if len(compiled.groupColumns) == 0 {
		return nil
	}
	fields := strings.Join(compiled.groupColumns, ", ")
	rows, err := tx.QueryContext(ctx, compiled.matchedCTE+" SELECT "+fields+", count(*) FROM matched GROUP BY "+fields+
		" ORDER BY count(*) DESC, "+fields, compiled.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		values := make([]string, len(compiled.groupColumns))
		dest := make([]any, len(values)+1)
		for i := range values {
			dest[i] = &values[i]
		}
		var count int64
		dest[len(values)] = &count
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		row := map[string]any{"device_count": count}
		for i, field := range query.GroupBy {
			row[field] = values[i]
		}
		result.Rows = append(result.Rows, row)
	}
	return rows.Err()
}

func readJarvisDevices(ctx context.Context, tx *sql.Tx, compiled jarvisReadSQL, limit int, result *jarvisquery.Result) error {
	for _, field := range []string{"device_id", "name", "platform", "status", "project_id", "org_node_id", "org_path"} {
		result.Columns = append(result.Columns, jarvisQueryColumns[field])
	}
	limitParam := fmt.Sprintf("$%d", len(compiled.args)+1)
	query := compiled.matchedCTE + `, page AS (
		SELECT device_id, name, platform, status FROM matched ORDER BY device_id COLLATE "C" ASC LIMIT ` + limitParam + `
	)
	SELECT d.device_id, d.name, d.platform, d.status, o.project_id,
		reporting.organization_node_id(o.project_id, o.path_keys, o.path_values),
		coalesce(o.path_values, '{}'::text[])
	FROM page d
	LEFT JOIN LATERAL (
		SELECT candidate.project_id, candidate.path_keys, candidate.path_values
		FROM (
			SELECT m.project_id, m.path_keys, m.path_values, count(*) OVER () AS candidates
			FROM scoped_memberships m WHERE m.device_id = d.device_id`
	if compiled.projectParam != "" {
		query += " AND m.project_id = " + compiled.projectParam
	}
	query += `
		) candidate WHERE candidate.candidates = 1
	) o ON true
	ORDER BY d.device_id COLLATE "C" ASC`
	rows, err := tx.QueryContext(ctx, query, append(compiled.args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if len(result.Rows) == limit {
			result.HasMore = true
			break
		}
		var id, name, platform, status string
		var project, node sql.NullString
		path := []string{}
		if err := rows.Scan(&id, &name, &platform, &status, &project, &node, pq.Array(&path)); err != nil {
			return err
		}
		result.Rows = append(result.Rows, map[string]any{
			"device_id": id, "name": name, "platform": platform, "status": status,
			"project_id": nullJarvisString(project), "org_node_id": nullJarvisString(node), "org_path": path,
		})
	}
	return rows.Err()
}

func nullJarvisString(value sql.NullString) any {
	if value.Valid {
		return value.String
	}
	return nil
}
