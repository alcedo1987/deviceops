package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

type jarvisReportingSQL struct {
	args      []any
	scopeCTE  string
	totalsSQL string
}

func (q *jarvisReportingSQL) bind(value any) string {
	q.args = append(q.args, value)
	return fmt.Sprintf("$%d", len(q.args))
}

// The column and operator dictionaries below are fixed. User input appears
// exclusively in arguments; the plan is checked again at the reporting boundary.
func compileJarvisReportingSQL(plan jarvisquery.AuthzQueryPlan) (jarvisReportingSQL, error) {
	validated, err := jarvisquery.NewPlan(plan.Query(), plan.Scope())
	if err != nil {
		return jarvisReportingSQL{}, err
	}
	query := validated.Query()
	scope := validated.Scope()
	compiled := jarvisReportingSQL{args: jarvisScopeArgs(scope)}
	var releaseGlobal, releaseNodes string
	if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes {
		release := scope.Release
		if release == nil {
			release = &jarvisquery.NodeScope{Global: scope.Global, Nodes: scope.Nodes}
		}
		releaseArgs := jarvisNodeArgs(release.Global, release.Nodes)
		releaseGlobal, releaseNodes = compiled.bind(releaseArgs[0]), compiled.bind(releaseArgs[1])
	}
	devicePredicates := []string{jarvisScopeDevicePredicate}
	eventPredicates := make([]string, 0, len(query.Filters)+2)
	hasFaultWindow := false
	for _, f := range query.Filters {
		switch f.Field {
		case "device_id":
			devicePredicates = append(devicePredicates, `d.id COLLATE "C" = `+compiled.bind(f.Value))
		case "name":
			argument := compiled.bind(f.Value)
			if f.Op == "contains" {
				devicePredicates = append(devicePredicates, `strpos(d.name COLLATE "C", `+argument+`::text) > 0`)
			} else {
				devicePredicates = append(devicePredicates, `d.name COLLATE "C" = `+argument)
			}
		case "platform", "device_status", "outcome_status", "error_code", "fault_type", "severity":
			eventPredicates = append(eventPredicates, "v."+f.Field+" = "+compiled.bind(f.Value))
		case "task_id", "batch_id":
			eventPredicates = append(eventPredicates, "v."+f.Field+" = "+compiled.bind(f.Value)+"::uuid")
		case "resolved":
			eventPredicates = append(eventPredicates, "v.resolved = "+compiled.bind(f.Value == "true"))
		case "outcome":
			conditions := map[string]string{
				"success":        "(v.outcome_status = 'installed' OR (NOT v.is_install_task AND v.outcome_status = 'downloaded'))",
				"failed":         "v.outcome_status IN ('download_failed', 'install_failed')",
				"needs_attended": "v.outcome_status = 'needs_attended'",
			}
			eventPredicates = append(eventPredicates, conditions[f.Value])
		case "occurred_at", "failed_at", "updated_at":
			boundary, err := time.Parse(time.RFC3339Nano, f.Value)
			if err != nil {
				return jarvisReportingSQL{}, jarvisquery.ErrInvalidPlan
			}
			operator := "<"
			if f.Op == "gte" {
				operator = ">="
			}
			eventPredicates = append(eventPredicates, "v."+f.Field+" "+operator+" "+compiled.bind(boundary.UTC()))
			hasFaultWindow = hasFaultWindow || f.Field == "occurred_at"
		default:
			return jarvisReportingSQL{}, jarvisquery.ErrInvalidPlan
		}
	}
	compiled.scopeCTE = `WITH ` + jarvisScopeSelectors + `, scoped_devices AS MATERIALIZED (
		SELECT d.id
		FROM (SELECT device_id AS id, name FROM reporting.device_current_v) d
		WHERE ` + strings.Join(devicePredicates, " AND ") + `
	)`
	switch query.DatasetID {
	case jarvisquery.DatasetDeviceHealth:
		compiled.totalsSQL = compiled.scopeCTE + ", matched AS (SELECT id AS device_id FROM scoped_devices)"
	case jarvisquery.DatasetDeliveryOutcomes:
		eventPredicates = append(eventPredicates, "NOT v.is_seed_batch")
		compiled.totalsSQL = compiled.scopeCTE + `, filtered AS MATERIALIZED (
			SELECT v.*
			FROM reporting.delivery_device_outcomes_v v
			JOIN scoped_devices d ON v.device_id = d.id
			WHERE ` + strings.Join(eventPredicates, " AND ") + `
		), authorized_tasks AS MATERIALIZED (
			SELECT task_id FROM (SELECT DISTINCT task_id FROM filtered) candidates
			WHERE reporting.jarvis_release_task_visible_v2(task_id, ` + releaseGlobal + `::boolean, ` + releaseNodes + `::jsonb)
		), matched AS (
			SELECT filtered.* FROM filtered JOIN authorized_tasks USING (task_id)
		)`
	case jarvisquery.DatasetFaultEvents:
		if !hasFaultWindow {
			window := compiled.bind(int64(jarvisquery.FaultDefaultWindow / time.Second))
			eventPredicates = append(eventPredicates, "v.occurred_at >= CURRENT_TIMESTAMP - "+window+" * interval '1 second'",
				"v.occurred_at < CURRENT_TIMESTAMP")
		}
		eventPredicates = append(eventPredicates, "v.device_id = d.id")
		// The correlated lookup is fenced from flattening so the time-window
		// scan takes its keys from the already scoped device relation.
		compiled.totalsSQL = compiled.scopeCTE + `, matched AS (
			SELECT events.*
			FROM scoped_devices d
			CROSS JOIN LATERAL (
				SELECT v.* FROM reporting.device_fault_events_v v
				WHERE ` + strings.Join(eventPredicates, " AND ") + `
				OFFSET 0
			) events
		)`
	default:
		return jarvisReportingSQL{}, jarvisquery.ErrInvalidPlan
	}
	return compiled, nil
}

func (q jarvisReportingSQL) readResult(ctx context.Context, tx *sql.Tx, query jarvisquery.Query, result *jarvisquery.Result) error {
	if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes && query.Action == jarvisquery.List {
		query.Metrics = []string{jarvisquery.OutcomeCount, jarvisquery.DeviceCount}
	}
	metricSQL := make([]string, len(query.Metrics))
	values := make([]int64, len(query.Metrics))
	targets := make([]any, 1, len(values)+1)
	targets[0] = &result.ObservedAt
	for i, metric := range query.Metrics {
		metricSQL[i] = "count(*) AS " + metric
		if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes && metric == jarvisquery.DeviceCount {
			metricSQL[i] = "count(DISTINCT device_id) AS " + metric
		}
		targets = append(targets, &values[i])
	}
	totalsSQL := q.totalsSQL + " SELECT CURRENT_TIMESTAMP, " + strings.Join(metricSQL, ", ") + " FROM matched"
	if err := tx.QueryRowContext(ctx, totalsSQL, q.args...).Scan(targets...); err != nil {
		return err
	}
	result.ObservedAt = result.ObservedAt.UTC()
	for i, metric := range query.Metrics {
		if values[i] > jarvisConsoleMaxJSNumber {
			return jarvisquery.ErrResultTooLarge
		}
		result.Totals[metric] = values[i]
	}
	switch query.Action {
	case jarvisquery.Aggregate:
		if count, ok := result.Totals[jarvisquery.DeviceCount]; ok && query.DatasetID == jarvisquery.DatasetDeliveryOutcomes &&
			slices.ContainsFunc(query.Filters, func(f jarvisquery.Filter) bool { return f.Field == "task_id" && f.Op == "eq" }) {
			if err := captureJarvisAggregateContributors(ctx, tx, q.totalsSQL, q.args, count, result); err != nil {
				return err
			}
		}
		return q.readGroups(ctx, tx, query, metricSQL, result)
	case jarvisquery.Lookup:
		return q.readHealth(ctx, tx, query, result)
	case jarvisquery.List:
		return q.readList(ctx, tx, query, result)
	default:
		return jarvisquery.ErrInvalidPlan
	}
}

func (q jarvisReportingSQL) readGroups(ctx context.Context, tx *sql.Tx, query jarvisquery.Query, metricSQL []string, result *jarvisquery.Result) error {
	fields := jarvisquery.Step2ResultFields(query, false)
	if len(query.GroupBy) == 0 {
		result.Columns = jarvisquery.Step2ResultColumns(fields)
		return nil
	}
	dimensions := strings.Join(query.GroupBy, ", ")
	statement := q.totalsSQL + " SELECT " + dimensions + ", " + strings.Join(metricSQL, ", ") +
		" FROM matched GROUP BY " + dimensions + " ORDER BY " + query.Metrics[0] + " DESC, " + dimensions
	return q.readRows(ctx, tx, statement, fields, jarvisquery.Step2MaxGroupRows(), false, result)
}

func (q jarvisReportingSQL) readHealth(ctx context.Context, tx *sql.Tx, query jarvisquery.Query, result *jarvisquery.Result) error {
	// A same-name match only discloses identities for disambiguation.
	fields := jarvisquery.Step2ResultFields(query, result.Totals[jarvisquery.DeviceCount] > 1)
	selection := strings.Join(fields, ", ")
	// Page on the scoped identities before looking up a single lateral snapshot.
	// This also keeps the count query from probing the telemetry tables.
	statement := q.scopeCTE + `, page AS MATERIALIZED (
		SELECT id FROM scoped_devices ORDER BY id COLLATE "C" LIMIT ` + fmt.Sprintf("$%d", len(q.args)+1) + `
	)
	SELECT ` + selection + ` FROM page d
	CROSS JOIN LATERAL (
		SELECT ` + selection + ` FROM reporting.device_health_latest_v h
		WHERE h.device_id = d.id LIMIT 1
	) health ORDER BY d.id COLLATE "C"`
	return q.readRowsWithLimit(ctx, tx, statement, fields, query.Limit, true, result)
}

func (q jarvisReportingSQL) readList(ctx context.Context, tx *sql.Tx, query jarvisquery.Query, result *jarvisquery.Result) error {
	fields := jarvisquery.Step2ResultFields(query, false)
	order := `updated_at DESC, batch_id, device_id COLLATE "C"`
	if query.DatasetID == jarvisquery.DatasetFaultEvents {
		order = `occurred_at DESC, fault_id COLLATE "C" DESC`
	}
	projection := make([]string, len(fields))
	for i, field := range fields {
		projection[i] = field
		if field == "task_id" || field == "batch_id" {
			projection[i] += "::text"
		}
	}
	statement := q.totalsSQL + " SELECT " + strings.Join(projection, ", ") + " FROM matched ORDER BY " + order
	return q.readRows(ctx, tx, statement, fields, query.Limit, true, result)
}

func (q jarvisReportingSQL) readRows(ctx context.Context, tx *sql.Tx, statement string, fields []string, limit int, paginate bool, result *jarvisquery.Result) error {
	statement += fmt.Sprintf(" LIMIT $%d", len(q.args)+1)
	return q.readRowsWithLimit(ctx, tx, statement, fields, limit, paginate, result)
}

func (q jarvisReportingSQL) readRowsWithLimit(ctx context.Context, tx *sql.Tx, statement string, fields []string, limit int, paginate bool, result *jarvisquery.Result) error {
	result.Columns = jarvisquery.Step2ResultColumns(fields)
	targets := make([]any, len(fields))
	values := make([]any, len(fields))
	for i := range values {
		targets[i] = &values[i]
	}
	rows, err := tx.QueryContext(ctx, statement, append(q.args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if len(result.Rows) == limit {
			if !paginate {
				return jarvisquery.ErrResultTooLarge
			}
			result.HasMore = true
			break
		}
		if err := rows.Scan(targets...); err != nil {
			return err
		}
		row := make(map[string]any, len(fields))
		for i, field := range fields {
			row[field] = jarvisReportingValue(field, values[i])
		}
		result.Rows = append(result.Rows, row)
	}
	return rows.Err()
}

func jarvisReportingValue(field string, value any) any {
	switch v := value.(type) {
	case string:
		switch field {
		case "device_name", "task_name", "file_name":
			return strings.Map(func(r rune) rune {
				if unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
					return -1
				}
				return r
			}, v)
		}
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil
		}
	case int64:
		if v > jarvisConsoleMaxJSNumber || v < -jarvisConsoleMaxJSNumber {
			return nil
		}
	case time.Time:
		return v.UTC()
	}
	return value
}
