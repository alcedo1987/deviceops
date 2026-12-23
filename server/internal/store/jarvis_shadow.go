package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type JarvisShadowRuleConfig struct {
	ProjectID  string `json:"project_id"`
	LabelKey   string `json:"label_key"`
	LabelValue string `json:"label_value"`
	Name       string `json:"name"`
	Predicate  string `json:"predicate"`
	WindowSecs int    `json:"window_seconds"`
	Enabled    bool   `json:"enabled"`
}

type JarvisShadowRule struct {
	JarvisShadowRuleConfig
	ID        string    `json:"id"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

type JarvisShadowEvent struct {
	ID         string          `json:"id"`
	RuleID     string          `json:"rule_id"`
	DeviceID   string          `json:"device_id"`
	State      string          `json:"state"`
	Evidence   json.RawMessage `json:"evidence"`
	Revision   int             `json:"revision"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	UpdatedBy  string          `json:"updated_by"`
	RecoveryID string          `json:"recovery_id,omitempty"`
}

const jarvisShadowRuleColumns = `id,COALESCE(project_id,''),COALESCE(label_key,''),COALESCE(label_value,''),name,
	predicate,window_seconds,enabled,created_by,updated_at`
const jarvisShadowEventColumns = `id,rule_id,device_id,state,evidence,revision,created_at,updated_at,updated_by,COALESCE(recovery_id::text,'')`

func scanJarvisShadowRule(row jarvisScanner) (JarvisShadowRule, error) {
	var r JarvisShadowRule
	err := row.Scan(&r.ID, &r.ProjectID, &r.LabelKey, &r.LabelValue, &r.Name, &r.Predicate,
		&r.WindowSecs, &r.Enabled, &r.CreatedBy, &r.UpdatedAt)
	return r, err
}

func scanJarvisShadowEvent(row jarvisScanner) (JarvisShadowEvent, error) {
	var e JarvisShadowEvent
	err := row.Scan(&e.ID, &e.RuleID, &e.DeviceID, &e.State, &e.Evidence, &e.Revision, &e.CreatedAt,
		&e.UpdatedAt, &e.UpdatedBy, &e.RecoveryID)
	return e, err
}

func (s *PGStore) CreateJarvisShadowRule(ctx context.Context, c JarvisShadowRuleConfig, actor string) (JarvisShadowRule, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len(c.Name) > 128 || c.WindowSecs < 60 || c.WindowSecs > 604800 ||
		(c.LabelKey == "") != (c.LabelValue == "") || c.ProjectID == "" && c.LabelKey != "" ||
		c.ProjectID != strings.TrimSpace(c.ProjectID) ||
		c.LabelKey != strings.TrimSpace(c.LabelKey) ||
		c.LabelValue != strings.TrimSpace(c.LabelValue) {
		return JarvisShadowRule{}, ErrJarvisInput
	}
	switch c.Predicate {
	case "DEVICE_ACTIVITY_STALE", "DEVICE_ERROR", "UNRESOLVED_ALERT":
	default:
		return JarvisShadowRule{}, ErrJarvisInput
	}
	r, err := scanJarvisShadowRule(s.db.QueryRowContext(ctx, `INSERT INTO jarvis.shadow_rules
		(id,project_id,label_key,label_value,name,predicate,window_seconds,enabled,created_by)
		SELECT $1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8,$9
		WHERE $2='' OR EXISTS (SELECT 1 FROM fleet.projects p WHERE p.id=$2 AND
		 ($3='' OR EXISTS(SELECT 1 FROM fleet.label_keys l
		  WHERE l.key=$3 AND l.kind='dimension' AND l.key=ANY(p.dimensions)
		  AND (NOT l.controlled OR EXISTS(SELECT 1 FROM fleet.label_values v WHERE v.key=l.key AND v.value=$4)))))
		RETURNING `+jarvisShadowRuleColumns,
		uuid.NewString(), c.ProjectID, c.LabelKey, c.LabelValue, c.Name, c.Predicate, c.WindowSecs, c.Enabled, actor))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisInput
	}
	return r, err
}

func (s *PGStore) SetJarvisShadowRuleEnabled(ctx context.Context, id string, enabled bool) (JarvisShadowRule, error) {
	return scanJarvisShadowRule(s.db.QueryRowContext(ctx, `UPDATE jarvis.shadow_rules SET enabled=$2,updated_at=CURRENT_TIMESTAMP
		WHERE id=$1 RETURNING `+jarvisShadowRuleColumns, id, enabled))
}

func (s *PGStore) ListJarvisShadowRules(ctx context.Context, offset int) ([]JarvisShadowRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisShadowRuleColumns+` FROM jarvis.shadow_rules
		ORDER BY updated_at DESC,id DESC LIMIT 100 OFFSET $1`, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisShadowRule{}
	for rows.Next() {
		r, err := scanJarvisShadowRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// The rule picker only discloses applicable rule IDs and display names.
type JarvisDeviceRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

const jarvisRuleAppliesToDevice = `(
	project_id IS NULL
	OR (project_id IS NOT NULL AND label_key IS NULL AND label_value IS NULL AND EXISTS (
		SELECT 1 FROM fleet.projects p
		JOIN fleet.device_labels d ON d.key=ANY(p.dimensions)
		JOIN fleet.label_keys l ON l.key=d.key AND l.kind='dimension'
		WHERE p.id=shadow_rules.project_id AND d.device_id=$1))
	OR (project_id IS NOT NULL AND label_key IS NOT NULL AND label_value IS NOT NULL AND EXISTS (
		SELECT 1 FROM fleet.projects p
		JOIN fleet.device_labels d ON d.key=shadow_rules.label_key
		WHERE p.id=shadow_rules.project_id AND d.key=ANY(p.dimensions)
		  AND d.device_id=$1 AND d.value=shadow_rules.label_value)))`

func (s *PGStore) ListJarvisDeviceRules(ctx context.Context, deviceID string, offset int) ([]JarvisDeviceRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name FROM jarvis.shadow_rules
		WHERE enabled AND `+jarvisRuleAppliesToDevice+` ORDER BY name,id LIMIT 100 OFFSET $2`, deviceID, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisDeviceRule{}
	for rows.Next() {
		var rule JarvisDeviceRule
		if err := rows.Scan(&rule.ID, &rule.Name); err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

// Evaluation only creates observations. A separate human request creates a
// proposal, which still requires the Recovery approval checks.
func (s *PGStore) EvaluateJarvisShadow(ctx context.Context, ruleID, deviceID, actor string) (*JarvisShadowEvent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rule, err := scanJarvisShadowRule(tx.QueryRowContext(ctx, `SELECT `+jarvisShadowRuleColumns+` FROM jarvis.shadow_rules
		WHERE id=$2 AND enabled AND `+jarvisRuleAppliesToDevice+`
		FOR SHARE`, deviceID, ruleID))
	if err != nil {
		return nil, err
	}
	var evidence struct {
		Predicate    string    `json:"predicate"`
		Status       string    `json:"device_status"`
		LastActivity time.Time `json:"last_device_activity"`
		ObservedAt   time.Time `json:"observed_at"`
		OpenAlerts   int       `json:"open_alerts"`
	}
	evidence.Predicate = rule.Predicate
	err = tx.QueryRowContext(ctx, `SELECT status,last_heartbeat,CURRENT_TIMESTAMP,
		(SELECT count(*) FROM telemetry.fault_logs l WHERE l.device_id=devices.id AND NOT l.resolved AND l.severity IN('high','critical')
		 AND l.timestamp BETWEEN CURRENT_TIMESTAMP-$2*interval '1 second' AND CURRENT_TIMESTAMP)
		FROM fleet.devices WHERE id=$1`, deviceID, rule.WindowSecs).Scan(&evidence.Status, &evidence.LastActivity, &evidence.ObservedAt, &evidence.OpenAlerts)
	if err != nil {
		return nil, err
	}
	state := "ACTIONABLE"
	switch rule.Predicate {
	case "DEVICE_ACTIVITY_STALE":
		if evidence.ObservedAt.Sub(evidence.LastActivity) < time.Duration(rule.WindowSecs)*time.Second {
			return nil, nil
		}
		state = "NEEDS_EVIDENCE"
	case "DEVICE_ERROR":
		if evidence.Status != "error" {
			return nil, nil
		}
	case "UNRESOLVED_ALERT":
		if evidence.OpenAlerts == 0 {
			return nil, nil
		}
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return nil, err
	}
	event, err := scanJarvisShadowEvent(tx.QueryRowContext(ctx, `INSERT INTO jarvis.shadow_events
		(id,rule_id,device_id,state,evidence,updated_by) VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT(rule_id,device_id) WHERE state <> 'RESOLVED' DO UPDATE
		SET evidence=EXCLUDED.evidence,updated_at=CURRENT_TIMESTAMP,updated_by=EXCLUDED.updated_by,revision=shadow_events.revision+1
		RETURNING `+jarvisShadowEventColumns, uuid.NewString(), ruleID, deviceID, state, raw, actor))
	if err != nil {
		return nil, err
	}
	return &event, tx.Commit()
}

func (s *PGStore) GetJarvisShadowEvent(ctx context.Context, id string) (JarvisShadowEvent, error) {
	return scanJarvisShadowEvent(s.db.QueryRowContext(ctx, `SELECT `+jarvisShadowEventColumns+` FROM jarvis.shadow_events WHERE id=$1`, id))
}

func (s *PGStore) ListJarvisShadowEvents(ctx context.Context, global bool, ids []string, deviceID, state string, offset int) ([]JarvisShadowEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisShadowEventColumns+` FROM jarvis.shadow_events
		WHERE ($1 OR device_id=ANY($2)) AND ($3='' OR device_id=$3) AND ($4='' OR state=$4)
		ORDER BY updated_at DESC,id DESC LIMIT 100 OFFSET $5`, global, pq.Array(ids), deviceID, state, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisShadowEvent{}
	for rows.Next() {
		e, err := scanJarvisShadowEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *PGStore) ChangeJarvisShadowState(ctx context.Context, id string, revision int, next, actor string) (JarvisShadowEvent, error) {
	if next != "NEEDS_EVIDENCE" && next != "ACTIONABLE" && next != "RESOLVED" {
		return JarvisShadowEvent{}, ErrJarvisInput
	}
	e, err := scanJarvisShadowEvent(s.db.QueryRowContext(ctx, `UPDATE jarvis.shadow_events SET state=$3,revision=revision+1,
		updated_at=CURRENT_TIMESTAMP,updated_by=$4 WHERE id=$1 AND revision=$2 AND state<>'RESOLVED' AND state<>$3
		RETURNING `+jarvisShadowEventColumns, id, revision, next, actor))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisConflict
	}
	return e, err
}
