package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var ErrControlledLabelValue = errors.New("controlled label value is not allowed")

func normalizeLabelKind(kind string) string {
	if kind == "" {
		return LabelKindFree
	}
	return kind
}

func normalizeLabelSource(source string) string {
	if source == "" {
		return LabelSourceManual
	}
	return source
}

func validLabelKind(kind string) bool {
	switch kind {
	case LabelKindDimension, LabelKindFree, LabelKindSystem:
		return true
	default:
		return false
	}
}

func validLabelSource(source string) bool {
	switch source {
	case LabelSourceManual, LabelSourceAuto, LabelSourceImport:
		return true
	default:
		return false
	}
}

func validateLabelKey(k LabelKey) error {
	if strings.TrimSpace(k.Key) == "" {
		return fmt.Errorf("label key is required")
	}
	if !validLabelKind(normalizeLabelKind(k.Kind)) {
		return fmt.Errorf("invalid label kind: %s", k.Kind)
	}
	if len(k.Key) > 64 {
		return fmt.Errorf("label key too long")
	}
	if len(k.Description) > 200 {
		return fmt.Errorf("label description too long")
	}
	return nil
}

func validateLabelValue(key, value string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("label key is required")
	}
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("label value is required")
	}
	if len(key) > 64 || len(value) > 128 {
		return fmt.Errorf("label key or value too long")
	}
	return nil
}

func validateTag(tag string) error {
	if strings.TrimSpace(tag) == "" {
		return fmt.Errorf("tag is required")
	}
	if len(tag) > 64 {
		return fmt.Errorf("tag too long")
	}
	return nil
}

func (s *PGStore) UpsertLabelKey(ctx context.Context, k LabelKey) error {
	if err := validateLabelKey(k); err != nil {
		return err
	}
	k.Kind = normalizeLabelKind(k.Kind)
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := lockTerminalPolicyDictionaryProjects(ctx, tx, k.Key); err != nil {
			return err
		}
		for {
			res, err := tx.ExecContext(ctx, `
				INSERT INTO fleet.label_keys (key, kind, controlled, description)
				VALUES ($1, $2, $3, $4) ON CONFLICT (key) DO NOTHING
			`, k.Key, k.Kind, k.Controlled, nullString(k.Description))
			if err != nil {
				return err
			}
			inserted, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if inserted == 1 {
				*changed = true
				return rejectTerminalPolicyDictionaryChange(ctx, tx, k.Key, nil)
			}

			current, found, err := lockTerminalPolicyDictionaryKey(ctx, tx, k.Key)
			if err != nil {
				return err
			}
			if !found {
				// A concurrent deletion won between the insert and lookup.
				continue
			}
			if current.Kind != k.Kind || current.Controlled != k.Controlled {
				*changed = true
				if err := rejectTerminalPolicyDictionaryChange(ctx, tx, k.Key, nil); err != nil {
					return err
				}
			}
			_, err = tx.ExecContext(ctx, `UPDATE fleet.label_keys SET kind=$2, controlled=$3, description=$4 WHERE key=$1`,
				k.Key, k.Kind, k.Controlled, nullString(k.Description))
			return err
		}
	})
}

func (s *PGStore) GetLabelKey(ctx context.Context, key string) (*LabelKey, error) {
	row := s.db.QueryRowContext(ctx, `SELECT key, kind, controlled, description FROM fleet.label_keys WHERE key = $1`, key)
	var k LabelKey
	var desc sql.NullString
	if err := row.Scan(&k.Key, &k.Kind, &k.Controlled, &desc); err != nil {
		return nil, err
	}
	k.Description = desc.String
	values, err := s.ListLabelValues(ctx, key)
	if err != nil {
		return nil, err
	}
	k.Values = values
	return &k, nil
}

func (s *PGStore) ListLabelKeys(ctx context.Context) ([]LabelKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, kind, controlled, description FROM fleet.label_keys ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabelKey
	for rows.Next() {
		var k LabelKey
		var desc sql.NullString
		if err := rows.Scan(&k.Key, &k.Kind, &k.Controlled, &desc); err != nil {
			return nil, err
		}
		k.Description = desc.String
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *PGStore) DeleteLabelKey(ctx context.Context, key string) error {
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := lockTerminalPolicyDictionaryProjects(ctx, tx, key); err != nil {
			return err
		}
		if _, found, err := lockTerminalPolicyDictionaryKey(ctx, tx, key); err != nil || !found {
			return err
		}
		if err := rejectTerminalPolicyDictionaryChange(ctx, tx, key, nil); err != nil {
			return err
		}
		return accumulateSQLChange(changed, tx.ExecContext, ctx, `DELETE FROM fleet.label_keys WHERE key = $1`, key)
	})
}

func (s *PGStore) UpsertLabelValue(ctx context.Context, v LabelValue) error {
	if err := validateLabelValue(v.Key, v.Value); err != nil {
		return err
	}
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		return accumulateSQLChange(changed, tx.ExecContext, ctx, `
			INSERT INTO fleet.label_values (key, value) VALUES ($1, $2)
			ON CONFLICT (key, value) DO NOTHING
		`, v.Key, v.Value)
	})
}

func (s *PGStore) ListLabelValues(ctx context.Context, key string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT value FROM fleet.label_values WHERE key = $1 ORDER BY value`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}

func (s *PGStore) DeleteLabelValue(ctx context.Context, key, value string) error {
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := lockTerminalPolicyDictionaryProjects(ctx, tx, key); err != nil {
			return err
		}
		if _, found, err := lockTerminalPolicyDictionaryKey(ctx, tx, key); err != nil || !found {
			return err
		}
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT value FROM fleet.label_values WHERE key = $1 AND value = $2 FOR UPDATE`, key, value).
			Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := rejectTerminalPolicyDictionaryChange(ctx, tx, key, &value); err != nil {
			return err
		}
		return accumulateSQLChange(changed, tx.ExecContext, ctx, `DELETE FROM fleet.label_values WHERE key = $1 AND value = $2`, key, value)
	})
}

func (s *PGStore) validateControlledLabelValue(ctx context.Context, key, value string) error {
	return validateControlledLabelValue(ctx, s.db, key, value)
}

func validateControlledLabelValue(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key, value string) error {
	var controlled bool
	if err := q.QueryRowContext(ctx, `SELECT controlled FROM fleet.label_keys WHERE key = $1`, key).Scan(&controlled); err != nil {
		return err
	}
	if !controlled {
		return nil
	}
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.label_values WHERE key = $1 AND value = $2)`, key, value).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s=%s", ErrControlledLabelValue, key, value)
	}
	return nil
}

func (s *PGStore) UpsertDeviceLabel(ctx context.Context, l DeviceLabel) error {
	if err := validateLabelValue(l.Key, l.Value); err != nil {
		return err
	}
	source := normalizeLabelSource(l.Source)
	if !validLabelSource(source) {
		return fmt.Errorf("invalid label source: %s", l.Source)
	}
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := validateControlledLabelValue(ctx, tx, l.Key, l.Value); err != nil {
			return err
		}
		return upsertDeviceLabelTx(ctx, tx, l.DeviceID, l, source, changed)
	})
}

// Keep the existing updated_at behavior, but advance the policy version only
// when the label or its metadata changes.
func upsertDeviceLabelTx(ctx context.Context, tx *sql.Tx, deviceID string, l DeviceLabel, source string, changed *bool) error {
	var value, oldSource string
	var locked bool
	err := tx.QueryRowContext(ctx, `SELECT value,source,locked FROM fleet.device_labels
		WHERE device_id=$1 AND key=$2 FOR UPDATE`, deviceID, l.Key).Scan(&value, &oldSource, &locked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	*changed = *changed || errors.Is(err, sql.ErrNoRows) || value != l.Value || oldSource != source || locked != l.Locked
	_, err = tx.ExecContext(ctx, `
		INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (device_id, key) DO UPDATE SET
			value = EXCLUDED.value, source = EXCLUDED.source, locked = EXCLUDED.locked, updated_at = NOW()
	`, deviceID, l.Key, l.Value, source, l.Locked)
	return err
}

func (s *PGStore) ListDeviceLabels(ctx context.Context, deviceID string) ([]DeviceLabel, error) {
	return readDeviceLabels(ctx, s.db, deviceID)
}

func readDeviceLabels(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, deviceID string) ([]DeviceLabel, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT device_id, key, value, source, locked, updated_at
		FROM fleet.device_labels
		WHERE device_id = $1
		ORDER BY key
	`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceLabel
	for rows.Next() {
		var l DeviceLabel
		if err := rows.Scan(&l.DeviceID, &l.Key, &l.Value, &l.Source, &l.Locked, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *PGStore) DeleteDeviceLabel(ctx context.Context, deviceID, key string) error {
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		return accumulateSQLChange(changed, tx.ExecContext, ctx, `DELETE FROM fleet.device_labels WHERE device_id = $1 AND key = $2`, deviceID, key)
	})
}

func (s *PGStore) AddDeviceTag(ctx context.Context, t DeviceTag) error {
	if err := validateTag(t.Tag); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO fleet.device_tags (device_id, tag, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (device_id, tag) DO UPDATE SET updated_at = NOW()
	`, t.DeviceID, t.Tag)
	return err
}

func (s *PGStore) ListDeviceTags(ctx context.Context, deviceID string) ([]DeviceTag, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, tag, updated_at FROM fleet.device_tags WHERE device_id = $1 ORDER BY tag`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceTag
	for rows.Next() {
		var t DeviceTag
		if err := rows.Scan(&t.DeviceID, &t.Tag, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *PGStore) DeleteDeviceTag(ctx context.Context, deviceID, tag string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM fleet.device_tags WHERE device_id = $1 AND tag = $2`, deviceID, tag)
	return err
}

func (s *PGStore) UpsertProject(ctx context.Context, p Project) error {
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.DisplayName) == "" {
		return fmt.Errorf("project id and display_name are required")
	}
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		for {
			res, err := tx.ExecContext(ctx, `
				INSERT INTO fleet.projects (id, display_name, dimensions) VALUES ($1, $2, $3)
				ON CONFLICT (id) DO NOTHING
			`, p.ID, p.DisplayName, pq.Array(p.Dimensions))
			if err != nil {
				return err
			}
			inserted, err := res.RowsAffected()
			if err != nil || inserted == 1 {
				*changed = inserted == 1
				return err
			}

			var previous []string
			err = tx.QueryRowContext(ctx, `SELECT dimensions FROM fleet.projects WHERE id = $1 FOR UPDATE`, p.ID).
				Scan(pq.Array(&previous))
			if errors.Is(err, sql.ErrNoRows) {
				// Never overwrite a newly created project's dimensions via an
				// unchecked ON CONFLICT update.
				continue
			}
			if err != nil {
				return err
			}
			if !slices.Equal(previous, p.Dimensions) {
				*changed = true
				refs, err := readTerminalPolicyProjectReferences(ctx, tx, p.ID)
				if err != nil {
					return err
				}
				if len(refs) != 0 {
					dimensions, err := readOrganizationDimensions(ctx, tx)
					if err != nil {
						return err
					}
					if err := validateTerminalPolicyProjectChange(p, dimensions, refs); err != nil {
						return err
					}
				}
			}
			_, err = tx.ExecContext(ctx, `UPDATE fleet.projects SET display_name=$2, dimensions=$3 WHERE id=$1`,
				p.ID, p.DisplayName, pq.Array(p.Dimensions))
			return err
		}
	})
}

func (s *PGStore) GetProject(ctx context.Context, id string) (*Project, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, display_name, dimensions, created_at FROM fleet.projects WHERE id = $1`, id)
	var p Project
	if err := row.Scan(&p.ID, &p.DisplayName, pq.Array(&p.Dimensions), &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *PGStore) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, display_name, dimensions, created_at FROM fleet.projects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.DisplayName, pq.Array(&p.Dimensions), &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PGStore) DeleteProject(ctx context.Context, id string) error {
	return s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT id FROM fleet.projects WHERE id = $1 FOR UPDATE`, id).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		referenced, err := terminalPolicyReferencesProject(ctx, tx, id)
		if err != nil {
			return err
		}
		if referenced {
			return ErrOrgPolicyInUse
		}
		return accumulateSQLChange(changed, tx.ExecContext, ctx, `DELETE FROM fleet.projects WHERE id = $1`, id)
	})
}

func (s *PGStore) BatchUpsertDeviceLabel(ctx context.Context, ids []string, filters device.DeviceFilters, label DeviceLabel) (BatchLabelResult, error) {
	if err := validateLabelValue(label.Key, label.Value); err != nil {
		return BatchLabelResult{}, err
	}
	source := normalizeLabelSource(label.Source)
	if !validLabelSource(source) {
		return BatchLabelResult{}, fmt.Errorf("invalid label source: %s", label.Source)
	}
	var result BatchLabelResult
	err := s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := validateControlledLabelValue(ctx, tx, label.Key, label.Value); err != nil {
			return err
		}
		ids, err := s.selectBatchDevices(ctx, tx, ids, filters)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := upsertDeviceLabelTx(ctx, tx, id, label, source, changed); err != nil {
				return err
			}
		}
		result = BatchLabelResult{Matched: len(ids), Updated: len(ids)}
		return nil
	})
	if err != nil {
		return BatchLabelResult{}, err
	}
	return result, nil
}

func (s *PGStore) selectBatchDevices(ctx context.Context, tx *sql.Tx, ids []string, filters device.DeviceFilters) ([]string, error) {
	if len(ids) > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM fleet.devices WHERE id = ANY($1) ORDER BY id`, pq.Array(ids))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			out = append(out, id)
		}
		return out, rows.Err()
	}
	if deviceFiltersEmpty(filters) {
		return nil, fmt.Errorf("device ids or filters are required")
	}
	devices, err := s.listDevices(ctx, tx, filters)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(devices))
	for _, d := range devices {
		out = append(out, d.ID)
	}
	return out, nil
}

func (s *PGStore) ImportRegionLabels(ctx context.Context) (int64, error) {
	var count int64
	err := s.withRBACGroupingTx(ctx, func(tx *sql.Tx, changed *bool) error {
		if err := accumulateSQLChange(changed, tx.ExecContext, ctx, `
			INSERT INTO fleet.label_keys (key, kind, controlled, description)
			VALUES ('region', 'dimension', false, 'Legacy devices.region mirror')
			ON CONFLICT (key) DO UPDATE SET kind = 'dimension'
			WHERE label_keys.kind IS DISTINCT FROM 'dimension'
		`); err != nil {
			return err
		}
		var hasLegacyColumn bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_attribute
			WHERE attrelid='fleet.devices'::regclass AND attname='region' AND NOT attisdropped)
		`).Scan(&hasLegacyColumn); err != nil || !hasLegacyColumn {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
			SELECT id, 'region', region, 'import', false, NOW()
			FROM fleet.devices WHERE region <> ''
			ON CONFLICT (device_id, key) DO UPDATE SET
				value = EXCLUDED.value, source = 'import', updated_at = NOW()
			WHERE device_labels.source = 'import' AND device_labels.locked = false
			  AND device_labels.value IS DISTINCT FROM EXCLUDED.value
		`)
		if err != nil {
			return err
		}
		count, err = res.RowsAffected()
		*changed = *changed || count > 0
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func deviceFiltersEmpty(filters device.DeviceFilters) bool {
	return filters.Region == "" &&
		filters.Status == "" &&
		filters.Type == "" &&
		filters.Keyword == "" &&
		len(filters.LabelFilters) == 0 &&
		len(filters.Tags) == 0
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
