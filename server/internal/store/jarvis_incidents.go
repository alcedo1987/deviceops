package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type JarvisIncidentLinks struct {
	RecoveryID string `json:"recovery_id,omitempty"`
	CanaryID   string `json:"canary_id,omitempty"`
	ShadowID   string `json:"shadow_id,omitempty"`
}

type JarvisIncident struct {
	JarvisIncidentLinks
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`
	Revision  int       `json:"revision"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

const jarvisIncidentColumns = `id,device_id,title,summary,revision,created_by,created_at,updated_by,updated_at,
	COALESCE(recovery_id::text,''),COALESCE(canary_id::text,''),COALESCE(shadow_id::text,'')`

func scanJarvisIncident(row jarvisScanner) (JarvisIncident, error) {
	var e JarvisIncident
	err := row.Scan(&e.ID, &e.DeviceID, &e.Title, &e.Summary, &e.Revision, &e.CreatedBy,
		&e.CreatedAt, &e.UpdatedBy, &e.UpdatedAt, &e.RecoveryID, &e.CanaryID, &e.ShadowID)
	return e, err
}

func (s *PGStore) CreateJarvisIncident(ctx context.Context, deviceID, title, summary, actor string) (JarvisIncident, error) {
	title = strings.TrimSpace(title)
	if title == "" || len(title) > 200 || len(summary) > 4096 {
		return JarvisIncident{}, ErrJarvisInput
	}
	return scanJarvisIncident(s.db.QueryRowContext(ctx, `INSERT INTO jarvis.incidents
		(id,device_id,title,summary,created_by,updated_by) VALUES($1,$2,$3,$4,$5,$5)
		RETURNING `+jarvisIncidentColumns, uuid.NewString(), deviceID, title, summary, actor))
}

func (s *PGStore) LinkJarvisIncident(ctx context.Context, id string, revision int, links JarvisIncidentLinks, actor string) (JarvisIncident, error) {
	incident, err := scanJarvisIncident(s.db.QueryRowContext(ctx, `UPDATE jarvis.incidents AS i SET
		recovery_id=NULLIF($3,'')::uuid,canary_id=NULLIF($4,'')::uuid,shadow_id=NULLIF($5,'')::uuid,
		revision=revision+1,updated_at=CURRENT_TIMESTAMP,updated_by=$6
		WHERE id=$1 AND revision=$2 AND
		  ($3='' OR EXISTS(SELECT 1 FROM jarvis.recovery_jobs r WHERE r.id=NULLIF($3,'')::uuid AND r.device_id=i.device_id)) AND
		  ($4='' OR EXISTS(SELECT 1 FROM jarvis.canary_plans c WHERE c.id=NULLIF($4,'')::uuid AND i.device_id=ANY(c.target_ids))) AND
		  ($5='' OR EXISTS(SELECT 1 FROM jarvis.shadow_events s WHERE s.id=NULLIF($5,'')::uuid AND s.device_id=i.device_id))
		RETURNING `+jarvisIncidentColumns, id, revision, links.RecoveryID, links.CanaryID, links.ShadowID, actor))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisConflict
	}
	return incident, err
}

func (s *PGStore) GetJarvisIncident(ctx context.Context, id string) (JarvisIncident, error) {
	return scanJarvisIncident(s.db.QueryRowContext(ctx, `SELECT `+jarvisIncidentColumns+` FROM jarvis.incidents WHERE id=$1`, id))
}

func (s *PGStore) ListJarvisIncidents(ctx context.Context, global bool, ids []string, deviceID, search string, offset int) ([]JarvisIncident, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisIncidentColumns+` FROM jarvis.incidents
		WHERE ($1 OR device_id=ANY($2)) AND ($3='' OR device_id=$3)
		  AND ($4='' OR strpos(lower(title||' '||summary),lower($4))>0)
		ORDER BY created_at DESC,id DESC LIMIT 100 OFFSET $5`, global, pq.Array(ids), deviceID, search, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisIncident{}
	for rows.Next() {
		e, err := scanJarvisIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
