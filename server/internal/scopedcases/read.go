package scopedcases

import (
	"context"
	"database/sql"
	"errors"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/scopedcases"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
)

type Condition = contract.Condition
type Card = contract.Card
type View = contract.View

type Reading = contract.Reading
type eventState struct {
	Target
	digest, state, binding string
	sessionUntil           time.Time
}

func currentEvent(ctx context.Context, tx *sql.Tx, r Reading) (eventState, error) {
	var ev eventState
	err := tx.QueryRowContext(ctx, `SELECT j.target,j.proposal_sha,j.state,rt.namespace,rt.label_key,rt.label_value,
		rt.profile,rt.os,rt.capability,rt.enrollment_sha,t.expires_at
		FROM lab_recovery.jobs j
		JOIN recovery_cases.targets rt ON rt.target=j.target
		JOIN public.s4_profile p ON p.singleton AND p.enrollment=j.target AND p.profile='lab-demo-recovery'
		JOIN fleet.device_enrollments e ON e.device_id=j.target AND e.status='active' AND e.platform='mac'
			AND nullif(e.device_token,'') IS NOT NULL
			AND rt.enrollment_sha=encode(sha256(convert_to(e.device_token,'UTF8')),'hex')
		JOIN fleet.device_labels l ON l.device_id=j.target AND l.key=rt.label_key AND l.value=rt.label_value
		JOIN iam.auth_tokens t ON t.token_hash=$2 AND t.share_scope IS NULL AND t.credential_version=1 AND t.expires_at>clock_timestamp()
		JOIN iam.users u ON u.id=t.user_id
		JOIN recovery_cases.access a ON a.subject=u.id AND a.namespace=rt.namespace AND a.purpose=$3
		WHERE j.id=$1 AND (
			($3='view' AND u.principal_kind='human' AND u.role IN ('viewer','operator','admin')
			  AND u.scope_mode IN ('global','restricted'))
			OR ($3='service-read' AND u.principal_kind='service' AND u.role='viewer' AND u.scope_mode='restricted' AND u.service_target=j.target))
		AND ((u.principal_kind='human' AND u.scope_mode='global') OR EXISTS (
		    SELECT FROM iam.user_label_grants g JOIN fleet.device_labels lbl
			ON lbl.device_id=j.target AND lbl.key=g.key AND (g.value='' OR g.value=lbl.value)
		    WHERE g.user_id=u.id))
		FOR SHARE OF j,e,l,t,u`, r.EventID, r.Credential, r.Purpose).Scan(
		&ev.ID, &ev.digest, &ev.state, &ev.Namespace, &ev.LabelKey, &ev.LabelValue, &ev.Profile, &ev.OS, &ev.Capability, &ev.binding, &ev.sessionUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return ev, ErrMissing
	}
	if err != nil {
		return ev, err
	}
	if ev.digest != r.Version {
		return ev, ErrVersion
	}
	return ev, nil
}

type query struct {
	namespace, key, value, profile, os, capability, terms string
	runtime                                               int
	showVersionContrast                                   bool
}
type match struct {
	id                                                                   string
	revision                                                             int64
	till                                                                 time.Time
	applicable                                                           bool
	title, evidence, basis, limitation, counter, expected, osRange, hint string
}

func search(ctx context.Context, tx *sql.Tx, q query) ([]match, error) {
	os, ok := osNumber(q.os)
	if !ok || !termList.MatchString(q.terms) || len(q.terms) > 160 || q.runtime < 1 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `WITH eligible AS MATERIALIZED (
		SELECT i.id,i.revision,least(i.expires_at,s.expires_at) AS valid_until,
			i.os_min<=$6 AND i.os_max>=$6 AS applicable,
			i.title,i.evidence,i.basis,i.limitation,i.counterexample,i.expected,i.version_text,i.hint,i.search
		FROM recovery_cases.items i JOIN recovery_cases.heads h USING(namespace,id,revision)
		JOIN recovery_cases.sources s ON s.namespace=i.namespace AND s.id=i.source_id AND s.sha=i.source_sha
		WHERE i.namespace=$1 AND i.label_key=$2 AND i.label_value=$3 AND NOT h.withdrawn AND NOT s.retired
		AND i.expires_at>clock_timestamp() AND s.expires_at>clock_timestamp()
		AND (i.profile=$4 OR i.profile='any') AND (i.capability='' OR i.capability=$5)
		AND $7 BETWEEN i.runtime_min AND i.runtime_max
		AND ((i.os_min<=$6 AND i.os_max>=$6) OR $9)
		AND i.search @@ plainto_tsquery('simple',$8)
	), ranked AS (
		SELECT *,ts_rank(search,plainto_tsquery('simple',$8)) AS weight FROM eligible
	)
	SELECT id,revision,valid_until,applicable,title,evidence,basis,limitation,counterexample,expected,version_text,hint
	FROM ranked ORDER BY applicable DESC,weight DESC,id,revision DESC LIMIT 5`,
		q.namespace, q.key, q.value, q.profile, q.capability, os, q.runtime, q.terms, q.showVersionContrast)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []match
	for rows.Next() {
		var row match
		if err := rows.Scan(&row.id, &row.revision, &row.till, &row.applicable, &row.title, &row.evidence, &row.basis, &row.limitation,
			&row.counter, &row.expected, &row.osRange, &row.hint); err != nil {
			return nil, err
		}
		results = append(results, row)
	}
	return results, rows.Err()
}

// ReadEvent holds a shared transaction row lock through the bounded response
// handoff. All catalog writes take its exclusive counterpart. The gateway
// already holds P0-01's Scope authority lock, before either transaction lock.
func (s *Store) ReadEvent(ctx context.Context, reading Reading, respond func(View, time.Time) error) error {
	if !sha256hex.MatchString(reading.Credential) || !sha256hex.MatchString(reading.Version) ||
		!identifier.MatchString(reading.EventID) || (reading.Purpose != Browser && reading.Purpose != Service) {
		return ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var gate int64
	if err = tx.QueryRowContext(ctx, "SELECT revision FROM recovery_cases.gate WHERE singleton FOR SHARE").Scan(&gate); err != nil {
		return err
	}
	ev, err := currentEvent(ctx, tx, reading)
	if err != nil {
		return err
	}
	snap, err := diagmodel.ReadPlanning(ctx, tx, ev.ID, ev.binding, false)
	if err != nil {
		return err
	}
	results, observation, err := forEvent(ctx, tx, ev, snap, reading.Purpose)
	if err != nil {
		return err
	}
	// This is a fresh statement under the same locks. Check session and object
	// scope again, and reject any source or evidence that aged out while ranking.
	latest, err := currentEvent(ctx, tx, reading)
	if err != nil {
		return err
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	view := View{EventID: reading.EventID, Version: reading.Version, Cards: []Card{}}
	until := latest.sessionUntil
	if snap.Plan.ValidUntil.After(now) {
		for _, row := range results {
			if !row.till.After(now) {
				continue
			}
			status := "applicable"
			if !row.applicable || observation != row.expected {
				status = "inspect"
			}
			card := Card{Rank: len(view.Cards) + 1, Title: row.title, Status: status, Evidence: row.evidence}
			if reading.Purpose == Browser {
				card.Basis, card.Limitation, card.Counterexample = row.basis, row.limitation, row.counter
				card.Conditions = []Condition{
					{"系统与架构", ev.OS + " · arm64", row.osRange + " · arm64", row.applicable},
					{"现场信号", observation, row.expected, observation == row.expected},
				}
				if !card.Conditions[1].Matches {
					card.Status = "inspect"
				}
			}
			view.Cards = append(view.Cards, card)
			if row.till.Before(until) {
				until = row.till
			}
		}
		if len(view.Cards) > 0 && snap.Plan.ValidUntil.Before(until) {
			until = snap.Plan.ValidUntil
		}
	}
	if !until.After(now) {
		return ErrMissing
	}
	return respond(view, until)
}

func forEvent(ctx context.Context, tx *sql.Tx, ev eventState, snap diagmodel.PlanningSnapshot, purpose string) ([]match, string, error) {
	sum := snap.Plan.Summary
	if ev.state == "HEALTHY" || sum.Platform != "macos" || sum.Arch != "arm64" ||
		sum.Truncated != 0 || snap.Plan.ValidUntil.IsZero() {
		return nil, "", nil
	}
	// This first integration recognizes only the exact, current P1-01 lab
	// demonstration signature. It never forwards case text into diagnostic DTOs.
	if sum.Reason != "demo_stopped" {
		return nil, "", nil
	}
	q := query{ev.Namespace, ev.LabelKey, ev.LabelValue, ev.Profile, ev.OS, ev.Capability, "demo process", sum.Revision, purpose == Browser}
	hits, err := search(ctx, tx, q)
	return hits, "环回连接被拒，心跳在线", err
}
