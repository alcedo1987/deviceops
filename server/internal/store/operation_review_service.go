package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"
)

// OperationInput is the service boundary. Input is a strict, verb-specific
// object, validated again by the domain adapter before any facts are frozen.
type OperationInput struct {
	Verb          OperationVerb   `json:"verb"`
	ObjectID      string          `json:"object_id,omitempty"`
	DeviceIDs     []string        `json:"device_ids,omitempty"`
	Source        string          `json:"source,omitempty"`
	ThreadID      string          `json:"thread_id,omitempty"`
	SourceOrdinal int64           `json:"source_ordinal,omitempty"`
	DraftID       string          `json:"draft_id,omitempty"`
	Input         json.RawMessage `json:"input,omitempty"`
}

func (in OperationInput) spec() operationSpec {
	source := in.Source
	if source == "" {
		source = "native"
	}
	return operationSpec{Verb: in.Verb, ObjectID: in.ObjectID, DeviceIDs: in.DeviceIDs, Source: source,
		ThreadID: in.ThreadID, SourceOrdinal: in.SourceOrdinal, DraftID: in.DraftID, Input: in.Input}
}

func (spec operationSpec) wire() OperationInput {
	return OperationInput{Verb: spec.Verb, ObjectID: spec.ObjectID, DeviceIDs: spec.DeviceIDs, Source: spec.Source,
		ThreadID: spec.ThreadID, SourceOrdinal: spec.SourceOrdinal, DraftID: spec.DraftID, Input: spec.Input}
}

func (in OperationInput) MatchesProofInput(proven OperationInput) bool {
	a, b := in.spec(), proven.spec()
	if a.Verb != b.Verb || a.Source != b.Source || a.ObjectID != b.ObjectID || a.ThreadID != b.ThreadID ||
		a.SourceOrdinal != b.SourceOrdinal || a.DraftID != b.DraftID {
		return false
	}
	if len(a.DeviceIDs) > 0 && !slices.Equal(slices.Compact(sortedOperationStrings(a.DeviceIDs)), slices.Compact(sortedOperationStrings(b.DeviceIDs))) {
		return false
	}
	if len(a.Input) > 0 && operationKindForVerb(a.Verb) == OperationReboot {
		left, err := readRebootOperationInput(a)
		right, otherErr := readRebootOperationInput(b)
		return err == nil && otherErr == nil && left == right
	}
	if len(a.Input) > 0 && operationKindForVerb(a.Verb) == OperationRelease {
		left, err := decodeReleaseOperationInput(a)
		right, otherErr := decodeReleaseOperationInput(b)
		if err != nil || otherErr != nil {
			return false
		}
		// Dashboard timestamps can retain the database's timezone. Compare the
		// typed revision instant without losing microseconds to a JS Date.
		sameInstant := func(x, y *time.Time) bool {
			return x == nil && y == nil || x != nil && y != nil && x.Equal(*y)
		}
		sameMaintenance := left.MaintenanceEnd == nil && right.MaintenanceEnd == nil ||
			left.MaintenanceEnd != nil && right.MaintenanceEnd != nil &&
				left.MaintenanceEnd.Truncate(time.Microsecond).Equal(right.MaintenanceEnd.Truncate(time.Microsecond))
		return sameInstant(left.Revision, right.Revision) && sameMaintenance &&
			left.ConfirmTaskName == right.ConfirmTaskName && left.SkipCanary == right.SkipCanary &&
			left.BatchID == right.BatchID && left.DeviceID == right.DeviceID
	}
	if len(a.Input) > 0 {
		if len(a.DeviceIDs) == 0 {
			a.DeviceIDs = b.DeviceIDs
		}
		a, ea := a.canonical()
		b, eb := b.canonical()
		return ea == nil && eb == nil && bytes.Equal(a.Input, b.Input)
	}
	return true
}

type OperationProof struct {
	Input                       OperationInput
	ResolvedOTADeviceIDs        []string `json:",omitempty"`
	CandidateSHA                [32]byte
	AuthzVersion, PolicyVersion int64
	SessionID                   string
	ExpiresAt                   time.Time
}

type OperationPreview struct {
	Proof       OperationProof
	Policy      OperationPolicyResult
	OTAExcluded []OTAExcludedTarget
}

type OperationReceipt = operationReceipt

// Operation HTTP admission must preserve independently configured carrier
// gates even when a caller uses the unified decision URL instead of a domain
// alias. Store claims still prove durable domain policy without HTTP context.
type operationHTTPFeaturesKey struct{}
type operationHTTPFeatures struct{ ota, recovery bool }

func WithOperationHTTPFeatures(ctx context.Context, ota, recovery bool) context.Context {
	return context.WithValue(ctx, operationHTTPFeaturesKey{}, operationHTTPFeatures{ota, recovery})
}
func operationHTTPAllowsDispatch(ctx context.Context, verb OperationVerb) bool {
	gates, ok := ctx.Value(operationHTTPFeaturesKey{}).(operationHTTPFeatures)
	if !ok {
		return true
	}
	switch operationKindForVerb(verb) {
	case OperationOTA:
		return gates.ota
	case OperationReboot:
		return verb != OperationRebootRecovery || gates.recovery
	default:
		return true
	}
}

type OperationMutation struct {
	ExpectedRevision               int64
	SnapshotSHA256                 [32]byte
	IdempotencyKey, Reason, Source string
	Verb                           OperationVerb
}

func OperationVerbKind(verb OperationVerb) OperationKind { return operationKindForVerb(verb) }

// ReadJarvisOperationCandidate resolves an opaque turn reference after
// proving browser actor ownership. Raw candidate input is used only within
// the operation service: it is never echoed in the chat transcript.
func (pg *PGStore) ReadJarvisOperationCandidate(ctx context.Context, credential RBACManagementActor, thread string, ordinal int64, kind OperationKind) (OperationInput, string, error) {
	var input OperationInput
	if !operationUUID(thread) || ordinal < 1 || kind == OperationReboot {
		return input, "", ErrOperationInvalid
	}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return input, "", err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return input, "", err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT t.result_payload->'operation_candidate'
		FROM jarvis.turns t JOIN jarvis.threads h ON h.id=t.thread_id
		WHERE t.thread_id=$1 AND t.ordinal=$2 AND t.status='completed'
		  AND t.result_payload ? 'operation_candidate' AND h.owner_user_id=$3 AND h.owner_created_at=$4
		  AND h.deleted_at IS NULL AND h.archived_at IS NULL`, thread, ordinal, actor.user, actor.generation).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return input, "", ErrOperationTarget
	}
	if err != nil {
		return input, "", err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		input.Source != "" || input.ThreadID != "" || input.SourceOrdinal != 0 || input.DraftID != "" ||
		operationKindForVerb(input.Verb) != kind {
		return OperationInput{}, "", ErrOperationTarget
	}
	input.Source, input.ThreadID, input.SourceOrdinal = "agent_draft", thread, ordinal
	var previous string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM ops.operation_requests
		WHERE thread_id=$1 AND source_ordinal=$2 AND initiator_user_id=$3 AND initiator_generation=$4
		  AND source='agent_draft' AND verb=$5 ORDER BY created_at DESC,id DESC LIMIT 1`, thread, ordinal,
		actor.user, actor.generation, input.Verb).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return OperationInput{}, "", err
	}
	return input, previous, tx.Commit()
}

func (pg *PGStore) PreviewOperation(ctx context.Context, actor RBACManagementActor, in OperationInput) (OperationPreview, error) {
	p, err := productionOperationReview(pg).preview(ctx, actor, in.spec())
	if err != nil {
		return OperationPreview{}, err
	}
	proof := OperationProof{Input: p.spec.wire(), CandidateSHA: p.candidateSHA, AuthzVersion: p.authzVersion,
		PolicyVersion: p.result.PolicyVersion, SessionID: p.session, ExpiresAt: p.expires}
	if len(p.spec.RequestedDeviceIDs) != 0 {
		proof.Input.DeviceIDs = p.spec.RequestedDeviceIDs
		proof.ResolvedOTADeviceIDs = p.spec.DeviceIDs
	}
	return OperationPreview{Proof: proof, Policy: p.result, OTAExcluded: p.otaExcluded}, nil
}

func (pg *PGStore) SubmitOperation(ctx context.Context, actor RBACManagementActor, in OperationInput, proof OperationProof, key string) (OperationReceipt, error) {
	if !in.MatchesProofInput(proof.Input) {
		return OperationReceipt{}, ErrOperationConflict
	}
	spec := proof.Input.spec()
	if len(proof.ResolvedOTADeviceIDs) != 0 {
		if spec.Verb != OperationOTAStage {
			return OperationReceipt{}, ErrOperationInvalid
		}
		spec.RequestedDeviceIDs = spec.DeviceIDs
		spec.DeviceIDs = proof.ResolvedOTADeviceIDs
	}
	return productionOperationReview(pg).submit(ctx, actor, operationPreview{spec: spec, candidateSHA: proof.CandidateSHA,
		authzVersion: proof.AuthzVersion, session: proof.SessionID, expires: proof.ExpiresAt}, key)
}

func (pg *PGStore) MutateOperation(ctx context.Context, actor RBACManagementActor, id, event string, input OperationMutation) (OperationReceipt, error) {
	if event != "confirm" && event != "withdraw" && event != "approve" && event != "reject" {
		return OperationReceipt{}, ErrOperationInvalid
	}
	if (event == "reject" || event == "approve") && len(bytes.TrimSpace([]byte(input.Reason))) == 0 {
		return OperationReceipt{}, ErrOperationInvalid
	}
	in := operationDecisionInput{source: input.Source, verb: input.Verb, ExpectedRevision: input.ExpectedRevision,
		SnapshotSHA256: input.SnapshotSHA256, IdempotencyKey: input.IdempotencyKey, Reason: input.Reason}
	return productionOperationReview(pg).mutate(ctx, actor, id, event, in)
}

type operationAdapters struct{ pg *PGStore }

func productionOperationReview(pg *PGStore) operationReview {
	return operationReview{pg: pg, adapter: operationAdapters{pg}}
}
func isProductionOperationReview(a operationEffectAdapter) bool {
	_, ok := a.(operationAdapters)
	return ok
}

func domainAdapter(adapter operationEffectAdapter, spec operationSpec) operationEffectAdapter {
	all, ok := adapter.(operationAdapters)
	if !ok {
		return adapter
	}
	switch operationKindForVerb(spec.Verb) {
	case OperationReboot:
		return rebootOperationAdapter{pg: all.pg}
	case OperationRelease:
		return releaseOperationAdapter{pg: all.pg}
	case OperationOTA:
		return otaOperationAdapter{pg: all.pg}
	case OperationConfig:
		return configOperationAdapter{pg: all.pg}
	}
	return nil
}

func (a operationAdapters) evidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationDomainEvidence, error) {
	if d := domainAdapter(a, spec); d != nil {
		return d.evidence(ctx, tx, actor, spec)
	}
	return operationDomainEvidence{}, ErrOperationInvalid
}
func (a operationAdapters) enqueue(ctx context.Context, tx *sql.Tx, e operationEnvelope) error {
	if d := domainAdapter(a, e.Spec); d != nil {
		return d.enqueue(ctx, tx, e)
	}
	return ErrOperationInvalid
}

func (r operationReview) resolveSpec(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationSpec, error) {
	if d, ok := domainAdapter(r.adapter, spec).(interface {
		resolve(context.Context, *sql.Tx, operationActor, operationSpec) (operationSpec, error)
	}); ok {
		var err error
		spec, err = d.resolve(ctx, tx, actor, spec)
		if err != nil {
			return operationSpec{}, err
		}
	}
	return spec.canonical()
}
func (r operationReview) lockDomainFence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) error {
	resolved, err := r.resolveSpec(ctx, tx, actor, spec)
	if err != nil {
		return err
	}
	oldHash, err := operationDigest(spec)
	if err != nil {
		return err
	}
	newHash, err := operationDigest(resolved)
	if err == nil && oldHash != newHash {
		return ErrOperationConflict
	}
	return err
}
func (r operationReview) submitDomain(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	if d, ok := domainAdapter(r.adapter, record.snapshot.Spec).(interface {
		submitted(context.Context, *sql.Tx, operationRecord) error
	}); ok {
		return d.submitted(ctx, tx, record)
	}
	return nil
}
func (r operationReview) closeDomain(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	if d, ok := domainAdapter(r.adapter, record.snapshot.Spec).(interface {
		closed(context.Context, *sql.Tx, operationRecord) error
	}); ok {
		return d.closed(ctx, tx, record)
	}
	return nil
}
func (r operationReview) domainReviewer(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) error {
	return authorizeDomainOperationReviewer(ctx, tx, r.adapter, actor, record)
}
func authorizeDomainOperationReviewer(ctx context.Context, tx *sql.Tx, a operationEffectAdapter, actor operationActor, record operationRecord) error {
	if d, ok := domainAdapter(a, record.snapshot.Spec).(interface {
		authorizeReviewer(context.Context, *sql.Tx, operationActor, operationRecord) error
	}); ok {
		return d.authorizeReviewer(ctx, tx, actor, record)
	}
	return nil
}
func (r operationReview) currentEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (operationDomainEvidence, error) {
	if d, ok := domainAdapter(r.adapter, record.snapshot.Spec).(interface {
		currentEvidence(context.Context, *sql.Tx, operationActor, operationRecord) (operationDomainEvidence, error)
	}); ok {
		return d.currentEvidence(ctx, tx, actor, record)
	}
	return r.adapter.evidence(ctx, tx, actor, record.snapshot.Spec)
}

func (pg *PGStore) OperationAuthorityVersions(ctx context.Context) (int64, int64, error) {
	var authz, operation int64
	err := pg.db.QueryRowContext(ctx, `SELECT a.authz_version,e.operation_event_version
		FROM iam.rbac_authority a CROSS JOIN ops.operation_event_head e WHERE a.id=1 AND e.id=1`).Scan(&authz, &operation)
	return authz, operation, err
}

// SweepOperationExpiry closes only expired, not-yet-settled authorizations.
// Carrier authority never depends on this best-effort cleanup: each claim
// checks the database clock in its own transaction.
func (pg *PGStore) SweepOperationExpiry(ctx context.Context, limit int) error {
	if limit < 1 || limit > 256 {
		return ErrOperationInvalid
	}
	rows, err := pg.db.QueryContext(ctx, `SELECT id::text FROM ops.operation_requests
		WHERE reason_code='' AND (
			(state IN ('awaiting_confirmation','awaiting_review') AND review_expires_at<=clock_timestamp())
			OR (state IN ('authorized','queued','in_progress') AND dispatch_expires_at<=clock_timestamp()))
		ORDER BY LEAST(review_expires_at,dispatch_expires_at),id LIMIT $1`, limit)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	review := productionOperationReview(pg)
	for _, id := range ids {
		if _, err := review.expire(ctx, id); err != nil {
			return err
		}
	}
	return nil
}
