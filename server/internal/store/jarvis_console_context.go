package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/lib/pq"
)

const (
	jarvisConsoleContextScan = 24
	jarvisConsoleSourceIDs   = 128
	jarvisConsoleSourceBytes = 16 << 10
	jarvisConsoleSourceOrgs  = 8
)

// JarvisConsoleSources is a server-issued capability to recheck source facts,
// not a grant to read them. No wire-facing request can populate its payload.
type JarvisConsoleSources struct {
	deps *jarvisConsoleDependencies
}

// A flattened union of the immediate source and all its ancestors. Persisted
// turns are immutable after completion, so rechecking these objects needs no
// recursive reads, unbounded traversal, or client-provided lineage.
type jarvisConsoleDependencies struct {
	Version              int                              `json:"version"`
	DeviceIDs            []string                         `json:"source_device_ids,omitempty"`
	ReleaseTaskIDs       []string                         `json:"source_release_task_ids,omitempty"`
	Organizations        []jarvisConsoleOrganizationClaim `json:"source_organizations,omitempty"`
	CollectionClaims     []jarvisConsoleCollectionClaim   `json:"collection_claims,omitempty"`
	RequiresRemote       bool                             `json:"requires_remote,omitempty"`
	RequiresRelease      bool                             `json:"requires_release,omitempty"`
	RequiresMonitor      bool                             `json:"requires_monitor,omitempty"`
	RequiresOrganization bool                             `json:"requires_organization,omitempty"`
}

type jarvisConsoleOrganizationClaim struct {
	ProjectID string   `json:"project_id"`
	OrgNodeID string   `json:"org_node_id,omitempty"`
	DeviceIDs []string `json:"device_ids"`
}

func compareJarvisOrganizationClaims(a, b jarvisConsoleOrganizationClaim) int {
	if order := strings.Compare(a.ProjectID, b.ProjectID); order != 0 {
		return order
	}
	return strings.Compare(a.OrgNodeID, b.OrgNodeID)
}

func (d *jarvisConsoleDependencies) valid() bool {
	if d == nil {
		return true
	}
	claimCount := len(d.CollectionClaims)
	switch d.Version {
	case 1:
		if claimCount != 0 {
			return false
		}
	case 2:
		if claimCount < 1 || claimCount > jarvisConsoleCollectionLimit {
			return false
		}
	default:
		return false
	}
	if len(d.DeviceIDs)+len(d.ReleaseTaskIDs) > jarvisConsoleSourceIDs ||
		len(d.Organizations) > jarvisConsoleSourceOrgs || len(d.Organizations) > 0 && !d.RequiresOrganization ||
		(!d.RequiresRelease && len(d.ReleaseTaskIDs) != 0) ||
		(len(d.DeviceIDs)+len(d.ReleaseTaskIDs)+len(d.CollectionClaims) == 0 && !d.RequiresRelease && !d.RequiresMonitor && !d.RequiresOrganization && !d.RequiresRemote) ||
		!slices.IsSorted(d.DeviceIDs) || len(slices.Compact(slices.Clone(d.DeviceIDs))) != len(d.DeviceIDs) ||
		!slices.IsSorted(d.ReleaseTaskIDs) || len(slices.Compact(slices.Clone(d.ReleaseTaskIDs))) != len(d.ReleaseTaskIDs) ||
		slices.ContainsFunc(d.DeviceIDs, func(id string) bool { return !jarvisConsoleContextDeviceID(id) }) ||
		slices.ContainsFunc(d.ReleaseTaskIDs, func(id string) bool { return !canonicalAccountUUID(id) }) {
		return false
	}
	orgs := make(map[[2]string]struct{}, len(d.Organizations))
	for i, claim := range d.Organizations {
		if !jarvisConsoleContextDeviceID(claim.ProjectID) || len(claim.DeviceIDs) == 0 ||
			!slices.Equal(claim.DeviceIDs, mergeJarvisSourceIDs(nil, claim.DeviceIDs)) ||
			slices.ContainsFunc(claim.DeviceIDs, func(id string) bool { return !slices.Contains(d.DeviceIDs, id) }) ||
			i > 0 && compareJarvisOrganizationClaims(d.Organizations[i-1], claim) >= 0 {
			return false
		}
		if claim.OrgNodeID != "" && (len(claim.OrgNodeID) != 64 || strings.ContainsFunc(claim.OrgNodeID, func(r rune) bool {
			return !strings.ContainsRune("0123456789abcdef", r)
		})) {
			return false
		}
		node := claim.OrgNodeID
		if node == "" {
			node = OrganizationNodeID(claim.ProjectID, nil)
		}
		orgs[[2]string{claim.ProjectID, node}] = struct{}{}
	}
	for i, claim := range d.CollectionClaims {
		if !claim.valid() || i > 0 && d.CollectionClaims[i-1].Ordinal >= claim.Ordinal ||
			claim.OrganizationID != "" && !d.RequiresOrganization {
			return false
		}
		if claim.OrganizationID != "" {
			orgs[[2]string{claim.OrganizationID, claim.OrganizationNodeID}] = struct{}{}
		}
	}
	if len(orgs) > jarvisConsoleSourceOrgs {
		return false
	}
	raw, err := json.Marshal(d)
	return err == nil && len(raw) <= jarvisConsoleSourceBytes
}

func (d *jarvisConsoleDependencies) merge(other *jarvisConsoleDependencies) (*jarvisConsoleDependencies, error) {
	if !d.valid() || !other.valid() {
		return nil, ErrJarvisDatasetForbidden
	}
	if d == nil {
		return other, nil
	}
	if other == nil {
		return d, nil
	}
	union := &jarvisConsoleDependencies{
		Version:              1,
		DeviceIDs:            mergeJarvisSourceIDs(d.DeviceIDs, other.DeviceIDs),
		ReleaseTaskIDs:       mergeJarvisSourceIDs(d.ReleaseTaskIDs, other.ReleaseTaskIDs),
		Organizations:        mergeJarvisOrganizationClaims(d.Organizations, other.Organizations),
		CollectionClaims:     mergeJarvisCollectionClaims(d.CollectionClaims, other.CollectionClaims),
		RequiresRelease:      d.RequiresRelease || other.RequiresRelease,
		RequiresRemote:       d.RequiresRemote || other.RequiresRemote,
		RequiresMonitor:      d.RequiresMonitor || other.RequiresMonitor,
		RequiresOrganization: d.RequiresOrganization || other.RequiresOrganization,
	}
	if len(union.CollectionClaims) > 0 {
		union.Version = 2
	}
	if !union.valid() {
		return nil, ErrJarvisDatasetForbidden
	}
	return union, nil
}

func mergeJarvisCollectionClaims(a, b []jarvisConsoleCollectionClaim) []jarvisConsoleCollectionClaim {
	claims := slices.Concat(a, b)
	slices.SortFunc(claims, func(a, b jarvisConsoleCollectionClaim) int { return cmp.Compare(a.Ordinal, b.Ordinal) })
	// Identical pins coalesce; conflicting pins for one ordinal remain
	// adjacent and valid rejects the entire union.
	return slices.Compact(claims)
}

func mergeJarvisOrganizationClaims(a, b []jarvisConsoleOrganizationClaim) []jarvisConsoleOrganizationClaim {
	claims := slices.Concat(a, b)
	slices.SortFunc(claims, compareJarvisOrganizationClaims)
	out := claims[:0]
	for _, claim := range claims {
		last := len(out) - 1
		if last >= 0 && compareJarvisOrganizationClaims(out[last], claim) == 0 {
			out[last].DeviceIDs = mergeJarvisSourceIDs(out[last].DeviceIDs, claim.DeviceIDs)
		} else {
			out = append(out, claim)
		}
	}
	return out
}

// Merge combines provenance from independent phases of the same planning
// request. An over-budget union is denied intact.
func (s JarvisConsoleSources) Merge(other JarvisConsoleSources) (JarvisConsoleSources, error) {
	deps, err := s.deps.merge(other.deps)
	return JarvisConsoleSources{deps: deps}, err
}

func mergeJarvisSourceIDs(a, b []string) []string {
	result := slices.Concat(a, b)
	slices.Sort(result)
	return slices.Compact(result)
}

type JarvisConsoleContext struct {
	Window                 jarvisquery.ContextWindow
	DraftAfterOrdinal      int64
	BlockedContextOrdinal  int64
	BlockedReleaseOrdinal  int64
	BlockedImplicitOrdinal int64
	ContextBlock           string
	ContextSkipped         int
	reportedBlockOrdinal   int64
	sources                map[int64]*jarvisConsoleDependencies
	collectionSources      map[int64]*jarvisConsoleDependencies
}

func (c *JarvisConsoleContext) observeBlock(ordinal int64, code string) {
	if c.reportedBlockOrdinal < ordinal {
		c.reportedBlockOrdinal, c.ContextBlock = ordinal, code
	}
}

func (c *JarvisConsoleContext) blockContext(ordinal int64, code string) {
	if c.BlockedContextOrdinal < ordinal {
		c.BlockedContextOrdinal = ordinal
	}
	c.observeBlock(ordinal, code)
}

func (c *JarvisConsoleContext) blockResult(ordinal int64, dataset, code string) {
	c.blockContext(ordinal, code)
	if c.BlockedReleaseOrdinal == 0 && dataset == jarvisquery.DatasetDeliveryOutcomes {
		c.BlockedReleaseOrdinal = ordinal
	}
}

func (s storedJarvisConsoleTurn) contextProofBlock(current jarvisConsoleAuthorization) string {
	if claim := s.meta.CollectionClaim; claim != nil {
		switch {
		case claim.AuthzVersion != current.version:
			return "authz_version_changed"
		case claim.DeviceAuthority != current.snapshot.Device:
			return "scope_changed"
		case claim.OrganizationID != "":
			return "organization_denied"
		}
	}
	if s.version != current.version {
		return "authz_version_changed"
	}
	if s.meta.Scope.Device != current.snapshot.Device {
		return "scope_changed"
	}
	return "no_legacy_proof"
}

// Dependencies only accepts ordinals the store put into this exact window.
// No argument selects the whole window, for callers that disclose all entries.
func (c JarvisConsoleContext) Dependencies(ordinals ...int64) (JarvisConsoleSources, error) {
	discloseAll := len(ordinals) == 0
	if discloseAll {
		for _, turn := range c.Window {
			ordinals = append(ordinals, turn.Ordinal)
		}
	}
	return selectJarvisContextSources(c.sources, c.collectionSources, discloseAll, ordinals)
}

// CollectionDependencies returns only the verified collection authority at the
// selected ordinal(s), not adjacent complete-list references.
func (c JarvisConsoleContext) CollectionDependencies(ordinals ...int64) (JarvisConsoleSources, error) {
	if len(ordinals) == 0 {
		return JarvisConsoleSources{}, ErrJarvisDatasetForbidden
	}
	return selectJarvisContextSources(c.collectionSources, nil, false, ordinals)
}

func selectJarvisContextSources(primary, collections map[int64]*jarvisConsoleDependencies, discloseAll bool, ordinals []int64) (JarvisConsoleSources, error) {
	var deps *jarvisConsoleDependencies
	for _, ordinal := range ordinals {
		source, exists := primary[ordinal]
		if !exists {
			return JarvisConsoleSources{}, ErrJarvisDatasetForbidden
		}
		var err error
		if discloseAll {
			source, err = source.merge(collections[ordinal])
			if err != nil {
				return JarvisConsoleSources{}, err
			}
		}
		deps, err = deps.merge(source)
		if err != nil {
			return JarvisConsoleSources{}, err
		}
	}
	return JarvisConsoleSources{deps: deps}, nil
}

func jarvisConsoleContextDeviceID(id string) bool {
	return id != "" && id == strings.TrimSpace(id) && len(id) <= 100 && utf8.ValidString(id) && !strings.ContainsFunc(id, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

func (d *jarvisConsoleDependencies) recheck(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization) error {
	if d == nil {
		return nil
	}
	if !d.valid() {
		return ErrJarvisDatasetForbidden
	}
	if d.RequiresRelease && current.releaseUnavailable || d.RequiresMonitor && current.monitorUnavailable {
		return ErrRBACPolicyUnavailable
	}
	if !current.scope.Allowed() || current.snapshot.Device == "" ||
		d.RequiresRelease && current.snapshot.Release == "" || d.RequiresMonitor && current.snapshot.Monitor == "" ||
		d.RequiresOrganization && current.snapshot.Organization == "" || d.RequiresRemote && current.snapshot.Remote == "" {
		return ErrJarvisDatasetForbidden
	}
	for _, claim := range d.CollectionClaims {
		if err := claim.recheck(ctx, tx, current); err != nil {
			return err
		}
	}
	if len(d.DeviceIDs)+len(d.ReleaseTaskIDs) == 0 {
		return nil
	}
	// Reuse the query compiler's native device visibility predicate and the
	// reporting function that checks file ACLs and every member, including seed.
	scope := current.scope
	if d.RequiresMonitor {
		scope.Additional = append(scope.Additional, jarvisquery.NodeScope{Global: current.monitor.Global, Nodes: current.monitor.Nodes})
	}
	if d.RequiresRemote {
		scope.Additional = append(scope.Additional, jarvisquery.NodeScope{Global: current.remote.Global, Nodes: current.remote.Nodes})
	}
	statement := `WITH ` + jarvisScopeSelectors + `
		SELECT (SELECT count(*) = cardinality($5::text[])
			FROM (SELECT device_id AS id FROM reporting.device_current_v) d
			WHERE d.id = ANY($5::text[]) AND ` + jarvisScopeDevicePredicate + `)
		AND NOT EXISTS (SELECT 1 FROM unnest($6::uuid[]) AS t(id)
			WHERE NOT reporting.jarvis_release_task_visible_v2(t.id, $7::boolean, $8::jsonb))`
	// Empty sets are explicit arrays so they cannot bypass the count check.
	args := append(jarvisScopeArgs(scope), pq.Array(append([]string{}, d.DeviceIDs...)), pq.Array(append([]string{}, d.ReleaseTaskIDs...)))
	args = append(args, jarvisNodeArgs(current.release.Global, current.release.Nodes)...)
	var allowed bool
	if err := tx.QueryRowContext(ctx, statement, args...).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrJarvisDatasetForbidden
	}
	if len(d.Organizations) > 0 {
		scope.Additional = append(scope.Additional, jarvisquery.NodeScope{Global: current.organization.Global, Nodes: current.organization.Nodes})
		return d.recheckOrganizations(ctx, tx, scope)
	}
	return nil
}

func (d *jarvisConsoleDependencies) recheckOrganizations(ctx context.Context, tx *sql.Tx, scope jarvisquery.Scope) error {
	claims, err := json.Marshal(d.Organizations)
	if err != nil {
		return err
	}
	// For an explicitly scoped organization query, a device still in the
	// actor's broad scope can nevertheless have left the resolved subtree.
	// Match the same authorized membership and prefix used by M3.
	statement := jarvisScopeCTE + `
		SELECT NOT EXISTS (
			SELECT 1 FROM jsonb_to_recordset($5::jsonb) AS c(project_id text, org_node_id text, device_ids text[])
			CROSS JOIN LATERAL unnest(c.device_ids) AS ref(device_id)
			WHERE NOT EXISTS (
				SELECT 1 FROM scoped_memberships m WHERE m.device_id = ref.device_id AND m.project_id = c.project_id
				AND (c.org_node_id IS NULL OR EXISTS (
					SELECT 1 FROM generate_series(0, cardinality(m.path_keys)) AS prefix(depth)
					WHERE reporting.organization_node_id(m.project_id, m.path_keys[:prefix.depth], m.path_values[:prefix.depth]) = c.org_node_id
				))
			)
		)`
	var allowed bool
	if err := tx.QueryRowContext(ctx, statement, append(jarvisScopeArgs(scope), string(claims))...).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return ErrJarvisDatasetForbidden
	}
	return nil
}

func (s *PGStore) RecheckJarvisConsoleSources(ctx context.Context, actor JarvisAgentActor, threadID string, sources JarvisConsoleSources) error {
	if sources.deps == nil {
		return nil
	}
	tx, current, err := s.readJarvisConsoleTx(ctx, actor, threadID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := sources.deps.recheck(ctx, tx, current); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) JarvisConsoleContext(ctx context.Context, actor JarvisAgentActor, threadID string, beforeOrdinal int64) (JarvisConsoleContext, error) {
	out := JarvisConsoleContext{sources: make(map[int64]*jarvisConsoleDependencies),
		collectionSources: make(map[int64]*jarvisConsoleDependencies)}
	if beforeOrdinal < 1 || beforeOrdinal > jarvisConsoleMaxJSNumber {
		return out, ErrJarvisAgentInvalid
	}
	tx, current, err := s.readJarvisConsoleTx(ctx, actor, threadID)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// Draft cleanup changes state and preserves the reservation that defines
	// the boundary. A draft follows every turn already allocated at admission.
	out.DraftAfterOrdinal, err = jarvisConsoleDraftAfter(ctx, tx, threadID, beforeOrdinal)
	if err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND ordinal<$2 AND ordinal>$3 ORDER BY ordinal DESC LIMIT $4`,
		threadID, beforeOrdinal, out.DraftAfterOrdinal, jarvisConsoleContextScan)
	if err != nil {
		return out, err
	}
	entries, err := readJarvisConsoleEntries(rows)
	if err != nil {
		return out, err
	}
	collections := jarvisConsoleCollectionsEnabled(ctx)
	type explanationAnchor struct{ ordinal, source int64 }
	var explanations []explanationAnchor
	entriesByOrdinal := make(map[int64]storedJarvisConsoleTurn)
	if collections {
		for _, entry := range entries {
			entriesByOrdinal[entry.turn.Ordinal] = entry
		}
	}
	bytesUsed := 2 // JSON brackets.
	var windowDependencies *jarvisConsoleDependencies
	for _, entry := range entries {
		if len(out.Window) == jarvisquery.MaxContextTurns {
			break
		}
		turn := entry.turn
		if turn.Status == "failed" {
			// A finished question can supersede an earlier referent even if
			// it could not produce an executable query or any result rows.
			dataset := turn.DatasetID
			if dataset == "" {
				dataset = entry.meta.PlannerAudit.DatasetID
			}
			if turn.Kind == "query" || turn.Kind == "clarify" || turn.Kind == "remote_select" ||
				dataset == jarvisquery.DatasetDeliveryOutcomes {
				out.blockResult(turn.Ordinal, dataset, "failed_turn_barrier")
			}
			continue
		}
		if turn.Status != "completed" {
			continue
		}
		if (turn.Kind != "query" && turn.Kind != "clarify") || entry.needsRemote() {
			// Completed picker, remote clarification, and operations turns
			// break implicit inheritance without supplying model context.
			out.blockContext(turn.Ordinal, "failed_turn_barrier")
			continue
		}
		if turn.Query == nil {
			if turn.Kind == "query" && turn.DatasetID == jarvisquery.DatasetDevices {
				ordinal, valid := entry.explanationSourceOrdinal()
				anchor, exists := entriesByOrdinal[ordinal]
				if !collections || !valid || entry.visible(current).Masked || ordinal <= out.DraftAfterOrdinal ||
					!exists || anchor.meta.CollectionClaim == nil || !entry.meta.Sources.matchesCollection(*anchor.meta.CollectionClaim) {
					code := "no_anchor"
					if ordinal > 0 && ordinal <= out.DraftAfterOrdinal {
						code = "draft_barrier"
					} else if exists {
						code = anchor.contextProofBlock(current)
					}
					out.blockResult(turn.Ordinal, turn.DatasetID, code)
					continue
				}
				switch err := entry.meta.Sources.recheck(ctx, tx, current); err {
				case nil:
					explanations = append(explanations, explanationAnchor{turn.Ordinal, ordinal})
				case ErrJarvisDatasetForbidden:
					out.blockResult(turn.Ordinal, turn.DatasetID, anchor.contextProofBlock(current))
				case ErrRBACPolicyUnavailable:
					out.blockResult(turn.Ordinal, turn.DatasetID, "authority_unavailable")
				default:
					return JarvisConsoleContext{}, err
				}
				// An authorized explanation is transparent to the read window:
				// the original collection, not the prose, is the anchor.
				continue
			}
			// An unanswered ordinary clarification interrupts pronoun-free
			// inference. Explicit references retain their existing barriers.
			if turn.Kind == "clarify" && out.BlockedImplicitOrdinal == 0 {
				out.BlockedImplicitOrdinal = turn.Ordinal
				out.observeBlock(turn.Ordinal, "clarification_barrier")
			}
			continue
		}
		item, deps, collectionDeps, ok, err := entry.checkedContextTurn(ctx, tx, current, collections)
		if err != nil {
			return JarvisConsoleContext{}, err
		}
		if !ok {
			out.blockResult(turn.Ordinal, turn.DatasetID, entry.contextProofBlock(current))
			continue
		}
		if collections && entry.meta.CollectionClaim != nil && collectionDeps == nil {
			out.observeBlock(turn.Ordinal, entry.contextProofBlock(current))
		}
		payload := item
		if item.Summary != nil {
			payload.DeviceIDs, payload.TaskIDs = nil, nil
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return JarvisConsoleContext{}, err
		}
		size := len(raw)
		if len(out.Window) != 0 {
			size++
		}
		union, unionErr := windowDependencies.merge(deps)
		if unionErr == nil {
			union, unionErr = union.merge(collectionDeps)
		}
		if unionErr != nil || bytesUsed+size > jarvisquery.MaxContextBytes ||
			item.Summary != nil && len(raw) > jarvisquery.MaxCollectionContextBytes {
			// Keep the latest fitting suffix. Older, smaller candidates must
			// not introduce a gap or add unrelated source dependencies.
			code := "context_bytes"
			if unionErr != nil {
				code = "lineage_budget"
			}
			out.blockResult(turn.Ordinal, turn.DatasetID, code)
			break
		}
		// Validate the typed model vocabulary after the size cutoff, so an
		// individually oversized entry also terminates the window scan.
		if _, err := (jarvisquery.ContextWindow{item}).ModelJSON(); err != nil {
			out.blockResult(turn.Ordinal, turn.DatasetID, "no_legacy_proof")
			continue
		}
		bytesUsed += size
		windowDependencies = union
		out.Window = append(out.Window, item)
		out.sources[item.Ordinal] = deps
		if collectionDeps != nil {
			out.collectionSources[item.Ordinal] = collectionDeps
		}
	}
	for _, anchor := range explanations {
		if _, found := out.collectionSources[anchor.source]; !found {
			// Do not bypass a missing, denied, malformed, or out-of-budget
			// source and resolve a subsequent question against older data.
			out.blockContext(anchor.ordinal, "no_anchor")
		}
	}
	out.ContextSkipped = len(entries) - len(out.Window)
	slices.Reverse(out.Window)
	return out, tx.Commit()
}

// Recheck collection authority separately from ordered complete-list object
// references. Version-only drift must stop historical summaries, but may not
// weaken or unnecessarily disable the old independently rechecked List path.
func (s storedJarvisConsoleTurn) checkedContextTurn(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization,
	collections bool) (item jarvisquery.ContextTurn, legacyDeps, collectionDeps *jarvisConsoleDependencies, ok bool, err error) {
	recheck := func(deps *jarvisConsoleDependencies) (bool, error) {
		switch err := deps.recheck(ctx, tx, current); err {
		case nil:
			return true, nil
		case ErrJarvisDatasetForbidden, ErrRBACPolicyUnavailable:
			return false, nil
		default:
			return false, err
		}
	}
	if collections && s.meta.CollectionClaim != nil {
		var candidate *jarvisConsoleDependencies
		item, candidate, ok = s.collectionContextTurn(current)
		if ok {
			ok, err = recheck(candidate)
		}
		if err != nil {
			return item, nil, nil, false, err
		}
		if ok {
			collectionDeps = candidate
			if item.Action == jarvisquery.List && !*item.Summary.HasMore {
				legacy, deps, complete := s.contextTurn(current)
				if complete {
					allowed, err := recheck(deps)
					if err != nil {
						return item, nil, nil, false, err
					}
					if allowed {
						item.DeviceIDs, legacyDeps = legacy.DeviceIDs, deps
					}
				}
			}
			if len(item.DeviceIDs) == 0 {
				legacyDeps = collectionDeps
			}
			return item, legacyDeps, collectionDeps, true, nil
		}
		if s.turn.Query == nil || s.turn.Query.Action != jarvisquery.List {
			return item, nil, nil, false, nil
		}
	}
	item, legacyDeps, ok = s.contextTurn(current)
	if ok {
		ok, err = recheck(legacyDeps)
	}
	return item, legacyDeps, nil, ok, err
}

func readJarvisConsoleEntries(rows *sql.Rows) ([]storedJarvisConsoleTurn, error) {
	defer rows.Close()
	var entries []storedJarvisConsoleTurn
	for rows.Next() {
		entry, err := scanJarvisConsoleTurn(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (s storedJarvisConsoleTurn) contextTurn(current jarvisConsoleAuthorization) (jarvisquery.ContextTurn, *jarvisConsoleDependencies, bool) {
	var item jarvisquery.ContextTurn
	if s.visible(current).Masked || s.turn.Query == nil || s.turn.Query.DatasetID != s.turn.DatasetID || len(s.turn.Result) == 0 || s.turn.ObservedAt == nil {
		return item, nil, false
	}
	validated, err := jarvisquery.NewPlan(*s.turn.Query, current.scope)
	if err != nil {
		return item, nil, false
	}
	query := validated.Query()
	if query.DatasetID != jarvisquery.DatasetDevices && !jarvisquery.ValidateStep2Result(s.turn.Result, query, s.turn.ID) {
		return item, nil, false
	}

	release, monitor := s.datasetRequirements()
	dep := &jarvisConsoleDependencies{Version: 1, RequiresRelease: release, RequiresMonitor: monitor,
		RequiresOrganization: s.needsOrganization(parsedJarvisConsoleClarifyDisplay{}), RequiresRemote: s.needsRemote()}
	item = jarvisquery.ContextTurn{Ordinal: s.turn.Ordinal, DatasetID: query.DatasetID, DatasetVersion: query.DatasetVersion, Action: query.Action, Query: &query}

	// Declaring a filter never confers object access. Explicit device and task
	// references are checked even if that query happened to return no rows.
	var projectID, nodeID string
	for _, filter := range query.Filters {
		switch filter.Field {
		case "device_id":
			dep.DeviceIDs = append(dep.DeviceIDs, filter.Value)
		case "task_id":
			item.TaskIDs = append(item.TaskIDs, filter.Value)
		case "project_id":
			projectID = filter.Value
		case "org_node_id":
			nodeID = filter.Value
		case "platform", "status", "device_status", "outcome", "outcome_status", "severity", "fault_type", "resolved":
			item.Filters = append(item.Filters, filter)
		}
	}
	var result struct {
		jarvisquery.Result
		HasMore *bool `json:"has_more"`
	}
	if json.Unmarshal(s.turn.Result, &result) != nil || result.DatasetID != query.DatasetID ||
		result.DatasetVersion != query.DatasetVersion || result.MetricVersion != jarvisquery.MetricVersion ||
		result.QueryID != s.turn.ID || result.ResultStatus != "READY" || !result.ObservedAt.Equal(*s.turn.ObservedAt) ||
		result.Totals == nil || result.Rows == nil || result.HasMore == nil || *result.HasMore ||
		!slices.Equal(result.Filters, query.Filters) {
		return item, nil, false
	}
	if query.Action == jarvisquery.Aggregate {
		if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes && len(item.TaskIDs) != 1 {
			return item, nil, false
		}
		if s.meta.ContextDeviceIDs != nil {
			count, exists := result.Totals[jarvisquery.DeviceCount]
			if !exists || !validJarvisAggregateIDs(*s.meta.ContextDeviceIDs, count) {
				return item, nil, false
			}
			dep.DeviceIDs = mergeJarvisSourceIDs(dep.DeviceIDs, *s.meta.ContextDeviceIDs)
		} else if len(dep.DeviceIDs) != 1 {
			// An exact device filter covers every contribution even for an
			// older aggregate which predates the reporting proof.
			return item, nil, false
		}
	} else {
		total := jarvisquery.DeviceCount
		if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes {
			total = jarvisquery.OutcomeCount
		} else if query.DatasetID == jarvisquery.DatasetFaultEvents {
			total = jarvisquery.EventCount
		}
		count, exists := result.Totals[total]
		if !exists || count != int64(len(result.Rows)) || len(result.Rows) > query.Limit {
			return item, nil, false
		}
		for _, row := range result.Rows {
			deviceID, ok := row["device_id"].(string)
			if !ok || !jarvisConsoleContextDeviceID(deviceID) || len(dep.DeviceIDs) > 0 && deviceID != dep.DeviceIDs[0] {
				return item, nil, false
			}
			if !slices.Contains(item.DeviceIDs, deviceID) {
				item.DeviceIDs = append(item.DeviceIDs, deviceID)
			} else if query.DatasetID == jarvisquery.DatasetDevices || query.DatasetID == jarvisquery.DatasetDeviceHealth {
				return item, nil, false
			}
			if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes {
				taskID, ok := row["task_id"].(string)
				if !ok || !canonicalAccountUUID(taskID) ||
					len(query.Filters) > 0 && slices.ContainsFunc(query.Filters, func(f jarvisquery.Filter) bool {
						return f.Field == "task_id" && f.Value != taskID
					}) {
					return item, nil, false
				}
				if !slices.Contains(item.TaskIDs, taskID) {
					item.TaskIDs = append(item.TaskIDs, taskID)
				}
			}
		}
	}
	if query.DatasetID == jarvisquery.DatasetDeliveryOutcomes && len(item.TaskIDs) == 0 {
		return item, nil, false
	}
	dep.DeviceIDs = mergeJarvisSourceIDs(dep.DeviceIDs, item.DeviceIDs)
	dep.ReleaseTaskIDs = mergeJarvisSourceIDs(nil, item.TaskIDs)
	if projectID != "" {
		// Old empty organization snapshots do not establish a current
		// authorized path. Only reuse when the matched objects prove it.
		if len(dep.DeviceIDs) == 0 {
			return item, nil, false
		}
		dep.Organizations = []jarvisConsoleOrganizationClaim{{ProjectID: projectID, OrgNodeID: nodeID, DeviceIDs: dep.DeviceIDs}}
		var display struct {
			Organization *jarvisquery.Organization `json:"organization"`
		}
		if nodeID != "" && json.Unmarshal(s.turn.Display, &display) == nil && display.Organization != nil &&
			display.Organization.ProjectID == projectID && display.Organization.OrgNodeID == nodeID {
			item.Organization = display.Organization
		}
	}
	if len(dep.DeviceIDs)+len(dep.ReleaseTaskIDs) == 0 && !dep.RequiresRelease && !dep.RequiresMonitor && !dep.RequiresOrganization && !dep.RequiresRemote {
		dep = nil
	}
	provenance, err := s.meta.Sources.merge(dep)
	return item, provenance, err == nil
}

func validJarvisAggregateIDs(ids []string, count int64) bool {
	return ids != nil && len(ids) <= jarvisMaxContextContributors && int64(len(ids)) == count &&
		slices.IsSorted(ids) && len(slices.Compact(slices.Clone(ids))) == len(ids) &&
		!slices.ContainsFunc(ids, func(id string) bool { return !jarvisConsoleContextDeviceID(id) })
}

func jarvisConsoleAggregateProof(in JarvisConsoleCompletion) *[]string {
	if in.ContextDeviceIDs == nil || in.Query == nil || in.Query.Action != jarvisquery.Aggregate ||
		(in.Query.DatasetID != jarvisquery.DatasetDevices && in.Query.DatasetID != jarvisquery.DatasetDeliveryOutcomes) {
		return nil
	}
	var result jarvisquery.Result
	if json.Unmarshal(in.Result, &result) != nil || result.HasMore || result.DatasetID != in.Query.DatasetID {
		return nil
	}
	ids := slices.Clone(in.ContextDeviceIDs)
	slices.Sort(ids)
	count, exists := result.Totals[jarvisquery.DeviceCount]
	if !exists || !validJarvisAggregateIDs(ids, count) {
		return nil
	}
	return &ids
}
