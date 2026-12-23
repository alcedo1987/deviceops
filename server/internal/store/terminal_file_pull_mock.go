package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/google/uuid"
)

type mockTerminalFileIDKey struct {
	actor, op string
	key       [32]byte
}
type mockTerminalFileID struct {
	id      string
	digest  [32]byte
	expires time.Time
}
type mockTerminalFileRead struct {
	lease          TerminalFileReadLease
	actor, purpose string
	finished       bool
}
type mockTerminalFileGC struct {
	item TerminalFileGCItem
	due  time.Time
	done bool
}
type mockTerminalFileAudit struct {
	pullID string
	event  TerminalFileAuditEvent
}
type mockTerminalFiles struct {
	listings     map[string]TerminalFileListing
	jobs         map[string]TerminalFilePullJob
	selected     map[string][]TerminalFileEntry
	usedListings map[string]bool
	dispatch     map[string]terminalFileDispatch
	grants       map[string]terminalFileGrant
	receipts     map[string]map[uint32][32]byte
	idempotency  map[mockTerminalFileIDKey]mockTerminalFileID
	audit        []mockTerminalFileAudit
	reads        map[string]mockTerminalFileRead
	gc           map[string]mockTerminalFileGC
}

func (s *MockStore) terminalFileData() *mockTerminalFiles {
	if s.terminalFiles == nil {
		s.terminalFiles = &mockTerminalFiles{listings: map[string]TerminalFileListing{}, jobs: map[string]TerminalFilePullJob{},
			selected: map[string][]TerminalFileEntry{}, usedListings: map[string]bool{}, dispatch: map[string]terminalFileDispatch{},
			grants: map[string]terminalFileGrant{}, receipts: map[string]map[uint32][32]byte{},
			idempotency: map[mockTerminalFileIDKey]mockTerminalFileID{}, reads: map[string]mockTerminalFileRead{}, gc: map[string]mockTerminalFileGC{}}
	}
	return s.terminalFiles
}

func (s *MockStore) terminalFileActor(actorID string, write bool) (User, OrganizationScope, error) {
	u, err := s.mockTerminalPolicyActorLocked(actorID)
	if err != nil {
		return u, OrganizationScope{}, err
	}
	scope, err := terminalPolicyActorScope(u)
	if err == nil && write && !terminalFileWritable(u) {
		err = ErrTerminalPolicyForbidden
	}
	return u, scope, err
}
func (s *MockStore) terminalFileDevice(id string, scope OrganizationScope) (terminalFileDevice, error) {
	dev, err := s.getDeviceLocked(id)
	if err != nil {
		return terminalFileDevice{}, ErrTerminalPolicyDeviceNotFound
	}
	labels := make(map[string]string)
	for key, v := range s.deviceLabels[id] {
		labels[key] = v.Value
	}
	if !scope.AllowsLabels(labels) {
		_, has := labels["region"]
		legacy := !has && dev.Region != "" && slices.ContainsFunc(scope.Grants, func(g UserLabelGrant) bool {
			return g.Key == "region" && (g.Value == "" || g.Value == dev.Region)
		})
		if !legacy {
			return terminalFileDevice{}, ErrTerminalPolicyDeviceNotFound
		}
	}
	return terminalFileDevice{name: dev.Name, labels: labels}, nil
}
func (s *MockStore) terminalFilePolicy(deviceID, key string, labels map[string]string) (*TerminalFilePullPolicy, error) {
	dev, err := s.getDeviceLocked(deviceID)
	if err != nil {
		return nil, ErrTerminalPolicyDeviceNotFound
	}
	r, ok := s.terminalPolicies[TerminalPolicyPull][key]
	if !ok || r.deleted {
		return nil, ErrTerminalPolicyNotFound
	}
	p := r.item.(*TerminalFilePullPolicy)
	if !p.Enabled || string(capability.NormalizePlatform(dev.Platform)) != p.Platform {
		return nil, ErrTerminalPolicyNotFound
	}
	var registered []LabelValue
	if r.binding.projectID != nil && r.binding.pathNodeID != nil {
		registered = s.organizationPaths[*r.binding.projectID][*r.binding.pathNodeID]
	}
	if !filePullPolicyApplies(p, r.binding.projectID, r.binding.pathNodeID, registered, labels, s.projects, s.organizationDimensionsLocked()) {
		return nil, ErrTerminalPolicyNotFound
	}
	return p, nil
}
func (s *MockStore) terminalFileActiveEnrollment(deviceID string) error {
	r := s.enrollments[deviceID]
	if r.Status != EnrollmentStatusActive || r.DeviceToken == "" {
		return ErrStrictEnrollmentInactive
	}
	return nil
}
func (s *MockStore) terminalFilePullAuthority(j TerminalFilePullJob) error {
	_, scope, err := s.terminalFileActor(j.ActorID, true)
	if err != nil {
		return err
	}
	if err = s.terminalFileActiveEnrollment(j.DeviceID); err != nil {
		return err
	}
	dev, err := s.terminalFileDevice(j.DeviceID, scope)
	if err != nil {
		return err
	}
	p, err := s.terminalFilePolicy(j.DeviceID, j.PolicyID, dev.labels)
	if err != nil {
		return err
	}
	if p.Revision != j.PolicyRevision || terminalFilePolicyBytes(p) != j.MaxBytes {
		return ErrTerminalFilePolicyChanged
	}
	return nil
}
func (m *mockTerminalFiles) appendAudit(a terminalFileAuditWrite, now time.Time) {
	m.audit = append(m.audit, mockTerminalFileAudit{pullID: a.pullID, event: TerminalFileAuditEvent{
		EventID: int64(len(m.audit) + 1), OccurredAt: now, Action: a.action, ActorType: a.actorType,
		StageBefore: a.before, StageAfter: a.after, ReasonSummary: a.reason,
	}})
}

func (m *mockTerminalFiles) existing(actor, op, key string, digest [32]byte) (string, error) {
	if key == "" {
		return "", nil
	}
	item, ok := m.idempotency[mockTerminalFileIDKey{actor: actor, op: op, key: sha256.Sum256([]byte(key))}]
	if !ok {
		return "", nil
	}
	if item.digest != digest {
		return "", ErrTerminalFileIdempotencyConflict
	}
	return item.id, nil
}
func (m *mockTerminalFiles) remember(actor, op, key, id string, digest [32]byte, now time.Time) {
	if key == "" {
		return
	}
	m.idempotency[mockTerminalFileIDKey{actor: actor, op: op, key: sha256.Sum256([]byte(key))}] = mockTerminalFileID{
		id: id, digest: digest, expires: now.Add(24 * time.Hour)}
}
func cloneTerminalFileJob(j TerminalFilePullJob) TerminalFilePullJob {
	j.ExpectedSHA256, j.ArtifactSHA256, j.Manifest = slices.Clone(j.ExpectedSHA256), slices.Clone(j.ArtifactSHA256), slices.Clone(j.Manifest)
	copyInt := func(p *int64) *int64 {
		if p == nil {
			return nil
		}
		n := *p
		return &n
	}
	j.ExpectedSizeBytes, j.ArtifactSizeBytes = copyInt(j.ExpectedSizeBytes), copyInt(j.ArtifactSizeBytes)
	j.DispatchedAt, j.PackingAt, j.UploadingAt, j.ReadyAt = cloneAccountTime(j.DispatchedAt), cloneAccountTime(j.PackingAt), cloneAccountTime(j.UploadingAt), cloneAccountTime(j.ReadyAt)
	j.FailedAt, j.ExpiredAt, j.ExpiresAt, j.DeletedAt = cloneAccountTime(j.FailedAt), cloneAccountTime(j.ExpiredAt), cloneAccountTime(j.ExpiresAt), cloneAccountTime(j.DeletedAt)
	return j
}
func cloneTerminalFileListing(l TerminalFileListing) TerminalFileListing {
	l.Entries = slices.Clone(l.Entries)
	l.DispatchedAt = cloneAccountTime(l.DispatchedAt)
	return l
}

func (s *MockStore) CreateTerminalFileListing(ctx context.Context, req TerminalFileListingRequest) (TerminalFileListing, error) {
	var out TerminalFileListing
	req.Query = strings.TrimSpace(req.Query)
	if err := terminalFileListingRequest(req); err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(req.ActorID, true)
	if err != nil {
		return out, err
	}
	dev, err := s.terminalFileDevice(req.DeviceID, scope)
	if err != nil {
		return out, err
	}
	digest := terminalFileRequestDigest(req.DeviceID, req.PolicyID, req.Query)
	id, err := m.existing(actor.ID, "listing", req.IdempotencyKey, digest)
	if err != nil {
		return out, err
	}
	if id != "" {
		return cloneTerminalFileListing(m.listings[id]), nil
	}
	if req.Preflight != nil {
		if err := req.Preflight(); err != nil {
			return out, err
		}
	}
	if err = s.terminalFileActiveEnrollment(req.DeviceID); err != nil {
		return out, err
	}
	p, err := s.terminalFilePolicy(req.DeviceID, req.PolicyID, dev.labels)
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	for _, l := range m.listings {
		if l.DeviceID == req.DeviceID && (l.Status == "queued" || l.Status == "reading") {
			if l.DeadlineAt.After(now) && (l.ActorID != actor.ID || l.PolicyID != req.PolicyID) {
				return out, ErrTerminalFileQuotaExceeded
			}
			m.expireListing(l, now)
		}
	}
	out = TerminalFileListing{ListingID: uuid.NewString(), CommandID: uuid.NewString(), ActorID: actor.ID, DeviceID: req.DeviceID,
		PolicyID: p.ID, PolicyRevision: p.Revision, Status: "queued", Query: req.Query, CreatedAt: now,
		DeadlineAt: now.Add(TerminalFileListingLifetime), ExpiresAt: now.Add(TerminalFileListingLifetime), Entries: []TerminalFileEntry{}}
	m.listings[out.ListingID] = out
	m.dispatch[out.CommandID] = terminalFileDispatch{commandID: out.CommandID, kind: "list", listingID: out.ListingID, deviceID: out.DeviceID, state: "queued"}
	m.remember(actor.ID, "listing", req.IdempotencyKey, out.ListingID, digest, now)
	m.appendAudit(listingAudit(out, "human", actor.ID, "listing_requested", "", "queued", ""), now)
	return cloneTerminalFileListing(out), nil
}
func (s *MockStore) GetTerminalFileListing(ctx context.Context, actorID, deviceID, listingID string) (TerminalFileListing, error) {
	var out TerminalFileListing
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	_, scope, err := s.terminalFileActor(actorID, true)
	if err != nil {
		return out, err
	}
	l, ok := m.listings[listingID]
	if !ok || l.ActorID != actorID || l.DeviceID != deviceID {
		return out, ErrTerminalFileListingNotFound
	}
	dev, err := s.terminalFileDevice(deviceID, scope)
	if err != nil {
		return out, ErrTerminalFileListingNotFound
	}
	if terminalFileListingStale(l, time.Now()) {
		return out, ErrTerminalFileListingExpired
	}
	p, err := s.terminalFilePolicy(deviceID, l.PolicyID, dev.labels)
	if err != nil || p.Revision != l.PolicyRevision {
		return out, ErrTerminalFilePolicyChanged
	}
	return cloneTerminalFileListing(l), nil
}

func (s *MockStore) CreateTerminalFilePull(ctx context.Context, req TerminalFilePullRequest) (TerminalFilePullJob, error) {
	var out TerminalFilePullJob
	req, err := normalizedTerminalFilePull(req)
	if err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(req.ActorID, true)
	if err != nil {
		return out, err
	}
	dev, err := s.terminalFileDevice(req.DeviceID, scope)
	if err != nil {
		return out, err
	}
	digest := terminalFileRequestDigest(req.DeviceID, req.PolicyID, req.ListingID, req.EntryIDs, req.ZIP, req.Reason)
	id, err := m.existing(actor.ID, "pull", req.IdempotencyKey, digest)
	if err != nil {
		return out, err
	}
	if id != "" {
		return cloneTerminalFileJob(m.jobs[id]), nil
	}
	l, ok := m.listings[req.ListingID]
	if !ok || l.ActorID != actor.ID || l.DeviceID != req.DeviceID {
		return out, ErrTerminalFileListingNotFound
	}
	if l.PolicyID != req.PolicyID {
		return out, ErrTerminalFilePolicyChanged
	}
	if req.Preflight != nil {
		if err := req.Preflight(); err != nil {
			return out, err
		}
	}
	if err = s.terminalFileActiveEnrollment(req.DeviceID); err != nil {
		return out, err
	}
	p, err := s.terminalFilePolicy(req.DeviceID, req.PolicyID, dev.labels)
	if errors.Is(err, ErrTerminalPolicyNotFound) {
		err = ErrTerminalFilePolicyChanged
	}
	if err != nil {
		return out, err
	}
	now := time.Now().UTC()
	if terminalFileListingStale(l, now) {
		return out, ErrTerminalFileListingExpired
	}
	if l.Status != "ready" || m.usedListings[l.ListingID] {
		return out, ErrTerminalFileInvalidState
	}
	if l.PolicyID != p.ID || l.PolicyRevision != p.Revision {
		return out, ErrTerminalFilePolicyChanged
	}
	maxBytes := terminalFilePolicyBytes(p)
	chosen, err := terminalFileSelectEntries(l.Entries, req.EntryIDs, maxBytes)
	if err != nil {
		return out, err
	}
	count := 0
	var stale []TerminalFilePullJob
	for _, j := range m.jobs {
		if j.DeletedAt != nil || !terminalFileActive(j.Stage) || (j.DeviceID != req.DeviceID && j.ActorID != actor.ID) {
			continue
		}
		if terminalFileMockPullDeadlineElapsed(j, m.grants[j.PullID], now) {
			stale = append(stale, j)
			continue
		}
		if j.DeviceID == req.DeviceID {
			return out, ErrTerminalFileQuotaExceeded
		}
		if j.ActorID == actor.ID {
			count++
		}
	}
	if count >= 2 {
		return out, ErrTerminalFileQuotaExceeded
	}
	// The PostgreSQL transaction rolls back provisional expirations if a
	// fresh job still occupies the quota. Apply them here with the new pull.
	slices.SortFunc(stale, func(a, b TerminalFilePullJob) int { return cmp.Compare(a.PullID, b.PullID) })
	for _, j := range stale {
		m.expireJob(j, now)
	}
	out = TerminalFilePullJob{PullID: uuid.NewString(), CommandID: uuid.NewString(), ListingID: l.ListingID, DeviceID: req.DeviceID,
		DeviceName: dev.name, ActorID: actor.ID, Actor: actor.Username, PolicyID: p.ID, PolicyRevision: p.Revision, PolicyName: p.Name,
		Encoding: "raw", Reason: req.Reason, Stage: "sent", StageVersion: 1, MaxBytes: maxBytes, CreatedAt: now,
		DeadlineAt: now.Add(TerminalFileJobLifetime), RetentionHours: p.RetentionHours}
	if req.ZIP {
		out.Encoding = "zip"
	}
	m.jobs[out.PullID], m.selected[out.PullID], m.usedListings[l.ListingID] = out, chosen, true
	m.dispatch[out.CommandID] = terminalFileDispatch{commandID: out.CommandID, kind: "pull", pullID: out.PullID, deviceID: out.DeviceID, state: "queued"}
	m.remember(actor.ID, "pull", req.IdempotencyKey, out.PullID, digest, now)
	m.appendAudit(pullAudit(out, "human", actor.ID, "pull_requested", "", "sent", out.Reason), now)
	return cloneTerminalFileJob(out), nil
}

func (s *MockStore) GetTerminalFilePull(ctx context.Context, actorID, pullID string) (TerminalFilePullJob, error) {
	var out TerminalFilePullJob
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(actorID, false)
	if err != nil {
		return out, err
	}
	j, ok := m.jobs[pullID]
	if !ok || j.DeletedAt != nil {
		return out, ErrTerminalFilePullNotFound
	}
	dev, err := s.terminalFileDevice(j.DeviceID, scope)
	if err != nil {
		return out, ErrTerminalFilePullNotFound
	}
	org, _ := terminalFileOrgProjection(dev.labels, scope, s.projects, s.organizationDimensionsLocked(), "")
	return cloneTerminalFileJob(terminalFileProjectJob(j, dev, actor, org, time.Now().UTC())), nil
}
func (s *MockStore) ListTerminalFilePulls(ctx context.Context, actorID string, q TerminalFilePullQuery) (TerminalFilePullPage, error) {
	q, err := normalizedTerminalFilePullQuery(q)
	out := TerminalFilePullPage{Items: []TerminalFilePullJob{}, Page: q.Page, PageSize: q.PageSize, ServerNow: time.Now().UTC()}
	if err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(actorID, false)
	if err != nil {
		return out, err
	}
	dims := s.organizationDimensionsLocked()
	activeQuery := q
	activeQuery.Stage = ""
	for _, j := range m.jobs {
		if j.DeletedAt != nil {
			continue
		}
		dev, err := s.terminalFileDevice(j.DeviceID, scope)
		if err != nil {
			continue
		}
		org, ok := terminalFileOrgProjection(dev.labels, scope, s.projects, dims, q.OrgNodeID)
		if !ok {
			continue
		}
		j = terminalFileProjectJob(j, dev, actor, org, out.ServerNow)
		out.HasActive = out.HasActive || (terminalFileActive(j.Stage) && terminalFileJobMatches(j, activeQuery))
		if !terminalFileJobMatches(j, q) {
			continue
		}
		out.Items = append(out.Items, cloneTerminalFileJob(j))
	}
	slices.SortFunc(out.Items, func(a, b TerminalFilePullJob) int {
		if d := b.CreatedAt.Compare(a.CreatedAt); d != 0 {
			return d
		}
		return cmp.Compare(b.PullID, a.PullID)
	})
	out.Total = len(out.Items)
	out.Items = terminalPolicyPageSlice(out.Items, TerminalPolicyQuery{Page: q.Page, PageSize: q.PageSize})
	return out, nil
}
func (s *MockStore) ListTerminalFilePullAudit(ctx context.Context, actorID, pullID string, page, pageSize int) (TerminalFileAuditPage, error) {
	q, err := normalizedTerminalFilePullQuery(TerminalFilePullQuery{Page: page, PageSize: pageSize})
	out := TerminalFileAuditPage{Items: []TerminalFileAuditEvent{}, Page: q.Page, PageSize: q.PageSize}
	if err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(actorID, false)
	if err != nil {
		return out, err
	}
	j, ok := m.jobs[pullID]
	if !ok {
		return out, ErrTerminalFilePullNotFound
	}
	if _, err := s.terminalFileDevice(j.DeviceID, scope); err != nil && (!scope.Global || actor.Role != "admin") {
		return out, ErrTerminalFilePullNotFound
	}
	for _, row := range m.audit {
		if row.pullID == pullID {
			out.Items = append(out.Items, row.event)
		}
	}
	out.Total = len(out.Items)
	out.Items = terminalPolicyPageSlice(out.Items, TerminalPolicyQuery{Page: q.Page, PageSize: q.PageSize})
	return out, nil
}

func (s *MockStore) ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error) {
	if !terminalFileID(generation) {
		return nil, ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := s.terminalFileData()
	now := time.Now().UTC()
	queued := []terminalFileDispatch{}
	for _, d := range m.dispatch {
		if d.deviceID == deviceID && d.state == "queued" {
			queued = append(queued, d)
		}
	}
	at := func(d terminalFileDispatch) time.Time {
		if d.kind == "list" {
			return m.listings[d.listingID].CreatedAt
		}
		return m.jobs[d.pullID].CreatedAt
	}
	slices.SortFunc(queued, func(a, b terminalFileDispatch) int {
		if d := at(a).Compare(at(b)); d != 0 {
			return d
		}
		return cmp.Compare(a.commandID, b.commandID)
	})
	if len(queued) == 0 {
		return nil, nil
	}
	d := queued[0]
	list, job := m.listings[d.listingID], m.jobs[d.pullID]
	var actorID, policyID string
	var revision int64
	if d.kind == "list" {
		if terminalFileListingStale(list, now) {
			m.expireListing(list, now)
			return nil, nil
		}
		actorID, policyID, revision = list.ActorID, list.PolicyID, list.PolicyRevision
	} else {
		if !job.DeadlineAt.After(now) {
			m.expireJob(job, now)
			return nil, nil
		}
		actorID, policyID, revision = job.ActorID, job.PolicyID, job.PolicyRevision
	}
	if err := s.terminalFileActiveEnrollment(deviceID); err != nil {
		return nil, err
	}
	_, scope, err := s.terminalFileActor(actorID, true)
	var policy *TerminalFilePullPolicy
	if err == nil {
		var dev terminalFileDevice
		dev, err = s.terminalFileDevice(deviceID, scope)
		if err == nil {
			policy, err = s.terminalFilePolicy(deviceID, policyID, dev.labels)
		}
	}
	if err != nil || policy.Revision != revision {
		m.blockDispatch(d, list, job, now, "AUTHORITY_CHANGED")
		return nil, nil
	}
	if d.kind == "pull" {
		list = m.listings[job.ListingID]
		if list.Status != "ready" || terminalFileListingStale(list, now) {
			m.blockDispatch(d, list, job, now, "LISTING_EXPIRED")
			return nil, nil
		}
	}
	d.state, d.generation, d.reservedAt = "reserved", generation, &now
	if d.kind == "list" {
		list.Status, list.ExpiresAt = "reading", now.Add(TerminalFileEntryLifetime)
		m.dispatch[d.commandID], m.listings[list.ListingID] = d, list
		m.appendAudit(listingAudit(list, "system", "dispatch", "dispatch_reserved", "queued", "reading", ""), now)
		return wireTerminalListing(list, policy), nil
	}
	grant, credential, err := terminalFileFreshGrant(job.PullID, deviceID, job.MaxBytes, now, job.DeadlineAt)
	if err != nil {
		return nil, err
	}
	m.dispatch[d.commandID], m.grants[job.PullID] = d, grant
	m.appendAudit(pullAudit(job, "system", "dispatch", "dispatch_reserved", job.Stage, job.Stage, ""), now)
	return wireTerminalPull(job, policy, m.selected[job.PullID], grant, credential), nil
}

func (m *mockTerminalFiles) blockDispatch(d terminalFileDispatch, l TerminalFileListing, j TerminalFilePullJob, now time.Time, code string) {
	d.state = "blocked"
	m.dispatch[d.commandID] = d
	if d.kind == "list" {
		old := l.Status
		l.Status, l.ErrorCode = "failed", code
		m.listings[l.ListingID] = l
		m.appendAudit(listingAudit(l, "system", "dispatch", "dispatch_blocked", old, "failed", code), now)
		return
	}
	m.failJob(j, now, code, false)
	m.appendAudit(pullAudit(j, "system", "dispatch", "dispatch_blocked", j.Stage, "failed", code), now)
}
func (m *mockTerminalFiles) dispatched(d terminalFileDispatch, now time.Time) {
	if d.kind == "list" {
		l := m.listings[d.listingID]
		if l.DispatchedAt == nil {
			l.DispatchedAt = &now
		}
		l.StreamGeneration = d.generation
		m.listings[d.listingID] = l
	} else {
		j := m.jobs[d.pullID]
		if j.DispatchedAt == nil {
			j.DispatchedAt = &now
		}
		m.jobs[d.pullID] = j
	}
}
func (s *MockStore) FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID, outcome string) error {
	if !terminalFileID(commandID) || !terminalFileID(generation) || (outcome != "sent" && outcome != "delivery_uncertain" && outcome != "blocked") {
		return ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	d, ok := m.dispatch[commandID]
	if !ok {
		return ErrTerminalFileDispatchConflict
	}
	if d.deviceID != deviceID {
		return ErrTerminalFileDispatchTarget
	}
	if d.generation != generation || d.state != "reserved" {
		return ErrTerminalFileDispatchConflict
	}
	list, job := m.listings[d.listingID], m.jobs[d.pullID]
	now := time.Now().UTC()
	if outcome == "blocked" {
		m.blockDispatch(d, list, job, now, "DELIVERY_BLOCKED")
		return nil
	}
	d.state = outcome
	m.dispatch[commandID] = d
	action := outcome
	if outcome == "sent" {
		action = "dispatched"
		m.dispatched(d, now)
	}
	if d.kind == "list" {
		m.appendAudit(listingAudit(list, "system", "dispatch", action, list.Status, list.Status, ""), now)
	} else {
		m.appendAudit(pullAudit(job, "system", "dispatch", action, job.Stage, job.Stage, ""), now)
	}
	return nil
}

func (s *MockStore) RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult,
	digest [32]byte, validate TerminalFileReceiptValidator) error {
	if result.GetDeviceId() != deviceID {
		return ErrTerminalFileDispatchTarget
	}
	if !terminalFileID(result.GetCommandId()) || !terminalFileID(generation) || validate == nil {
		return ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	d, ok := m.dispatch[result.GetCommandId()]
	if !ok {
		return ErrTerminalFileDispatchConflict
	}
	if d.deviceID != deviceID {
		return ErrTerminalFileDispatchTarget
	}
	if d.generation != generation || (d.state != "reserved" && d.state != "sent" && d.state != "delivery_uncertain") {
		return ErrTerminalFileDispatchConflict
	}
	now := time.Now().UTC()
	list, job := m.listings[d.listingID], m.jobs[d.pullID]
	if err := s.terminalFileActiveEnrollment(deviceID); err != nil {
		return err
	}
	actorID, policyID, revision := job.ActorID, job.PolicyID, job.PolicyRevision
	if d.kind == "list" {
		actorID, policyID, revision = list.ActorID, list.PolicyID, list.PolicyRevision
	}
	_, scope, err := s.terminalFileActor(actorID, true)
	if err != nil {
		return ErrTerminalFileDispatchConflict
	}
	dev, err := s.terminalFileDevice(deviceID, scope)
	if err != nil {
		return ErrTerminalFileDispatchConflict
	}
	policy, err := s.terminalFilePolicy(deviceID, policyID, dev.labels)
	if err != nil || policy.Revision != revision {
		return ErrTerminalFileDispatchConflict
	}
	seq := result.GetTerminalFile().GetSeq()
	if old, ok := m.receipts[d.commandID][seq]; ok {
		if old == digest {
			return nil
		}
		return ErrTerminalFileDispatchConflict
	}
	if d.kind == "list" {
		if list.Status != "reading" || !list.DeadlineAt.After(now) {
			return ErrTerminalFileDispatchConflict
		}
		if err := validate(wireTerminalListing(list, policy), nil, result); err != nil {
			return err
		}
		r := result.GetTerminalFile().GetListing()
		if r == nil || len(r.GetEntries()) > 200 {
			return ErrTerminalFileDispatchConflict
		}
		list.ErrorCode = terminalFileReceiptError(r.GetError())
		list.Status = "ready"
		if list.ErrorCode != "" {
			list.Status = "failed"
		}
		list.Truncated, list.Entries = r.GetTruncated(), storeTerminalEntries(r.GetEntries())
		slices.SortFunc(list.Entries, func(a, b TerminalFileEntry) int {
			if d := cmp.Compare(a.Name, b.Name); d != 0 {
				return d
			}
			return cmp.Compare(a.EntryID, b.EntryID)
		})
		m.listings[list.ListingID] = list
		m.appendAudit(listingAudit(list, "device", deviceID, "listing_"+list.Status, "reading", list.Status, list.ErrorCode), now)
	} else {
		r := result.GetTerminalFile().GetPull()
		ack := r.GetPhase() == v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED
		if job.DeletedAt != nil || !job.DeadlineAt.After(now) || (!terminalFileActive(job.Stage) && !(ack && job.Stage == "ready")) {
			return ErrTerminalFileDispatchConflict
		}
		grant, ok := m.grants[job.PullID]
		if !ok {
			return ErrInvalidUploadGrant
		}
		entries := m.selected[job.PullID]
		if err := validate(wireTerminalPull(job, policy, entries, grant, ""), terminalFilePriorReceipt(job, grant), result); err != nil {
			return err
		}
		old := job.Stage
		var action, code string
		switch r.GetPhase() {
		case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING:
			if job.Stage != "sent" {
				return ErrTerminalFileDispatchConflict
			}
			job.Stage, job.PackingAt, job.StageVersion = "packing", &now, job.StageVersion+1
			action = "packing"
		case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED:
			if job.Stage != "packing" || job.ExpectedSizeBytes != nil {
				return ErrTerminalFileDispatchConflict
			}
			job.Manifest = storeTerminalEntries(r.GetManifest())
			if !terminalFileManifestMatches(entries, job.Manifest) {
				return ErrTerminalFileEntryChanged
			}
			n := int64(r.GetBytes())
			job.ExpectedSizeBytes, job.ExpectedSHA256 = &n, slices.Clone(r.GetSha256())
			job.StageVersion++
			action = "upload_prepared"
		case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED:
			if job.Stage != "ready" {
				return ErrTerminalFileDispatchConflict
			}
			action = "upload_acknowledged"
		case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_FAILED:
			action, code = "failed", terminalFileReceiptError(r.GetError())
			m.failJob(job, now, code, false)
			job = m.jobs[job.PullID]
		default:
			return ErrTerminalFileDispatchConflict
		}
		job.LastReceiptSeq = int(seq)
		m.jobs[job.PullID] = job
		m.appendAudit(pullAudit(job, "device", deviceID, action, old, job.Stage, code), now)
	}
	m.dispatched(d, now)
	if m.receipts[d.commandID] == nil {
		m.receipts[d.commandID] = map[uint32][32]byte{}
	}
	m.receipts[d.commandID][seq] = digest
	return nil
}

func (s *MockStore) ClaimTerminalFileUpload(ctx context.Context, req TerminalFileUploadRequest) (TerminalFileUploadClaim, error) {
	var out TerminalFileUploadClaim
	if !terminalFileID(req.PullID) || req.SizeBytes < 0 {
		return out, ErrInvalidUploadGrant
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	j, ok := m.jobs[req.PullID]
	g, grantOK := m.grants[req.PullID]
	now := time.Now().UTC()
	if !ok || !grantOK || !terminalFileGrantMatches(g, req) || !g.expiresAt.After(now) || !j.DeadlineAt.After(now) ||
		g.maxBytes != j.MaxBytes || g.state == "expired" || (g.state == "revoked" && g.claimedAt == nil) {
		return out, ErrInvalidUploadGrant
	}
	if err := s.terminalFilePullAuthority(j); err != nil {
		return out, ErrInvalidUploadGrant
	}
	if g.state != "issued" {
		return out, ErrUploadGrantUsed
	}
	if j.DeletedAt != nil || j.Stage != "packing" || j.ExpectedSizeBytes == nil || len(j.ExpectedSHA256) != 32 || len(j.Manifest) == 0 {
		return out, ErrTerminalFileInvalidState
	}
	if req.SizeBytes > g.maxBytes {
		m.failJob(j, now, "SIZE_LIMIT_EXCEEDED", true)
		return out, ErrTerminalFileSizeLimit
	}
	if *j.ExpectedSizeBytes != req.SizeBytes {
		return out, ErrTerminalFileSizeMismatch
	}
	if !bytes.Equal(j.ExpectedSHA256, req.SHA256[:]) {
		return out, ErrTerminalFileDigestMismatch
	}
	g.state, g.claimedAt = "in_use", &now
	j.Stage, j.UploadingAt, j.ObjectKey, j.StageVersion = "uploading", &now, uuid.NewString(), j.StageVersion+1
	m.grants[j.PullID], m.jobs[j.PullID] = g, j
	deadline := minTerminalTime(g.expiresAt, j.DeadlineAt)
	m.enqueueGC(j.ObjectKey, j.PullID, deadline)
	m.appendAudit(pullAudit(j, "device", j.DeviceID, "upload_claimed", "packing", "uploading", ""), now)
	return TerminalFileUploadClaim{Job: cloneTerminalFileJob(j), AttemptID: g.attemptID, ObjectKey: j.ObjectKey, Deadline: deadline}, nil
}
func (s *MockStore) FinalizeTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, identity string) (TerminalFilePullJob, error) {
	var out TerminalFilePullJob
	if !validTerminalFileClaim(claim) || identity == "" || !terminalFileSafeText(identity, 256) {
		return out, ErrTerminalFileInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	j, ok := m.jobs[claim.Job.PullID]
	if !ok {
		return out, ErrTerminalFilePullNotFound
	}
	if j.DeviceID != claim.Job.DeviceID {
		return out, ErrInvalidUploadGrant
	}
	if err := s.terminalFilePullAuthority(j); err != nil {
		return out, ErrInvalidUploadGrant
	}
	g, ok := m.grants[j.PullID]
	if !ok {
		return out, ErrInvalidUploadGrant
	}
	now := time.Now().UTC()
	if !g.expiresAt.After(now) || !j.DeadlineAt.After(now) {
		return out, ErrTerminalFilePullExpired
	}
	if j.DeletedAt != nil || !matchingTerminalFileClaim(j, g, claim) || g.state != "in_use" || j.Stage != "uploading" {
		return out, ErrTerminalFileInvalidState
	}
	g.state = "consumed"
	expires := now.Add(time.Duration(j.RetentionHours) * time.Hour)
	j.Stage, j.StageVersion, j.ObjectIdentity, j.ReadyAt, j.ExpiresAt = "ready", j.StageVersion+1, identity, &now, &expires
	j.ArtifactSizeBytes, j.ArtifactSHA256 = j.ExpectedSizeBytes, j.ExpectedSHA256
	m.grants[j.PullID], m.jobs[j.PullID] = g, j
	m.enqueueGC(j.ObjectKey, j.PullID, expires)
	m.appendAudit(pullAudit(j, "device", j.DeviceID, "ready", "uploading", "ready", ""), now)
	return cloneTerminalFileJob(terminalFileProjectJob(j, terminalFileDevice{}, User{}, "", now)), nil
}
func (s *MockStore) FailTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, code string) error {
	if !validTerminalFileClaim(claim) {
		return ErrTerminalFileInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	j, ok := m.jobs[claim.Job.PullID]
	g, grantOK := m.grants[claim.Job.PullID]
	if !ok {
		return ErrTerminalFilePullNotFound
	}
	if !grantOK {
		return ErrInvalidUploadGrant
	}
	if !matchingTerminalFileClaim(j, g, claim) {
		return ErrTerminalFileInvalidState
	}
	if j.Stage == "uploading" && g.state == "in_use" {
		now := time.Now().UTC()
		if !j.DeadlineAt.After(now) || !g.expiresAt.After(now) {
			m.expireJob(j, now)
		} else {
			m.failJob(j, now, terminalFileFailureCode(code), true)
		}
	}
	return nil
}

func (m *mockTerminalFiles) failJob(j TerminalFilePullJob, now time.Time, code string, audit bool) {
	if !terminalFileActive(j.Stage) {
		return
	}
	old := j.Stage
	j.Stage, j.ErrorCode, j.FailedAt, j.StageVersion = "failed", code, &now, j.StageVersion+1
	m.jobs[j.PullID] = j
	if g, ok := m.grants[j.PullID]; ok && (g.state == "issued" || g.state == "in_use") {
		g.state = "revoked"
		m.grants[j.PullID] = g
	}
	m.enqueueGC(j.ObjectKey, j.PullID, now)
	if audit {
		m.appendAudit(pullAudit(j, "system", "terminal-file", "failed", old, j.Stage, code), now)
	}
}
func (m *mockTerminalFiles) expireListing(l TerminalFileListing, now time.Time) {
	if l.Status == "expired" {
		return
	}
	old := l.Status
	l.Status, l.ErrorCode, l.Entries = "expired", "DEADLINE_EXCEEDED", []TerminalFileEntry{}
	m.listings[l.ListingID] = l
	d := m.dispatch[l.CommandID]
	if d.state == "queued" {
		d.state = "blocked"
		m.dispatch[l.CommandID] = d
	}
	m.appendAudit(listingAudit(l, "system", "terminal-file", "listing_expired", old, l.Status, "DEADLINE_EXCEEDED"), now)
}
func (m *mockTerminalFiles) expireJob(j TerminalFilePullJob, now time.Time) {
	if j.DeletedAt != nil || j.Stage == "expired" || j.Stage == "failed" {
		return
	}
	old := j.Stage
	j.Stage, j.ExpiredAt, j.StageVersion = "expired", &now, j.StageVersion+1
	m.jobs[j.PullID] = j
	if g, ok := m.grants[j.PullID]; ok && (g.state == "issued" || g.state == "in_use") {
		g.state = "expired"
		m.grants[j.PullID] = g
	}
	d := m.dispatch[j.CommandID]
	if d.state == "queued" {
		d.state = "blocked"
		m.dispatch[j.CommandID] = d
	}
	m.enqueueGC(j.ObjectKey, j.PullID, now)
	m.appendAudit(pullAudit(j, "system", "terminal-file", "expired", old, j.Stage, ""), now)
}

func terminalFileMockPullDeadlineElapsed(j TerminalFilePullJob, g terminalFileGrant, now time.Time) bool {
	return !j.DeadlineAt.After(now) || ((g.state == "issued" || g.state == "in_use") && !g.expiresAt.After(now))
}
func (s *MockStore) DeleteTerminalFilePull(ctx context.Context, actorID, pullID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(actorID, true)
	if err != nil {
		return err
	}
	j, ok := m.jobs[pullID]
	if !ok {
		return ErrTerminalFilePullNotFound
	}
	if _, err := s.terminalFileDevice(j.DeviceID, scope); err != nil {
		return ErrTerminalFilePullNotFound
	}
	if j.DeletedAt != nil {
		return nil
	}
	now := time.Now().UTC()
	if terminalFileProjectJob(j, terminalFileDevice{}, actor, "", now).Stage == "expired" && j.Stage != "expired" {
		m.expireJob(j, now)
		j = m.jobs[pullID]
	}
	if j.Stage != "ready" && j.Stage != "failed" && j.Stage != "expired" {
		return ErrTerminalFileInvalidState
	}
	j.DeletedAt, j.StageVersion = &now, j.StageVersion+1
	m.jobs[pullID] = j
	m.enqueueGC(j.ObjectKey, j.PullID, now)
	m.appendAudit(pullAudit(j, "human", actorID, "deleted", j.Stage, j.Stage, ""), now)
	return nil
}

func (s *MockStore) AcquireTerminalFileRead(ctx context.Context, actorID, pullID, purpose string) (TerminalFileReadLease, error) {
	var out TerminalFileReadLease
	if purpose != "preview" && purpose != "download" {
		return out, ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := s.terminalFileData()
	actor, scope, err := s.terminalFileActor(actorID, true)
	if err != nil {
		return out, err
	}
	j, ok := m.jobs[pullID]
	if !ok || j.DeletedAt != nil {
		return out, ErrTerminalFilePullNotFound
	}
	dev, err := s.terminalFileDevice(j.DeviceID, scope)
	if err != nil {
		return out, ErrTerminalFilePullNotFound
	}
	now := time.Now().UTC()
	projected := terminalFileProjectJob(j, dev, actor, "", now)
	if projected.Stage == "expired" {
		return out, ErrTerminalFilePullExpired
	}
	if j.Stage != "ready" || j.ObjectKey == "" || j.ObjectIdentity == "" {
		return out, ErrTerminalFileInvalidState
	}
	out = TerminalFileReadLease{Job: cloneTerminalFileJob(projected), AttemptID: uuid.NewString(), ExpiresAt: now.Add(TerminalFileReadLifetime)}
	m.reads[out.AttemptID] = mockTerminalFileRead{lease: out, actor: actorID, purpose: purpose}
	m.appendAudit(pullAudit(j, "human", actorID, "read_authorized", "ready", "ready", purpose), now)
	return out, nil
}
func (s *MockStore) FinishTerminalFileRead(ctx context.Context, attemptID, outcome string) error {
	if !terminalFileID(attemptID) {
		return ErrTerminalFileInvalidTarget
	}
	switch outcome {
	case "complete", "cancelled", "unavailable":
	default:
		return ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	r, ok := m.reads[attemptID]
	if !ok || r.finished {
		return nil
	}
	r.finished = true
	m.reads[attemptID] = r
	j := m.jobs[r.lease.Job.PullID]
	m.appendAudit(pullAudit(j, "human", r.actor, "read_"+outcome, j.Stage, j.Stage, r.purpose), time.Now().UTC())
	return nil
}

func (m *mockTerminalFiles) enqueueGC(key, pullID string, due time.Time) {
	if key == "" {
		return
	}
	g := m.gc[key]
	if g.done || g.item.LeaseID != "" {
		return
	}
	g.item.ObjectKey, g.item.PullID, g.due = key, pullID, due
	m.gc[key] = g
}
func (s *MockStore) ExpireTerminalFiles(ctx context.Context, limit int) error {
	if limit < 1 || limit > 200 {
		return ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	now := time.Now().UTC()
	var listings, jobs []string
	for id, l := range m.listings {
		if l.Status != "expired" && terminalFileListingStale(l, now) {
			listings = append(listings, id)
		}
	}
	for id, j := range m.jobs {
		if j.DeletedAt != nil {
			continue
		}
		if (j.Stage == "ready" && j.ExpiresAt != nil && !j.ExpiresAt.After(now)) ||
			terminalFileActive(j.Stage) && terminalFileMockPullDeadlineElapsed(j, m.grants[id], now) {
			jobs = append(jobs, id)
		}
	}
	slices.Sort(listings)
	slices.Sort(jobs)
	for _, id := range listings[:min(len(listings), limit)] {
		m.expireListing(m.listings[id], now)
	}
	for _, id := range jobs[:min(len(jobs), limit)] {
		m.expireJob(m.jobs[id], now)
	}
	for key, item := range m.idempotency {
		l := m.listings[item.id]
		if !item.expires.After(now) && l.Status != "queued" && l.Status != "reading" && !terminalFileActive(m.jobs[item.id].Stage) {
			delete(m.idempotency, key)
		}
	}
	before := now.Add(-24 * time.Hour)
	removed := 0
	for id, d := range m.dispatch {
		listing := m.listings[d.listingID]
		job := m.jobs[d.pullID]
		oldListing := d.kind == "list" && listing.Status == "expired" && !listing.ExpiresAt.After(before)
		oldPull := d.kind == "pull" && !job.CreatedAt.After(before) &&
			(job.Stage == "ready" || job.Stage == "failed" || job.Stage == "expired")
		if !oldListing && !oldPull {
			continue
		}
		delete(m.receipts, id)
		delete(m.dispatch, id)
		if oldListing {
			delete(m.listings, listing.ListingID)
			delete(m.usedListings, listing.ListingID)
		}
		removed++
		if removed == limit {
			break
		}
	}
	removed = 0
	for id, read := range m.reads {
		if !read.lease.ExpiresAt.After(before) {
			delete(m.reads, id)
			removed++
			if removed == limit {
				break
			}
		}
	}
	return nil
}
func (s *MockStore) LeaseTerminalFileGC(ctx context.Context, limit int, duration time.Duration) ([]TerminalFileGCItem, error) {
	if limit < 1 || limit > 200 || duration <= 0 || duration > 10*time.Minute {
		return nil, ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := s.terminalFileData()
	now := time.Now().UTC()
	var keys []string
	for key, g := range m.gc {
		if g.done || g.due.After(now) || (g.item.LeaseID != "" && g.item.LeaseUntil.After(now)) {
			continue
		}
		j := m.jobs[g.item.PullID]
		if j.DeletedAt == nil && (j.Stage == "ready" || j.Stage == "uploading") {
			continue
		}
		blocked := false
		for _, r := range m.reads {
			if !r.finished && r.lease.Job.ObjectKey == key && r.lease.ExpiresAt.After(now) {
				blocked = true
				break
			}
		}
		if !blocked {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		if d := m.gc[a].due.Compare(m.gc[b].due); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})
	out := []TerminalFileGCItem{}
	for _, key := range keys[:min(len(keys), limit)] {
		g := m.gc[key]
		g.item.LeaseID, g.item.LeaseUntil = uuid.NewString(), now.Add(duration)
		m.gc[key] = g
		out = append(out, g.item)
	}
	return out, nil
}
func (s *MockStore) FinishTerminalFileGC(ctx context.Context, item TerminalFileGCItem, success bool) error {
	if !terminalFileID(item.ObjectKey) || !terminalFileID(item.LeaseID) {
		return ErrTerminalFileInvalidTarget
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.terminalFileData()
	g, ok := m.gc[item.ObjectKey]
	if !ok || g.done || g.item.LeaseID != item.LeaseID {
		return nil
	}
	now := time.Now().UTC()
	g.item.LeaseID, g.done = "", success
	action := "cleanup_complete"
	if !success {
		g.due = now.Add(time.Minute)
		action = "cleanup_retry"
	}
	m.gc[item.ObjectKey] = g
	j := m.jobs[g.item.PullID]
	m.appendAudit(pullAudit(j, "system", "terminal-file", action, j.Stage, j.Stage, ""), now)
	return nil
}

var _ TerminalFileStore = (*MockStore)(nil)
