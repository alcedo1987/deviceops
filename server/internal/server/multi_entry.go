package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/contracts/scopedcases"
	"github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

const multiEntryFlag = "DEVICEOPS_LAB_MULTI_ENTRY_PREVIEW"
const multiEntryPage = "/dashboard/incidents"
const multiEntryAPI = "/api/v1/ops/incidents"
const multiEntryTS = "/api/v1/ops/intelligence/incidents"
const multiEntryShare = multiEntryPage + "/share"
const shareTTL = 5 * time.Minute

var entryKinds = [5]string{"recovery", "cases", "canary", "shadow", "terminal"}

type MultiEntryBinding struct {
	EventID string                  `json:"event_id"`
	Target  string                  `json:"target"`
	Canary  releasereview.Reference `json:"canary"`
	Shadow  struct {
		ID          string `json:"id"`
		Scope       string `json:"scope"`
		TargetAlias string `json:"target_alias"`
		Revision    int    `json:"revision"`
	} `json:"shadow"`
}

type multiEntryAuthority struct {
	db *sql.DB
	MultiEntryBinding
	epoch       string
	mu          sync.Mutex
	revision    int64
	fingerprint string
}

type entryReference struct {
	EventID        string `json:"event_id"`
	ScopeEpoch     string `json:"scope_epoch"`
	AuthorityEpoch string `json:"authority_epoch"`
	ViewRevision   int64  `json:"view_revision"`
}

type entrySource struct {
	Kind           string `json:"kind"`
	State          string `json:"state"`
	SourceDigest   string `json:"source_digest,omitempty"`
	SourceID       string `json:"source_id,omitempty"`
	SourceRevision int64  `json:"source_revision,omitempty"`
	Frozen         int    `json:"frozen,omitempty"`
	Healthy        int    `json:"healthy,omitempty"`
	entryReference
}

type entryProjection struct {
	entryReference
	Version       string          `json:"version"`
	Digest        string          `json:"digest"`
	AccessEpoch   string          `json:"access_epoch"`
	State         string          `json:"state"`
	Message       string          `json:"message"`
	Phases        []recoveryPhase `json:"phases"`
	Sources       [5]entrySource  `json:"sources"`
	DashboardPath string          `json:"dashboard_path"`
	Remote        string          `json:"remote"`
}

// EnableLabMultiEntry requires the already-validated private recovery DB and
// a single provisioned enrollment. Call before mounting the router.
func (srv *Server) EnableLabMultiEntry(db *sql.DB, binding MultiEntryBinding) error {
	if db == nil || srv.recovery == nil || !srv.recoveryPreview || !labrecovery.ValidEvent(binding.EventID) ||
		strings.TrimSpace(binding.Target) != binding.Target || len(binding.Target) == 0 || len(binding.Target) > 128 ||
		(binding.Canary != (releasereview.Reference{}) && (!releasereview.ValidID(binding.Canary.ID) ||
			!releasereview.ValidSHA(binding.Canary.SHA) || binding.Canary.Revision < 1)) ||
		(binding.Shadow.ID != "" || binding.Shadow.Scope != "" || binding.Shadow.TargetAlias != "" || binding.Shadow.Revision != 0) &&
			(!shadowoncall.ValidID(binding.Shadow.ID) || !shadowoncall.ValidScope(binding.Shadow.Scope) || !shadowoncall.ValidScope(binding.Shadow.TargetAlias) || binding.Shadow.Revision < 1) {
		return errors.New("invalid private multi-entry binding")
	}
	epoch, err := generateRawToken()
	if err != nil {
		return err
	}
	seed, err := strconv.ParseUint(epoch[:12], 16, 64)
	if err != nil {
		return err
	}
	srv.multiEntry = &multiEntryAuthority{db: db, MultiEntryBinding: binding, epoch: epoch, revision: int64(seed) + 1}
	return nil
}

// LoadLabMultiEntry has no write path. Associations are private lab input,
// never inferred from similar names, timestamps, or a browser-supplied target.
func LoadLabMultiEntry(root string) (MultiEntryBinding, error) {
	var result MultiEntryBinding
	f, err := os.OpenRoot(root)
	if err != nil {
		return result, err
	}
	defer f.Close()
	const filename = "multi-entry.json"
	info, err := f.Lstat(filename)
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return result, errors.New("invalid private multi-entry file")
	}
	file, err := f.Open(filename)
	if err != nil {
		return result, err
	}
	defer file.Close()
	return result, shadowoncall.StrictJSON(file, &result)
}

func isMultiEntryPath(raw string) bool {
	p := path.Clean(raw)
	return p == multiEntryPage || strings.HasPrefix(p, multiEntryPage+"/") || p == multiEntryAPI || p == multiEntryTS
}

func (srv *Server) multiEntryEnabled() bool {
	return os.Getenv(multiEntryFlag) == "1" && srv.multiEntry != nil && srv.recovery != nil && srv.recoveryPreview
}

func multiEntrySameOrigin(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	return (len(sites) == 0 || len(sites) == 1 && sites[0] == "same-origin") &&
		(len(r.Header.Values("Origin")) == 0 || sameOriginDashboardWrite(r))
}

func parseEntryLink(raw string) (id string, revision int64, kind string, ok bool) {
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 3 || len(q["event_id"]) != 1 || len(q["view_revision"]) != 1 || len(q["entry"]) != 1 {
		return
	}
	id, kind = q.Get("event_id"), q.Get("entry")
	revision, err = strconv.ParseInt(q.Get("view_revision"), 10, 64)
	if err != nil || !labrecovery.ValidEvent(id) || revision < 1 || revision > 9007199254740991 ||
		strconv.FormatInt(revision, 10) != q.Get("view_revision") {
		return
	}
	for _, value := range entryKinds {
		if value == kind {
			ok = true
			break
		}
	}
	return
}

func multiEntryLink(id string, revision int64, kind string) string {
	return multiEntryPage + "?" + url.Values{"event_id": {id}, "view_revision": {strconv.FormatInt(revision, 10)}, "entry": {kind}}.Encode()
}

func (srv *Server) registerMultiEntry(mux *http.ServeMux) {
	mux.HandleFunc("GET "+multiEntryPage, srv.serveMultiEntryPage)
	mux.HandleFunc("GET "+multiEntryPage+"/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == multiEntryShare {
			srv.serveMultiEntryShare(w, r)
			return
		}
		http.NotFound(w, r)
	})
	if !srv.multiEntryEnabled() {
		return
	}
	mux.HandleFunc("GET "+multiEntryAPI, srv.serveMultiEntry)
	mux.HandleFunc("GET "+multiEntryTS, srv.serveMultiEntry)
}

func (srv *Server) serveMultiEntryPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if srv.businessJarvis().pg != nil {
		srv.serveBusinessIncidentsPage(w, r)
		return
	}
	if !srv.multiEntryEnabled() || r.Method != http.MethodGet || r.URL.RawPath != "" ||
		!recoveryPreviewBrowserSession(r) || !principalFromRequest(r).hasScope() {
		http.NotFound(w, r)
		return
	}
	invalidLink := false
	if r.URL.RawQuery != "" {
		id, _, _, ok := parseEntryLink(r.URL.RawQuery)
		invalidLink = !ok || id != srv.multiEntry.EventID
	}
	if !srv.multiEntryPageVisible(r) {
		http.NotFound(w, r)
		return
	}
	body, err := webui.ReadFile("recovery_preview/index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	setRecoveryPreviewHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	view, err := srv.readConsoleAuthority(r)
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	body = srv.recoveryPreviewModulesFor(r, view, true).page(body)
	if invalidLink {
		body = bytes.Replace(body, []byte("</head>"), []byte(`<meta name="deviceops-multi-entry-invalid" content="1"></head>`), 1)
		w.WriteHeader(http.StatusNotFound)
	}
	_, _ = w.Write(body)
}

func (srv *Server) serveBusinessIncidentsPage(w http.ResponseWriter, r *http.Request) {
	setRecoveryPreviewHeaders(w)
	if !recoveryPreviewBrowserSession(r) {
		writeDashboardLoginRequired(w, r)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || query.Has("view") {
		http.NotFound(w, r)
		return
	}
	query.Set("view", "events")
	body, err := webui.ReadFile("recovery_preview/index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	pageRequest := r.Clone(r.Context())
	pageRequest.URL.RawQuery = query.Encode()
	body, ok := srv.consolePage(w, pageRequest, body)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(body)
}

func (srv *Server) multiEntryPageVisible(r *http.Request) bool {
	if !srv.multiEntryEnabled() {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if _, _, err := srv.entryJob(ctx, r, false); err != nil {
		return false
	}
	_, err := srv.activeEntryEnrollment(ctx, srv.multiEntry)
	return err == nil
}

func (srv *Server) entryJob(ctx context.Context, r *http.Request, ts bool) (labrecovery.Job, []store.DeviceLabel, error) {
	p := principalFromRequest(r)
	u := UserFromContext(r)
	a := srv.multiEntry
	if u == nil || !p.hasScope() || (ts && (u.PrincipalKind != store.PrincipalService || u.ServiceTarget != a.Target)) ||
		(!ts && !p.human) {
		return labrecovery.Job{}, nil, labrecovery.ErrNotFound
	}
	labels, err := srv.store.ListDeviceLabels(ctx, a.Target)
	if err != nil {
		return labrecovery.Job{}, nil, err
	}
	if !p.canAccessByLabels(labels) {
		return labrecovery.Job{}, nil, labrecovery.ErrNotFound
	}
	sort.Slice(labels, func(i, j int) bool {
		if labels[i].Key != labels[j].Key {
			return labels[i].Key < labels[j].Key
		}
		return labels[i].Value < labels[j].Value
	})
	scope := labrecovery.Scope{Target: a.Target, Unrestricted: p.global}
	for _, grant := range p.labelGrants {
		scope.Grants = append(scope.Grants, labrecovery.LabelGrant{Key: grant.Key, Value: grant.Value})
	}
	j, err := srv.recovery.Get(ctx, scope, a.EventID)
	if err != nil {
		return j, nil, err
	}
	if j.Target != a.Target || !labrecovery.ValidDigest(j.ProposalSHA256) {
		return j, nil, labrecovery.ErrNotFound
	}
	return j, labels, nil
}

func hashView(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return hashToken(string(body))
}

type entryMarks struct {
	Enrollment, Canary, Shadow string
	Cases                      int64
	CaseFreshness              string
}

// Marks are private authority inputs. They are never serialized to the
// consumer. They bind revision changes independently of the caller's mask.
func (srv *Server) activeEntryEnrollment(ctx context.Context, a *multiEntryAuthority) (string, error) {
	platform, suffix, _ := strings.Cut(a.Target, "-")
	if (platform != "mac" && platform != "win" && platform != "and") || !labrecovery.ValidDigest(suffix) {
		return "", labrecovery.ErrNotFound
	}
	var mark string
	err := a.db.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(device_token,'UTF8')),'hex')
	FROM fleet.device_enrollments WHERE device_id=$1 AND platform=$2 AND status='active'
	  AND ($2 <> 'win' OR os_arch='amd64')
	  AND ($2 <> 'and' OR os_arch='aarch64') AND nullif(device_token,'') IS NOT NULL`, a.Target, platform).Scan(&mark)
	if errors.Is(err, sql.ErrNoRows) {
		err = labrecovery.ErrNotFound
	}
	return mark, err
}

func (srv *Server) entryMarks(ctx context.Context, a *multiEntryAuthority) (entryMarks, error) {
	var m entryMarks
	var err error
	m.Enrollment, err = srv.activeEntryEnrollment(ctx, a)
	if err != nil {
		return m, err
	}
	if srv.cases != nil {
		var origins []byte
		var nowMillis int64
		err = a.db.QueryRowContext(ctx, `SELECT g.revision, concat_ws(':',
			(SELECT count(*) FROM recovery_cases.items i JOIN recovery_cases.sources s
				ON s.namespace=i.namespace AND s.id=i.source_id AND s.sha=i.source_sha
				JOIN recovery_cases.targets t ON t.target=$1 AND i.namespace=t.namespace
				  AND i.label_key=t.label_key AND i.label_value=t.label_value
				WHERE i.expires_at>clock_timestamp() AND s.expires_at>clock_timestamp() AND NOT s.retired),
			(SELECT concat_ws(':',d.xmin::text, d.resnapshot, (SELECT count(*) FROM diag_conflict_v1 c
				WHERE c.tenant=d.tenant AND c.device=d.device AND c.provider=d.provider AND c.boot=d.boot AND c.session_id=d.session_id))
				FROM diag_stream_v1 d WHERE d.tenant=$2 AND d.provider=$3 AND d.device=$1))
		,(SELECT d.view->'Origins' FROM diag_stream_v1 d WHERE d.tenant=$2 AND d.provider=$3 AND d.device=$1),
		floor(extract(epoch FROM clock_timestamp())*1000)::bigint
			FROM recovery_cases.gate g WHERE g.singleton`, a.Target, diagmodel.FixtureTenant, diagmodel.FixtureProvider).Scan(&m.Cases, &m.CaseFreshness, &origins, &nowMillis)
		if err != nil {
			return m, err
		}
		if len(origins) != 0 {
			var o diagmodel.Origins
			if err = json.Unmarshal(origins, &o); err != nil {
				return m, err
			}
			fresh := map[string]bool{"cap": o.Capability.Stamp.Fresh(nowMillis), "net": o.Network.Stamp.Fresh(nowMillis), "snap": o.Snapshot.Stamp.Fresh(nowMillis)}
			for key, item := range o.Peripherals {
				fresh["peripheral:"+key] = item.Stamp.Fresh(nowMillis)
			}
			m.CaseFreshness += ":" + hashView(fresh)
		}
	}
	if srv.releaseReviewEnabled() && a.Canary.ID != "" {
		err = a.db.QueryRowContext(ctx, `SELECT coalesce((SELECT concat_ws(':',p.xmin::text,s.floor_sha,s.valid_until>clock_timestamp(),
			(SELECT count(*) FROM release_review.withdrawals w WHERE w.scope_id=s.id))
			FROM release_review.plans p JOIN release_review.scopes s ON s.id=p.scope_id
			WHERE p.id=$1 AND p.revision=$2 AND p.sha=$3),'')`, a.Canary.ID, a.Canary.Revision, a.Canary.SHA).Scan(&m.Canary)
		if err != nil {
			return m, err
		}
	}
	if srv.shadowOncall != nil && shadowoncall.FlagOn() && a.Shadow.ID != "" {
		err = a.db.QueryRowContext(ctx, `SELECT coalesce((SELECT concat_ws(':',s.xmin::text,a.enabled,a.expires>clock_timestamp())
			FROM shadow_oncall.scopes s CROSS JOIN shadow_oncall.authority a WHERE s.id=$1 AND a.singleton
			AND EXISTS(SELECT 1 FROM fleet.device_labels l WHERE l.device_id=$2 AND l.key=s.label_key AND l.value=s.label_value)),'')`, a.Shadow.Scope, a.Target).Scan(&m.Shadow)
	}
	return m, err
}

func (srv *Server) remoteEntryReason(job labrecovery.Job) string {
	if srv.labEnrollment != nil {
		return "STRICT_RELAY_DISABLED"
	}
	d, err := srv.store.GetDevice(job.Target)
	if err != nil || d == nil || d.Status != device.StatusOnline {
		return "DEVICE_OFFLINE"
	}
	if _, allowed, err := evaluateLifecycleAction(d, "remote_desktop_vnc"); err != nil || !allowed {
		return "CAPABILITY_UNAVAILABLE"
	}
	return "INDEPENDENT_SCOPE_REQUIRED"
}

// Only summarized, independently authorized source decisions enter the
// projection. All original bytes and remote session fields stay at source.
func (srv *Server) readEntrySources(ctx context.Context, r *http.Request, j labrecovery.Job, marks entryMarks, ts bool, until time.Time, send func([5]entrySource, time.Time) error) error {
	a := srv.multiEntry
	credential := credentialDigest(r)
	s := [5]entrySource{
		{Kind: "recovery", State: projectRecovery(j).State, SourceID: j.ID, SourceDigest: j.ProposalSHA256},
		{Kind: "cases", State: "UNAVAILABLE"}, {Kind: "canary", State: "UNAVAILABLE"}, {Kind: "shadow", State: "UNAVAILABLE"},
		{Kind: "terminal", State: projectRecovery(j).State, SourceID: j.ID, SourceDigest: j.ProposalSHA256},
	}
	shadow := func(deadline time.Time) error {
		if ts || srv.shadowOncall == nil || !shadowoncall.FlagOn() || a.Shadow.ID == "" || marks.Shadow == "" {
			return send(s, deadline)
		}
		called := false
		err := srv.shadowOncall.ReadUnderScope(ctx, shadowoncall.Query{Credential: credential, ID: a.Shadow.ID, Scope: a.Shadow.Scope, Revision: a.Shadow.Revision}, func(data any, expiry time.Time) error {
			called = true
			if episode, ok := data.(*shadowoncall.Episode); ok && episode.Target == a.Shadow.TargetAlias && episode.Generation == labrecovery.TargetGeneration {
				s[3].State, s[3].SourceID, s[3].SourceRevision, s[3].SourceDigest = episode.State, episode.ID, int64(episode.Revision), hashView(episode)
			}
			return send(s, earliestEntryDeadline(deadline, expiry))
		})
		if called {
			return err
		}
		return send(s, deadline)
	}
	canary := func(deadline time.Time) error {
		if ts || !srv.releaseReviewEnabled() || a.Canary.ID == "" {
			return shadow(deadline)
		}
		called := false
		err := srv.releaseReview.Read(ctx, releasereview.Query{Credential: credential, Kind: "plan", Reference: a.Canary}, func(data any, expiry time.Time) error {
			called = true
			if plan, ok := data.(releasereview.PlanView); ok && plan.SingleTarget == a.Target {
				s[2].State, s[2].SourceID, s[2].SourceRevision, s[2].SourceDigest = plan.State, plan.ID, plan.Revision, plan.SHA
				for _, b := range plan.Batches {
					s[2].Frozen += b.Frozen
					s[2].Healthy += b.Healthy
				}
			}
			return shadow(earliestEntryDeadline(deadline, expiry))
		})
		if called {
			return err
		}
		return shadow(deadline)
	}
	if srv.cases == nil {
		return canary(until)
	}
	purpose := scopedcases.Browser
	if ts {
		purpose = scopedcases.Service
	}
	called := false
	err := srv.cases.ReadEvent(ctx, scopedcases.Reading{Credential: credential, Purpose: purpose, EventID: j.ID, Version: j.ProposalSHA256}, func(view scopedcases.View, expiry time.Time) error {
		called = true
		s[1].State = "NO_ELIGIBLE_CASE"
		for _, c := range view.Cards {
			if c.Status == "applicable" {
				s[1].State = "APPLICABLE"
				break
			}
			s[1].State = "INSPECT"
		}
		// The proposal identifies the search context. Result text stays on
		// the existing case surface, under its own read grant.
		s[1].SourceID = j.ID
		if ts {
			states := make([][2]string, 0, len(view.Cards))
			for _, card := range view.Cards {
				states = append(states, [2]string{card.Status, card.Evidence})
			}
			s[1].SourceDigest = hashView(states)
		} else {
			s[1].SourceDigest = hashView(view.Cards)
		}
		s[1].SourceRevision = marks.Cases
		return canary(earliestEntryDeadline(until, expiry))
	})
	if called {
		return err
	}
	return canary(until)
}

func earliestEntryDeadline(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (srv *Server) serveMultiEntry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	ts := r.URL.Path == multiEntryTS
	a := srv.multiEntry
	if !srv.multiEntryEnabled() || r.Method != http.MethodGet || r.URL.RawPath != "" || !multiEntrySameOrigin(r) ||
		isShare(r) || (!ts && len(r.Header.Values("Authorization")) != 0) ||
		!labrecovery.ValidDigest(credentialDigest(r)) {
		http.NotFound(w, r)
		return
	}
	if r.URL.RawQuery != "" && r.URL.RawQuery != "event_id="+a.EventID {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	j, labels, err := srv.entryJob(ctx, r, ts)
	if errors.Is(err, labrecovery.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeError(w, 503, "AUTHORITY_UNAVAILABLE", "事件权威暂不可用")
		return
	}
	marks, err := srv.entryMarks(ctx, a)
	if errors.Is(err, labrecovery.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeError(w, 503, "AUTHORITY_UNAVAILABLE", "事件权威暂不可用")
		return
	}
	credential := credentialDigest(r)
	var sessionEnd time.Time
	err = a.db.QueryRowContext(ctx, `SELECT expires_at FROM iam.auth_tokens WHERE token_hash=$1 AND share_scope IS NULL
	AND credential_version=1 AND expires_at>clock_timestamp()`, credential).Scan(&sessionEnd)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	originalUser := UserFromContext(r)
	started := false
	err = srv.readEntrySources(ctx, r, j, marks, ts, sessionEnd, func(sources [5]entrySource, deadline time.Time) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		latest, err := srv.store.GetUserByToken(credential)
		if err != nil || latest == nil || latest.ID != originalUser.ID || latest.Role != originalUser.Role ||
			latest.PrincipalKind != originalUser.PrincipalKind || latest.ServiceTarget != originalUser.ServiceTarget ||
			latest.ScopeMode != originalUser.ScopeMode || !reflect.DeepEqual(latest.LabelGrants, originalUser.LabelGrants) {
			return labrecovery.ErrNotFound
		}
		current, currentLabels, err := srv.entryJob(ctx, r, ts)
		if err != nil {
			return err
		}
		currentMarks, err := srv.entryMarks(ctx, a)
		if err != nil {
			return err
		}
		timeline := projectRecovery(j)
		remote := srv.remoteEntryReason(j)
		if !reflect.DeepEqual(timeline, projectRecovery(current)) || marks != currentMarks || !reflect.DeepEqual(labels, currentLabels) {
			return labrecovery.ErrUnavailable
		}
		scopeEpoch := hashView([]any{a.Target, marks.Enrollment, labelScopeValues(labels)})
		fingerprint := hashView([]any{timeline, scopeEpoch, marks, j.ReceiptSHA256, j.HealthSHA256, j.StoppedAt, remote})
		if a.fingerprint != fingerprint {
			a.revision++
			a.fingerprint = fingerprint
		}
		ref := entryReference{j.ID, scopeEpoch, a.epoch, a.revision}
		p := entryProjection{entryReference: ref, Version: timeline.Version, State: timeline.State, Message: timeline.Message, Phases: timeline.Phases,
			Sources: sources, Remote: remote, DashboardPath: multiEntryLink(j.ID, a.revision, "terminal")}
		if ts {
			p.Remote = "BROWSER_ONLY"
		}
		p.AccessEpoch = hashView([]any{credential, latest.Role, latest.ScopeMode, latest.PrincipalKind, latest.LabelGrants})
		for i := range p.Sources {
			p.Sources[i].entryReference = ref
		}
		p.Digest = hashView(p)
		if err := entryJSON(w, ctx, deadline, p, &started); err != nil {
			return err
		}
		return nil
	})
	if err == nil || started {
		return
	}
	if errors.Is(err, labrecovery.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	writeError(w, 503, "AUTHORITY_UNAVAILABLE", "事件权威暂不可用")
}

func labelScopeValues(labels []store.DeviceLabel) [][2]string {
	result := make([][2]string, 0, len(labels))
	for _, l := range labels {
		result = append(result, [2]string{l.Key, l.Value})
	}
	return result
}

func entryJSON(w http.ResponseWriter, ctx context.Context, until time.Time, value any, started *bool) error {
	body, err := json.Marshal(value)
	if err != nil || len(body) > 32768 {
		return labrecovery.ErrUnavailable
	}
	deadline := earliestEntryDeadline(until, time.Now().Add(750*time.Millisecond))
	if limit, ok := ctx.Deadline(); ok {
		deadline = earliestEntryDeadline(deadline, limit)
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return labrecovery.ErrNotFound
	}
	c := http.NewResponseController(w)
	if err := c.SetWriteDeadline(deadline); err != nil {
		return err
	}
	defer c.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	*started = true
	if _, err := w.Write(body); err != nil {
		return err
	}
	return c.Flush()
}

func (srv *Server) serveMultiEntryShare(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if !srv.multiEntryEnabled() || !isShare(r) || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.RawPath != "" || !multiEntrySameOrigin(r) {
		http.NotFound(w, r)
		return
	}
	raw := bearerToken(r)
	if raw == "" {
		if cookie, err := r.Cookie(dashboardCookieName); err == nil {
			raw = cookie.Value
		}
	}
	if !strings.HasPrefix(raw, dashboardShareTokenPrefix) {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	var expires time.Time
	err := srv.multiEntry.db.QueryRowContext(ctx, `SELECT expires_at FROM iam.auth_tokens WHERE token_hash=$1 AND share_scope IS NOT NULL
	AND credential_version=1 AND expires_at>clock_timestamp() AND expires_at<=created_at+$2::interval`,
		hashDashboardShareToken(raw), strconv.Itoa(int(shareTTL.Seconds()))+" seconds").Scan(&expires)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	j, _, err := srv.entryJob(ctx, r, false)
	if err == nil {
		_, err = srv.activeEntryEnrollment(ctx, srv.multiEntry)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	state := "待人工核对"
	if projectRecovery(j).State == "HEALTHY" {
		state = "已核销"
	}
	summary := struct {
		Alias   string `json:"alias"`
		State   string `json:"state"`
		Message string `json:"message"`
	}{"值守摘要", state, "详情请由获准人员在独立工作台核对。"}
	started := false
	if err = entryJSON(w, ctx, expires, summary, &started); err != nil && !started {
		http.NotFound(w, r)
	}
}
