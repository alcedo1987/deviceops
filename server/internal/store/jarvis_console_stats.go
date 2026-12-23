package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/lib/pq"
)

const (
	jarvisStatsScanLimit        = 10_000
	jarvisStatsPhraseTop        = 20
	jarvisStatsDailyAccountCap  = 3
	jarvisStatsSmallCell        = 5
	jarvisStatsMinThreads       = 10
	jarvisStatsCacheTTL         = 30 * time.Second
	jarvisStatsLookbackDays     = 30
	jarvisStatsStrictPrivacyEnv = "JARVIS_STATS_STRICT_PRIVACY"
)

var ErrJarvisConsoleStatsUnavailable = errors.New("Jarvis statistics unavailable within scan budget")

type JarvisConsoleStatsWindow string

const (
	JarvisConsoleStatsDay  JarvisConsoleStatsWindow = "day"
	JarvisConsoleStatsWeek JarvisConsoleStatsWindow = "week"
)

type JarvisConsoleStatsPrivacyMode string

const (
	JarvisConsoleStatsStandard JarvisConsoleStatsPrivacyMode = "standard"
	JarvisConsoleStatsStrict   JarvisConsoleStatsPrivacyMode = "strict"
)

func jarvisConsoleStatsPrivacyMode() JarvisConsoleStatsPrivacyMode {
	switch os.Getenv(jarvisStatsStrictPrivacyEnv) {
	case "", "0":
		return JarvisConsoleStatsStandard
	default:
		// The explicit "1" and invalid nonempty values use strict privacy.
		return JarvisConsoleStatsStrict
	}
}

type JarvisConsoleStatsRate struct {
	Numerator   int `json:"numerator"`
	Denominator int `json:"denominator"`
}

type JarvisConsoleStatsPhrase struct {
	Phrase              string         `json:"phrase"`
	Count               int            `json:"count"`
	PhraseKey           string         `json:"phrase_key"`
	PhraseVersion       int            `json:"phrase_version"`
	PreviousCardContext map[string]int `json:"previous_card_context,omitempty"`
	Signal              string         `json:"signal,omitempty"`
}

type JarvisConsoleStatsCoverage struct {
	Schema          int                             `json:"schema"`
	CatalogRevision int                             `json:"catalog_revision"`
	Entries         []JarvisConsoleStatsCoverageRow `json:"entries"`
}

type JarvisConsoleStatsCoverageRow struct {
	PhraseKey     string `json:"phrase_key"`
	PhraseVersion int    `json:"phrase_version"`
	State         string `json:"state"`
	TemplateID    string `json:"template_id,omitempty"`
}

// JarvisConsoleStats is the platform report. Every dimension key and phrase
// is reconstructed from product vocabulary after validating stored metadata.
type JarvisConsoleStats struct {
	PrivacyMode         JarvisConsoleStatsPrivacyMode `json:"privacy_mode"`
	Window              JarvisConsoleStatsWindow      `json:"window"`
	Start               time.Time                     `json:"start"`
	End                 time.Time                     `json:"end"`
	Total               *int                          `json:"total,omitempty"`
	DecisionRoutes      map[string]int                `json:"decision_routes,omitempty"`
	DeliveryRoutes      map[string]int                `json:"delivery_routes,omitempty"`
	Preflight           map[string]int                `json:"preflight,omitempty"`
	ContextBindings     map[string]int                `json:"context_bindings,omitempty"`
	ContextBlocks       map[string]int                `json:"context_blocks,omitempty"`
	Retrieval           map[string]int                `json:"retrieval,omitempty"`
	FirstAnswers        map[string]int                `json:"first_answers,omitempty"`
	RepairResults       map[string]int                `json:"repair_results,omitempty"`
	Templates           map[string]int                `json:"templates,omitempty"`
	GuardCodes          map[string]int                `json:"guard_codes,omitempty"`
	Feedback            map[string]int                `json:"feedback,omitempty"`
	PhraseBuckets       []JarvisConsoleStatsPhrase    `json:"phrase_buckets,omitempty"`
	Unclassified        *int                          `json:"unclassified,omitempty"`
	PreviousCardContext map[string]int                `json:"previous_card_context,omitempty"`
	Coverage            *JarvisConsoleStatsCoverage   `json:"coverage,omitempty"`
	TemplateHit         *JarvisConsoleStatsRate       `json:"template_hit,omitempty"`
	BShare              *JarvisConsoleStatsRate       `json:"b_share,omitempty"`
	BDelivered          *int                          `json:"b_delivered,omitempty"`
	BSafeFallback       *int                          `json:"b_safe_fallback,omitempty"`
	ZeroModelFallback   *int                          `json:"zero_model_fallback,omitempty"`
	GuardRate           *JarvisConsoleStatsRate       `json:"guard_rate,omitempty"`
	FeedbackRate        *JarvisConsoleStatsRate       `json:"feedback_rate,omitempty"`
}

type jarvisConsoleStatsCacheEntry struct {
	expires time.Time
	version int64
	json    []byte
}

type jarvisConsoleStatsCache struct {
	mu      sync.Mutex
	entries map[jarvisConsoleStatsCacheKey]jarvisConsoleStatsCacheEntry
}

type jarvisConsoleStatsCacheKey struct {
	window      JarvisConsoleStatsWindow
	start       time.Time
	privacyMode JarvisConsoleStatsPrivacyMode
}

func (c *jarvisConsoleStatsCache) get(key jarvisConsoleStatsCacheKey, version int64) (JarvisConsoleStats, bool) {
	c.mu.Lock()
	entry := c.entries[key]
	c.mu.Unlock()
	var report JarvisConsoleStats
	if entry.version != version || !time.Now().Before(entry.expires) {
		return report, false
	}
	if err := json.Unmarshal(entry.json, &report); err != nil || report.PrivacyMode != key.privacyMode {
		return JarvisConsoleStats{}, false
	}
	return report, true
}

func (c *jarvisConsoleStatsCache) put(report JarvisConsoleStats, version int64) {
	data, err := json.Marshal(report)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[jarvisConsoleStatsCacheKey]jarvisConsoleStatsCacheEntry)
	}
	now := time.Now()
	for key, entry := range c.entries {
		if !now.Before(entry.expires) || entry.version != version {
			delete(c.entries, key)
		}
	}
	c.entries[jarvisConsoleStatsCacheKey{window: report.Window, start: report.Start, privacyMode: report.PrivacyMode}] =
		jarvisConsoleStatsCacheEntry{now.Add(jarvisStatsCacheTTL), version, data}
}

func jarvisConsoleStatsBounds(now time.Time, window JarvisConsoleStatsWindow, offset int) (time.Time, time.Time) {
	today := now.UTC().Truncate(24 * time.Hour)
	if window == JarvisConsoleStatsDay {
		end := today.AddDate(0, 0, -offset)
		return end.AddDate(0, 0, -1), end
	}
	// A week follows UTC ISO weekdays. Keeping the boundary fixed keeps
	// callers from choosing adjacent arbitrary ranges to isolate a turn.
	daysSinceMonday := (int(today.Weekday()) + 6) % 7
	end := today.AddDate(0, 0, -daysSinceMonday-7*offset)
	return end.AddDate(0, 0, -7), end
}

// ReadJarvisConsoleStats requires a freshly checked explicit global grant,
// including cache hits. Only fixed, closed UTC windows are available.
func (s *PGStore) ReadJarvisConsoleStats(ctx context.Context, actor JarvisAgentActor, window JarvisConsoleStatsWindow, offset int) (JarvisConsoleStats, error) {
	if window == "" {
		window = JarvisConsoleStatsWeek
	}
	if window != JarvisConsoleStatsDay && window != JarvisConsoleStatsWeek || offset < 0 || offset >= jarvisStatsLookbackDays {
		return JarvisConsoleStats{}, ErrJarvisAgentInvalid
	}
	mode := jarvisConsoleStatsPrivacyMode()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var report JarvisConsoleStats
	var result error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		report, result = s.readJarvisConsoleStats(held, conn, actor, window, offset, mode)
	})
	if err == nil {
		err = result
	}
	var pgErr *pq.Error
	if errors.As(err, &pgErr) && pgErr.Code == "57014" || errors.Is(err, context.DeadlineExceeded) {
		err = ErrJarvisConsoleStatsUnavailable
	}
	return report, err
}

func (s *PGStore) readJarvisConsoleStats(ctx context.Context, conn *sql.Conn, actor JarvisAgentActor,
	window JarvisConsoleStatsWindow, offset int, mode JarvisConsoleStatsPrivacyMode) (JarvisConsoleStats, error) {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return JarvisConsoleStats{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout='1800ms'`); err != nil {
		return JarvisConsoleStats{}, err
	}
	auth, err := jarvisAgentAuthorityTx(ctx, tx, actor, false, RBACActionJarvisStatsRead)
	if err != nil {
		return JarvisConsoleStats{}, err
	}
	if !auth.rbac.Global {
		return JarvisConsoleStats{}, ErrJarvisAgentForbidden
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT transaction_timestamp()`).Scan(&now); err != nil {
		return JarvisConsoleStats{}, err
	}
	start, end := jarvisConsoleStatsBounds(now, window, offset)
	if start.Before(now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -jarvisStatsLookbackDays)) {
		return JarvisConsoleStats{}, ErrJarvisAgentInvalid
	}
	key := jarvisConsoleStatsCacheKey{window: window, start: start, privacyMode: mode}
	if report, exists := s.jarvisStats.get(key, auth.rbac.Version); exists {
		return report, tx.Commit()
	}
	buckets, err := readJarvisConsoleStatsBuckets(ctx, tx, start, end, mode)
	if err != nil {
		return JarvisConsoleStats{}, err
	}
	report := buckets.report(window, start, end, mode)
	if err := tx.Commit(); err != nil {
		return JarvisConsoleStats{}, err
	}
	s.jarvisStats.put(report, auth.rbac.Version)
	return report, nil
}

func readJarvisConsoleStatsBuckets(ctx context.Context, tx *sql.Tx, start, end time.Time, mode JarvisConsoleStatsPrivacyMode) (jarvisConsoleStatsBuckets, error) {
	buckets := jarvisConsoleStatsBuckets{collectPhraseSignals: mode == JarvisConsoleStatsStandard}
	// Limit candidates rather than continuing past malformed records. The
	// read returns no partial report if the window exceeds the scan budget.
	rows, err := tx.QueryContext(ctx, `SELECT t.owner_user_id,q.thread_id::text,q.completed_at,
		CASE WHEN jsonb_typeof(q.meta->'observation_v1')='object'
			AND octet_length((q.meta->'observation_v1')::text)<=$3 THEN q.meta->'observation_v1' END,
		CASE WHEN jsonb_typeof(q.meta->'feedback_v1')='object'
			AND octet_length((q.meta->'feedback_v1')::text)<=$4 THEN q.meta->'feedback_v1' END
		FROM jarvis.turns q JOIN jarvis.threads t ON t.id=q.thread_id AND t.deleted_at IS NULL
		WHERE q.completed_at >= $1 AND q.completed_at < $2 AND q.status IN ('completed','failed')
			AND q.turn_kind IN ('query','clarify','remote_select')
			AND (q.meta ? 'observation_v1' OR q.meta ? 'feedback_v1')
		ORDER BY q.completed_at,q.id LIMIT $5`, start, end, jarvisquery.MaxObservationBytes, jarvisFeedbackBytes, jarvisStatsScanLimit+1)
	if err != nil {
		return buckets, err
	}
	defer rows.Close()
	var scanned int
	for rows.Next() {
		scanned++
		if scanned > jarvisStatsScanLimit {
			return jarvisConsoleStatsBuckets{}, ErrJarvisConsoleStatsUnavailable
		}
		var owner, thread string
		var completed time.Time
		var raw, vote []byte
		if err := rows.Scan(&owner, &thread, &completed, &raw, &vote); err != nil {
			return jarvisConsoleStatsBuckets{}, err
		}
		feedback, valid := parseJarvisConsoleFeedback(vote)
		if !valid {
			feedback.Value = ""
		}
		if obs := parseJarvisConsoleObservation(raw); obs != nil {
			buckets.add(*obs, owner, thread, completed, feedback.Value)
		} else {
			// A still-visible explanation created before observations were
			// enabled can receive a vote without retroactive diagnostics.
			buckets.addFeedback(false, feedback.Value)
		}
	}
	return buckets, rows.Err()
}

type jarvisConsoleStatsBuckets struct {
	total, aSuccess, bSuccess, bFallback, zeroFallback int
	templateDenom, abDenom, bSelected, hardGuards      int
	feedbackDenom, votes                               int
	decision, delivery, templates, guards, feedback    map[string]int
	preflight, bindings, blocks, retrieval             map[string]int
	firstAnswers, repairs                              map[string]int
	phrases                                            map[statsPhraseKey]*statsPhraseCount
	unclassified                                       statsPhraseCount
	contrib                                            map[statsPhraseAccountDay]int
	contexts                                           statsCardContexts
	contextRows                                        []statsCardContextRow
	collectPhraseSignals                               bool
}

type statsPhraseKey struct {
	key     string
	version int
}

type statsPhraseAccountDay struct {
	account string
	utcDay  string
	key     string
	phrase  string
}

type statsPhraseCount struct {
	contributors statsContributors
	contexts     statsCardContexts
	safeFallback int
	bDelivered   int
	negative     int
	votes        int
}

func (p *statsPhraseCount) signal() string {
	const minSamples = 3
	switch {
	case p.contributors.count >= minSamples && p.safeFallback*4 >= p.contributors.count:
		return "safe_fallback_high"
	case p.votes >= minSamples && p.negative*5 >= p.votes*2:
		return "not_helpful_high"
	case p.contributors.count >= minSamples && p.bDelivered*2 >= p.contributors.count:
		return "b_delivery_high"
	default:
		return ""
	}
}

func addStatsBucket(bucket *map[string]int, key string) {
	if key != "" {
		if *bucket == nil {
			*bucket = make(map[string]int)
		}
		(*bucket)[key]++
	}
}

func (s *jarvisConsoleStatsBuckets) add(obs jarvisquery.ObservationV1, account, thread string, done time.Time, vote string) {
	s.total++
	addStatsBucket(&s.decision, obs.DecisionRoute)
	addStatsBucket(&s.delivery, obs.DeliveryRoute)
	addStatsBucket(&s.preflight, obs.PreflightCode)
	addStatsBucket(&s.bindings, obs.ContextBinding)
	addStatsBucket(&s.blocks, obs.ContextBlock)
	addStatsBucket(&s.retrieval, obs.RetrievalCode)
	addStatsBucket(&s.firstAnswers, obs.FirstAnswer)
	addStatsBucket(&s.repairs, obs.RepairResult)
	addStatsBucket(&s.guards, obs.GuardCode)
	a, b := obs.DecisionRoute == "template_a", obs.DecisionRoute == "model_b"
	if a || b {
		s.abDenom++
	}
	if a || b || obs.DeliveryRoute == "safe_fallback" {
		s.templateDenom++
	}
	if obs.DeliveryRoute == "template_a" {
		s.aSuccess++
		addStatsBucket(&s.templates, obs.TemplateID)
	}
	if b {
		s.bSelected++
		switch obs.DeliveryRoute {
		case "model_b":
			s.bSuccess++
		case "safe_fallback":
			s.bFallback++
		}
		switch obs.GuardCode {
		case jarvisquery.ExplanationNumberMismatch, jarvisquery.ExplanationEntityDenied,
			jarvisquery.ExplanationIntentDenied, jarvisquery.ExplanationFormatInvalid:
			s.hardGuards++
		}
	}
	if obs.FirstAnswer == "not_called" && obs.DeliveryRoute == "safe_fallback" {
		s.zeroFallback++
	}
	s.addFeedback(obs.FeedbackEligible, vote)
	row := statsCardContextRow{
		context: statsPreviousCardContext(obs.PreviousCardContext),
		account: account,
		thread:  thread,
	}
	s.contexts.add(row)
	if phrase, ok := jarvisquery.ObservationPhrase(obs.PhraseKey, obs.PhraseVersion); ok {
		row.bucket = s.addPhrase(obs, phrase, row, done, vote)
	}
	s.contextRows = append(s.contextRows, row)
}

func (s *jarvisConsoleStatsBuckets) addFeedback(eligible bool, vote string) {
	if eligible || vote != "" {
		s.feedbackDenom++
		if vote != "" {
			s.votes++
			addStatsBucket(&s.feedback, vote)
		}
	}
}

func (s *jarvisConsoleStatsBuckets) addPhrase(obs jarvisquery.ObservationV1, phrase string, row statsCardContextRow, done time.Time, vote string) *statsPhraseCount {
	if row.account == "" || row.thread == "" {
		return nil
	}
	if s.contrib == nil {
		s.contrib = make(map[statsPhraseAccountDay]int)
	}
	// Preserve the per-account cap across versions that carry the same fixed
	// question. Publication still qualifies each (version, key) separately.
	day := statsPhraseAccountDay{row.account, done.UTC().Format(time.DateOnly), obs.PhraseKey, phrase}
	if s.contrib[day] >= jarvisStatsDailyAccountCap {
		return nil
	}
	s.contrib[day]++
	entry := &s.unclassified
	if phrase != "" {
		if s.phrases == nil {
			s.phrases = make(map[statsPhraseKey]*statsPhraseCount)
		}
		key := statsPhraseKey{obs.PhraseKey, obs.PhraseVersion}
		entry = s.phrases[key]
		if entry == nil {
			entry = &statsPhraseCount{}
			s.phrases[key] = entry
		}
	}
	entry.contributors.add(row.account, row.thread)
	entry.contexts.add(row)
	if s.collectPhraseSignals {
		switch obs.DeliveryRoute {
		case "safe_fallback":
			entry.safeFallback++
		case "model_b":
			entry.bDelivered++
		}
		switch vote {
		case "helpful":
			entry.votes++
		case "not_helpful":
			entry.votes++
			entry.negative++
		}
	}
	return entry
}

func reportStatsCount(count int, mode JarvisConsoleStatsPrivacyMode) *int {
	if mode != JarvisConsoleStatsStandard && count < jarvisStatsSmallCell {
		return nil
	}
	return &count
}

func reportStatsRate(numerator, denominator int, mode JarvisConsoleStatsPrivacyMode) *JarvisConsoleStatsRate {
	if denominator <= 0 || numerator < 0 || numerator > denominator {
		return nil
	}
	if mode != JarvisConsoleStatsStandard && (denominator < jarvisStatsSmallCell ||
		numerator != 0 && numerator < jarvisStatsSmallCell ||
		numerator != denominator && denominator-numerator < jarvisStatsSmallCell) {
		return nil
	}
	return &JarvisConsoleStatsRate{numerator, denominator}
}

func reportStatsDimension(buckets map[string]int, total int, mode JarvisConsoleStatsPrivacyMode) map[string]int {
	if mode == JarvisConsoleStatsStandard {
		return buckets
	}
	suppressed := total
	for _, value := range buckets {
		if value >= jarvisStatsSmallCell {
			suppressed -= value
		}
	}
	// A visible parent count must not reveal a small remainder by subtraction.
	if suppressed > 0 && suppressed < jarvisStatsSmallCell {
		return nil
	}
	out := make(map[string]int)
	for key, count := range buckets {
		if count >= jarvisStatsSmallCell {
			out[key] = count
		}
	}
	return out
}

func (s *jarvisConsoleStatsBuckets) report(window JarvisConsoleStatsWindow, start, end time.Time, mode JarvisConsoleStatsPrivacyMode) JarvisConsoleStats {
	report := JarvisConsoleStats{Window: window, Start: start, End: end, PrivacyMode: mode, Total: reportStatsCount(s.total, mode)}
	report.DecisionRoutes = reportStatsDimension(s.decision, s.total, mode)
	report.DeliveryRoutes = reportStatsDimension(s.delivery, s.total, mode)
	report.Preflight = reportStatsDimension(s.preflight, s.total, mode)
	report.ContextBindings = reportStatsDimension(s.bindings, s.total, mode)
	report.ContextBlocks = reportStatsDimension(s.blocks, s.total, mode)
	report.Retrieval = reportStatsDimension(s.retrieval, s.total, mode)
	report.FirstAnswers = reportStatsDimension(s.firstAnswers, s.total, mode)
	report.RepairResults = reportStatsDimension(s.repairs, s.total, mode)
	report.Templates = reportStatsDimension(s.templates, s.aSuccess, mode)
	report.GuardCodes = reportStatsDimension(s.guards, s.total, mode)
	if mode == JarvisConsoleStatsStandard {
		// Feedback uses two known labels. Publish each count even when no
		// votes used a label; the feedback rate still needs a denominator.
		report.Feedback = map[string]int{"helpful": s.feedback["helpful"], "not_helpful": s.feedback["not_helpful"]}
	} else {
		report.Feedback = reportStatsDimension(s.feedback, s.votes, mode)
	}
	report.TemplateHit = reportStatsRate(s.aSuccess, s.templateDenom, mode)
	report.BShare = reportStatsRate(s.bSelected, s.abDenom, mode)
	report.GuardRate = reportStatsRate(s.hardGuards, s.bSelected, mode)
	report.FeedbackRate = reportStatsRate(s.votes, s.feedbackDenom, mode)
	// Preserve complement suppression for counts displayed next to their
	// parent totals. In standard mode a count of zero remains well-defined.
	if mode == JarvisConsoleStatsStandard || reportStatsRate(s.bSuccess, s.bSelected, mode) != nil {
		report.BDelivered = reportStatsCount(s.bSuccess, mode)
	}
	if mode == JarvisConsoleStatsStandard || reportStatsRate(s.bFallback, s.bSelected, mode) != nil {
		report.BSafeFallback = reportStatsCount(s.bFallback, mode)
	}
	if mode == JarvisConsoleStatsStandard || reportStatsRate(s.zeroFallback, s.total, mode) != nil {
		report.ZeroModelFallback = reportStatsCount(s.zeroFallback, mode)
	}
	s.reportPhrases(&report, mode)
	return report
}

func (s *jarvisConsoleStatsBuckets) reportPhrases(report *JarvisConsoleStats, mode JarvisConsoleStatsPrivacyMode) {
	for key, bucket := range s.phrases {
		if !bucket.contributors.qualifies(mode) {
			continue
		}
		phrase, _ := jarvisquery.ObservationPhrase(key.key, key.version)
		row := JarvisConsoleStatsPhrase{
			Phrase: phrase, Count: bucket.contributors.count, PhraseKey: key.key, PhraseVersion: key.version,
			PreviousCardContext: bucket.contexts.report(mode),
		}
		if mode == JarvisConsoleStatsStandard {
			row.Signal = bucket.signal()
		}
		report.PhraseBuckets = append(report.PhraseBuckets, row)
	}
	slices.SortFunc(report.PhraseBuckets, func(a, b JarvisConsoleStatsPhrase) int {
		if byCount := cmp.Compare(b.Count, a.Count); byCount != 0 {
			return byCount
		}
		if byPhrase := cmp.Compare(a.Phrase, b.Phrase); byPhrase != 0 {
			return byPhrase
		}
		if byVersion := cmp.Compare(a.PhraseVersion, b.PhraseVersion); byVersion != 0 {
			return byVersion
		}
		return cmp.Compare(a.PhraseKey, b.PhraseKey)
	})
	if len(report.PhraseBuckets) > jarvisStatsPhraseTop {
		report.PhraseBuckets = report.PhraseBuckets[:jarvisStatsPhraseTop]
	}
	var published int
	for _, row := range report.PhraseBuckets {
		published += row.Count
	}
	if mode != JarvisConsoleStatsStandard && smallStatsRemainder(s.total-published) {
		report.PhraseBuckets = nil
		published = 0
	}
	unclassified := s.unclassified.contributors
	if mode == JarvisConsoleStatsStandard || unclassified.qualifies(mode) && !smallStatsRemainder(s.total-published-unclassified.count) {
		report.Unclassified = reportStatsCount(unclassified.count, mode)
	}

	report.PreviousCardContext = s.reportPreviousCardContext(report.PhraseBuckets, mode)
	if revision := jarvisquery.JarvisTemplateCatalogRevision(); revision > 0 {
		coverage := &JarvisConsoleStatsCoverage{Schema: 1, CatalogRevision: revision}
		for _, row := range report.PhraseBuckets {
			entry, ok := jarvisquery.JarvisPhraseCoverage(row.PhraseVersion, row.PhraseKey)
			if ok {
				coverage.Entries = append(coverage.Entries, JarvisConsoleStatsCoverageRow{
					PhraseKey: row.PhraseKey, PhraseVersion: row.PhraseVersion, State: entry.State, TemplateID: entry.TemplateID,
				})
			}
		}
		if len(coverage.Entries) != 0 {
			report.Coverage = coverage
		}
	}
}

func smallStatsRemainder(count int) bool {
	return count > 0 && count < jarvisStatsSmallCell
}
