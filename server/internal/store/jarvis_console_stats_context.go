package store

type statsContributors struct {
	count    int
	accounts map[string]struct{}
	threads  map[string]struct{}
}

func (c *statsContributors) add(account, thread string) {
	c.count++
	if account != "" {
		if c.accounts == nil {
			c.accounts = make(map[string]struct{})
		}
		c.accounts[account] = struct{}{}
	}
	if thread != "" {
		if c.threads == nil {
			c.threads = make(map[string]struct{})
		}
		c.threads[thread] = struct{}{}
	}
}

func (c statsContributors) qualifies(mode JarvisConsoleStatsPrivacyMode) bool {
	if mode == JarvisConsoleStatsStandard {
		return len(c.accounts) >= 1 && len(c.threads) >= 1
	}
	return len(c.accounts) >= jarvisStatsSmallCell && len(c.threads) >= jarvisStatsMinThreads
}

// These rows never leave the scanner. They let strict mode check whether the
// aggregate and an already-published phrase breakdown expose a small remainder
// when compared. Their count cannot exceed the report's SQL scan budget.
type statsCardContextRow struct {
	context, account, thread string
	bucket                   *statsPhraseCount
}

type statsCardContexts map[string]*statsContributors

func statsPreviousCardContext(value string) string {
	switch value {
	case "summary", "list", "none":
		return value
	default:
		return ""
	}
}

func (c *statsCardContexts) add(row statsCardContextRow) {
	if *c == nil {
		*c = make(statsCardContexts)
	}
	cell := (*c)[row.context]
	if cell == nil {
		cell = &statsContributors{}
		(*c)[row.context] = cell
	}
	cell.add(row.account, row.thread)
}

func (c statsCardContexts) allQualify(mode JarvisConsoleStatsPrivacyMode) bool {
	for _, cell := range c {
		if !cell.qualifies(mode) {
			return false
		}
	}
	return true
}

func (c statsCardContexts) report(mode JarvisConsoleStatsPrivacyMode) map[string]int {
	// Include legacy rows when testing the subtotal. Publishing any of the
	// known categories could otherwise reveal a small missing category.
	if mode != JarvisConsoleStatsStandard && !c.allQualify(mode) {
		return nil
	}
	report := make(map[string]int)
	for key, cell := range c {
		if key != "" {
			report[key] = cell.count
		}
	}
	return report
}

func (s *jarvisConsoleStatsBuckets) reportPreviousCardContext(phrases []JarvisConsoleStatsPhrase, mode JarvisConsoleStatsPrivacyMode) map[string]int {
	report := s.contexts.report(mode)
	if mode == JarvisConsoleStatsStandard || len(report) == 0 {
		return report
	}
	visible := make(map[*statsPhraseCount]struct{})
	for _, row := range phrases {
		if len(row.PreviousCardContext) > 0 {
			visible[s.phrases[statsPhraseKey{row.PhraseKey, row.PhraseVersion}]] = struct{}{}
		}
	}
	if len(visible) == 0 {
		return report
	}
	var complement statsCardContexts
	for _, row := range s.contextRows {
		if _, released := visible[row.bucket]; !released {
			complement.add(row)
		}
	}
	if !complement.allQualify(mode) {
		return nil
	}
	return report
}
