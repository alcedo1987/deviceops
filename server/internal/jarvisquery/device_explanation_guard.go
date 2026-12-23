package jarvisquery

import (
	"math/big"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var (
	explanationMarkup            = regexp.MustCompile(`(?i)(?:[<>\x60|{}]|\[[^]]*\]\s*\(|\b[a-z][a-z0-9+.-]*://|\b(?:https?|javascript|data|mailto|tel|urn|ssh|file|jarvis):|\bwww\.|\b[a-z0-9_-]+\.(?:com|net|org|io|cn|test|local)\b|(?:^|\s)#{1,6}\s|\*\*|(?:^|\s)[*-]\s+)`)
	explanationSQL               = regexp.MustCompile(`(?i)\b(?:(?:select|pragma)\s+(?:[0-9(]|[a-z_]+\s*\()|(?:select\s+.+\s+from|insert\s+into|delete\s+from|update\s+.+\s+set|(?:drop|alter|create|truncate)\s+table|union\s+(?:all\s+)?select|show\s+tables)\b)`)
	explanationID                = regexp.MustCompile(`(?i)\b(?:dev[-_]?[0-9]+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{16,})\b`)
	explanationLongID            = regexp.MustCompile(`(?i)\b[a-z0-9_-]{12,}\b`)
	explanationQuotes            = regexp.MustCompile(`"([^"]*)"|'([^']*)'|“([^”]*)”|‘([^’]*)’|「([^」]*)」|『([^』]*)』`)
	explanationEntitySlot        = regexp.MustCompile(`(?:设备\s*(?:id|编号|名称|名)|组织(?:名称|名)?|项目(?:名称|名)?|区域(?:名称|名)?|部门(?:名称|名)?)(?:\s*[:=]\s*|\s*(?:名称|编号|名)?(?:叫|是|为)\s*)([^，。；！？、\s]+)`)
	explanationEntityPrefix      = regexp.MustCompile(`(?:组织|项目|区域|部门)(?:\s+([\p{Han}a-z][\p{Han}a-z0-9_-]{1,24})|([\p{Han}]{2,14})(?:的(?:设备|数据|结果)|(?:下|内)的))`)
	explanationEntitySuffix      = regexp.MustCompile(`([\p{Han}a-z0-9_-]{1,18})(?:组织|部门|公司|园区|药房|站点|机房|区域|项目|团队)`)
	explanationDiagnosis         = regexp.MustCompile(`(?i)(?:故障原因|离线原因|真正原因|根本原因|根因|故障诊断)(?:就是|是|为|在于|:)|(?:因为|由于).{0,28}(?:导致|造成).{0,15}(?:故障|掉线|损坏|系统异常)|(?:硬件损坏|路由器故障|网络中断|配置错误|掉电).{0,15}(?:导致|引起|造成|就是原因)|(?:故障|异常|离线|掉线)(?:(?:是由|由).{0,28}(?:造成|引起|导致)|源于|来自于)|\b(?:root cause|caused by|diagnosis:)\b`)
	explanationOperation         = regexp.MustCompile(`(?i)(?:请|建议|应该|需要|可以|务必|立即|尝试|最好|先|然后|后再|直接|应当|不得).{0,14}(?:修复|重启|关机|升级|恢复出厂|改配|修改配置|下发指令|安装补丁|拔掉|重新接入|刷新固件)|(?:^|[，,。!！？?;；。:：]\s*)(?:重启|关机|升级|修改配置|恢复出厂|安装补丁|修复|复位|拔掉|restart|reboot|upgrade|shutdown)\s*|\b(?:run|execute|try|please|must|should)\b.{0,24}\b(?:restart|reboot|upgrade|shutdown|repair|patch)\b`)
	explanationHistory           = regexp.MustCompile(`(?i)(?:同比|环比|比昨天|比上周|比之前|历史趋势|变化趋势|发展走势|将会|未来会|预计|趋势预测|可能会增加|可能会减少|(?:昨天|前天|上周|上月|历史|过去|未来).{0,18}(?:增加|减少|升高|降低|下降|上涨|趋势|对比|预测))|\b(?:trend|forecast|year.over.year|month.over.month)\b`)
	explanationCapabilityLimit   = regexp.MustCompile(`^(?:(?:这|该|此|当前|上一轮|仅|只|根据|依据|从|用|凭|能|就|平台|设备|状态|快照|结果|汇总|列表|分类|数据|口径|里|来看|内|上|其中|这张卡|\s){0,16})?(?:不能|无法|不足以|未提供|并不)(?:据此|用来)?(?:判断|得出|说明|证明|区分|推断|预测|诊断|确定|表示|用于)`)
	explanationNumber            = regexp.MustCompile(`(?:百分之\s*)?(?:[0-9]+(?:\.[0-9]+)?|[零〇一二两三四五六七八九十百千万亿]+(?:点[零〇一二两三四五六七八九]+)?)(?:\s*%)?`)
	explanationUnsupportedNumber = regexp.MustCompile(`(?i)(?:[+~≤≥<>−–—-]\s*[0-9]|[0-9]+\s*(?:[/⁄∕~–—-]\s*[0-9]|e[+-]?[0-9]|,[0-9]{3})|\b0x[0-9a-f]+\b|[0-9]\s*至\s*[0-9])`)
	explanationOpposedCount      = regexp.MustCompile(`(?:不是|并非|并不等于|不等于|不占|不足|不到|超过|多于|少于|大于|小于|不止|多达|近似|左右|上下|至少|至多|约有|大约|约为|接近)\s*$`)
)

func normalizeExplanationText(text string) string {
	return strings.ToLower(norm.NFKC.String(text))
}

func explanationTextFormat(text string) bool {
	trimmed := strings.TrimSpace(text)
	if !utf8.ValidString(text) || trimmed == "" || len(trimmed) > 640 || utf8.RuneCountInString(trimmed) > 200 {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point) ||
			(r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) {
			return false
		}
	}
	normalized := normalizeExplanationText(trimmed)
	if explanationMarkup.MatchString(normalized) || explanationSQL.MatchString(normalized) {
		return false
	}
	runes := []rune(normalized)
	sentences, content := 0, false
	for i, r := range runes {
		if strings.ContainsRune("。.!?", r) && !(r == '.' && i > 0 && i+1 < len(runes) && unicode.IsDigit(runes[i-1]) && unicode.IsDigit(runes[i+1])) {
			if content {
				sentences++
				content = false
			}
		} else if !unicode.IsSpace(r) {
			content = true
		}
	}
	if content {
		sentences++
	}
	return sentences >= 1 && sentences <= 3
}

func checkDeviceExplanation(turn ContextTurn, text string, refs []string) string {
	if !explanationTextFormat(text) {
		return ExplanationFormatInvalid
	}
	if !explanationAnchorValid(turn) {
		return ExplanationNumberMismatch
	}
	text = normalizeExplanationText(text)
	if explanationIntentDenied(text) {
		return ExplanationIntentDenied
	}
	if hasForbiddenExplanationEntity(text) {
		return ExplanationEntityDenied
	}
	if !verifyExplanationNumbers(turn, text, refs) {
		return ExplanationNumberMismatch
	}
	return ""
}

func explanationIntentDenied(text string) bool {
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool {
		return strings.ContainsRune("，,；;。！？!?", r)
	}) {
		clause = strings.TrimSpace(clause)
		if explanationCapabilityLimit.MatchString(clause) &&
			!hasAnyExplanationTerm(clause, "但", "不过", "然而", "却", "应当", "务必", "顺便", "接着", "原因已确定") {
			continue
		}
		reason := unsupportedQuestionReason(clause)
		if reason == rejectMonitoringOperation || explanationDiagnosis.MatchString(clause) ||
			explanationOperation.MatchString(clause) || explanationHistory.MatchString(clause) || futureMonitoringPrediction.MatchString(clause) ||
			hasAnyExplanationTerm(clause, "根因是", "根因为", "原因已确定", "设备肯定没有操作系统", "证明这些设备没有操作系统") {
			return true
		}
	}
	return false
}

func hasForbiddenExplanationEntity(text string) bool {
	if explanationID.MatchString(text) {
		return true
	}
	var intent Intent
	var filters []Filter
	if _, valid := extractEntities(text, &intent, &filters); !valid || intent.Organization != "" || len(filters) > 0 {
		return true
	}
	for _, token := range explanationLongID.FindAllString(text, -1) {
		if strings.IndexFunc(token, unicode.IsDigit) >= 0 || strings.ContainsAny(token, "_-") {
			return true
		}
	}
	for _, pattern := range []*regexp.Regexp{explanationQuotes, explanationEntitySlot, explanationEntityPrefix} {
		for _, match := range pattern.FindAllStringSubmatch(text, -1) {
			for _, value := range match[1:] {
				if strings.TrimSpace(value) != "" && !knownExplanationEntity(value) {
					return true
				}
			}
		}
	}
	for _, match := range explanationEntitySuffix.FindAllStringSubmatch(text, -1) {
		if !hasAnySuffix(match[1], "当前", "该", "此", "每个", "各个", "不同", "同一", "某个", "既定", "具体", "所属", "可见", "授权", "你的", "您的", "原有", "任何", "各", "按", "或", "及", "与", "和") {
			return true
		}
	}
	return false
}

func knownExplanationEntity(value string) bool {
	value = strings.TrimSpace(value)
	return slices.Contains([]string{"windows", "android", "linux", "macos", "online", "offline", "maintenance", "error", "unknown",
		"安卓", "在线", "离线", "故障", "维护中", "未知", "未知平台", "未上报", "未上报或其他", "其他",
		"总数", "设备总数", "显示数", "设备数", "已显示", "上限", "返回大小限制", "当前", "当前范围", "上一轮", "本次范围"}, value)
}

func hasAnySuffix(value string, suffixes ...string) bool {
	return slices.ContainsFunc(suffixes, func(suffix string) bool { return strings.HasSuffix(value, suffix) })
}

type explanationFact struct {
	id, unit string
	number   *big.Rat
	labels   []string
}

var platformExplanationLabels = map[string][]string{
	"windows": {"windows", "win"},
	"android": {"android", "安卓"},
	"linux":   {"linux"},
	"macos":   {"macos", "苹果电脑"},
	"unknown": {"未上报或其他", "未知平台", "未上报", "无法归类", "未归类", "unknown"},
}

var statusExplanationLabels = map[string][]string{
	"online":      {"在线", "online"},
	"offline":     {"离线", "offline"},
	"error":       {"故障", "error"},
	"maintenance": {"维护中", "维护", "maintenance"},
}

func explanationEvidenceRefs(turn ContextTurn) []string {
	facts := deviceExplanationFacts(turn)
	refs := make([]string, 0, len(facts))
	for _, fact := range facts {
		refs = append(refs, fact.id)
	}
	slices.Sort(refs)
	return refs
}

func deviceExplanationFacts(turn ContextTurn) []explanationFact {
	summary := turn.Summary
	if !summary.Valid(turn.Action) {
		return nil
	}
	var facts []explanationFact
	add := func(id, unit string, count int64, labels ...string) {
		facts = append(facts, explanationFact{id, unit, new(big.Rat).SetInt64(count), labels})
	}
	add("total", "台", summary.Total, "设备总数", "总设备", "匹配总数", "总数", "共统计", "共匹配",
		"总计", "合计", "一共", "共计", "共", "总共有")
	add("heartbeat_seconds", "秒", heartbeatOfflineSeconds, "心跳阈值", "心跳超过", "心跳早于", "心跳间隔", "心跳", "阈值")
	if turn.Action == List {
		add("shown", "条", *summary.Shown, "已显示", "已返回", "仅显示", "仅列出", "只返回", "只显示", "显示", "列出", "展示", "前")
		add("limit", "条", int64(summary.Limit), "本次上限", "实际限制", "本次限制", "本轮上限")
		add("default_limit", "条", DefaultLimit, "默认上限", "默认最多", "默认显示", "默认")
		add("max_limit", "条", MaxLimit, "单次最多", "单次上限", "最大上限", "最大条数", "最多", "最大")
	}
	for _, group := range []struct {
		dimension string
		counts    map[string]int64
		labels    map[string][]string
	}{{"platform", summary.Platform, platformExplanationLabels}, {"status", summary.Status, statusExplanationLabels}} {
		for key, labels := range group.labels {
			count, exists := group.counts[key]
			if !exists && len(group.counts) == 0 {
				want := Filter{Field: group.dimension, Op: "eq", Value: key}
				// An exact filter proves the count of that value, never a count for another value.
				exists = slices.Contains(turn.Filters, want) || turn.Query != nil && slices.Contains(turn.Query.Filters, want)
				count = summary.Total
			}
			if !exists {
				continue
			}
			id := group.dimension + "." + key
			add(id, "台", count, labels...)
			if summary.Total > 0 {
				// Non-negative round-half-up to a tenth with exact arithmetic at the context limit.
				numerator := new(big.Int).Mul(big.NewInt(count), big.NewInt(1000))
				denominator := big.NewInt(summary.Total)
				tenths, rem := new(big.Int), new(big.Int)
				tenths.QuoRem(numerator, denominator, rem)
				if rem.Lsh(rem, 1).Cmp(denominator) >= 0 {
					tenths.Add(tenths, big.NewInt(1))
				}
				facts = append(facts, explanationFact{id + ".percent", "%", big.NewRat(tenths.Int64(), 10), labels})
			}
		}
	}
	return facts
}

func verifyExplanationNumbers(turn ContextTurn, text string, refs []string) bool {
	facts := deviceExplanationFacts(turn)
	if explanationUnsupportedNumber.MatchString(text) ||
		strings.IndexFunc(text, func(r rune) bool { return unicode.IsNumber(r) && (r < '0' || r > '9') && r != '〇' }) >= 0 ||
		!verifyImplicitExplanationNumbers(text, facts) ||
		hasAnyExplanationTerm(text, "因为", "由于", "所以", "导致") &&
			hasAnyExplanationTerm(text, "返回大小限制", "字节预算", "字节限制") &&
			turn.Summary.Truncation != TruncationBoth && turn.Summary.Truncation != TruncationPayloadBudget {
		return false
	}
	var previousGroup string
	for _, token := range explanationNumber.FindAllStringIndex(text, -1) {
		begin, end := token[0], token[1]
		raw := text[begin:end]
		before, after := metricClause(text, begin, end)
		if isExplanationIdiom(raw, before, after) {
			continue
		}
		unit, hasPercentPrefix := "", strings.HasPrefix(raw, "百分之")
		if hasPercentPrefix || strings.HasSuffix(raw, "%") {
			unit = "%"
			if hasPercentPrefix && strings.HasSuffix(raw, "%") {
				return false
			}
		} else {
			tail := strings.TrimLeftFunc(after, unicode.IsSpace)
			for _, suffix := range []string{"台", "条", "秒", "毫秒", "分", "小时", "天", "月", "年", "个"} {
				if strings.HasPrefix(tail, suffix) {
					unit = suffix
					break
				}
			}
			if unit == "" && strings.HasPrefix(tail, "行") {
				unit = "条"
			}
		}
		value, ok := parseExplanationNumber(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "百分之"), "%")))
		if !ok {
			return false
		}
		if unit == "%" && !validExplanationDenominator(before) ||
			unit != "秒" && (explanationOpposedCount.MatchString(before) ||
				hasAnyPrefix(strings.TrimSpace(after), "台左右", "条左右", "台上下", "条上下", "多台", "余台", "几台", "多条", "余条", "几条")) {
			return false
		}
		fact := nearestExplanationFact(facts, before, after, unit, previousGroup, refs)
		if fact == nil || fact.number.Cmp(value) != 0 || !validExplanationLimitCause(turn.Summary, fact.id, before+after) {
			return false
		}
		if strings.HasPrefix(fact.id, "platform.") || strings.HasPrefix(fact.id, "status.") {
			previousGroup = strings.TrimSuffix(fact.id, ".percent")
		}
	}
	return true
}

func validExplanationLimitCause(summary *CollectionSummary, id, clause string) bool {
	if !slices.Contains([]string{"default_limit", "max_limit", "limit"}, id) ||
		!hasAnyExplanationTerm(clause, "因为", "由于", "所以", "导致") {
		return true
	}
	if summary.Truncation != TruncationQueryLimit {
		return false
	}
	return (id != "default_limit" || summary.Limit == DefaultLimit) &&
		(id != "max_limit" || summary.Limit == MaxLimit)
}

func metricClause(text string, begin, end int) (string, string) {
	left, right := text[:begin], text[end:]
	const separators = "，,、;；。!?！？\n"
	for i, r := range left {
		if explanationClauseSeparator(text, i, r, separators) {
			left = text[i+utf8.RuneLen(r) : begin]
		}
	}
	for i, r := range right {
		if explanationClauseSeparator(text, end+i, r, separators) {
			right = right[:i]
			break
		}
	}
	return left, right
}

func explanationClauseSeparator(text string, i int, r rune, separators string) bool {
	return strings.ContainsRune(separators, r) || r == '.' &&
		!(i > 0 && i+1 < len(text) && text[i-1] >= '0' && text[i-1] <= '9' && text[i+1] >= '0' && text[i+1] <= '9')
}

func validExplanationDenominator(before string) bool {
	_, denom, explicit := strings.Cut(before, "占")
	if !explicit {
		denom = before
	}
	if hasAnyExplanationTerm(denom, "已显示", "已返回", "显示的", "当中的一部分", "已上报的") {
		return false
	}
	if !explicit {
		return true
	}
	for _, dimension := range []map[string][]string{platformExplanationLabels, statusExplanationLabels} {
		for _, labels := range dimension {
			if hasAnyExplanationTerm(denom, labels...) {
				return false
			}
		}
	}
	return true
}

func isExplanationIdiom(token, before, after string) bool {
	if token == "一" {
		if hasAnySuffix(strings.TrimSpace(before), "没有", "无") && hasAnyPrefix(strings.TrimSpace(after), "台在线", "台离线") ||
			hasAnyPrefix(after, "台都不在线", "台都不离线", "台在线设备都没有", "台离线设备都没有") {
			return true
		}
		if hasAnySuffix(before, "上", "这", "该", "第", "前", "同", "唯", "单", "某") ||
			hasAnyPrefix(after, "种", "类", "组", "项", "部分", "些", "般", "起", "样", "致", "方面", "旦") {
			return true
		}
	}
	return token == "四" && hasAnyPrefix(after, "种平台", "类平台", "个平台", "端平台", "端")
}

func hasAnyPrefix(value string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(value, prefix) })
}

func nearestExplanationFact(facts []explanationFact, before, after, unit, previousGroup string, refs []string) *explanationFact {
	var best *explanationFact
	bestScore, ambiguous := 0, false
	for i := range facts {
		fact := &facts[i]
		if unit != "" && fact.unit != unit || unit == "" && fact.unit != "台" && fact.unit != "条" {
			continue
		}
		score := explanationMetricScore(before, after, fact.labels)
		if score == 0 && unit == "%" && previousGroup != "" && fact.id == previousGroup+".percent" &&
			hasAnyExplanationTerm(before, "这组", "该组", "这一类", "该类", "它们") {
			score = 35
		}
		if score == 0 && fact.id == "total" && unit == "台" &&
			hasAnyExplanationTerm(before+after, "上一轮", "快照", "本次范围") &&
			!hasAnyExplanationTerm(before+after, "其中", "占", "部分", "这组", "该组") {
			score = 15
		}
		if score > 0 && slices.Contains(refs, fact.id) {
			score++
		}
		if score > bestScore {
			best, bestScore, ambiguous = fact, score, false
		} else if score > 0 && score == bestScore {
			ambiguous = true
		}
	}
	if ambiguous || best == nil {
		return nil
	}
	if unit == "" || unit == "台" || unit == "%" {
		// A nearby group label must not be authenticated by a different field
		// merely because its own count is absent from the verified snapshot.
		for _, group := range []struct {
			prefix string
			labels map[string][]string
		}{{"platform.", platformExplanationLabels}, {"status.", statusExplanationLabels}} {
			for key, labels := range group.labels {
				if group.prefix+key != strings.TrimSuffix(best.id, ".percent") &&
					explanationMetricScore(before, after, labels) >= bestScore {
					return nil
				}
			}
		}
	}
	return best
}

func explanationMetricScore(before, after string, labels []string) int {
	score := 0
	for _, label := range labels {
		if i := strings.LastIndex(before, label); i >= 0 {
			score = max(score, 100+utf8.RuneCountInString(label)*3-utf8.RuneCountInString(before[i+len(label):])*4)
		}
		if i := strings.Index(after, label); i >= 0 {
			score = max(score, 96+utf8.RuneCountInString(label)*3-utf8.RuneCountInString(after[:i])*4)
		}
	}
	return score
}

func verifyImplicitExplanationNumbers(text string, facts []explanationFact) bool {
	var wanted []string
	if hasAnyExplanationTerm(text, "没有在线设备", "没有设备在线", "无在线设备", "没有一台在线", "一台都不在线", "一台在线设备都没有", "没有任何在线设备") {
		wanted = append(wanted, "status.online")
	}
	if hasAnyExplanationTerm(text, "没有离线设备", "没有设备离线", "无离线设备", "没有一台离线", "一台都不离线", "一台离线设备都没有", "没有任何离线设备") {
		wanted = append(wanted, "status.offline")
	}
	for _, id := range wanted {
		if !slices.ContainsFunc(facts, func(fact explanationFact) bool { return fact.id == id && fact.number.Sign() == 0 }) {
			return false
		}
	}
	if hasAnyExplanationTerm(text, "全是未上报", "都是未上报", "全部归入未上报", "全部归到未上报", "均归入未上报", "均归到未上报") {
		var total, unknown *big.Rat
		for _, fact := range facts {
			switch fact.id {
			case "total":
				total = fact.number
			case "platform.unknown":
				unknown = fact.number
			}
		}
		return total != nil && unknown != nil && total.Sign() > 0 && total.Cmp(unknown) == 0
	}
	return true
}

func parseExplanationNumber(raw string) (*big.Rat, bool) {
	if raw == "" {
		return nil, false
	}
	if raw[0] >= '0' && raw[0] <= '9' {
		return new(big.Rat).SetString(raw)
	}
	integer, fraction, hasFraction := strings.Cut(raw, "点")
	count, ok := parseChineseExplanationInteger(integer)
	if !ok {
		return nil, false
	}
	if !hasFraction {
		return new(big.Rat).SetInt(count), true
	}
	var decimal strings.Builder
	decimal.WriteString(count.String())
	decimal.WriteByte('.')
	for _, r := range fraction {
		value, ok := chineseExplanationDigit(r)
		if !ok {
			return nil, false
		}
		decimal.WriteByte(byte(value) + '0')
	}
	return new(big.Rat).SetString(decimal.String())
}

func chineseExplanationDigit(r rune) (int64, bool) {
	if r == '〇' {
		return 0, true
	}
	if r == '两' {
		return 2, true
	}
	i := slices.Index([]rune("零一二三四五六七八九"), r)
	return int64(i), i >= 0
}

func parseChineseExplanationInteger(text string) (*big.Int, bool) {
	if !strings.ContainsAny(text, "十百千万亿") {
		var numbers strings.Builder
		for _, r := range text {
			value, ok := chineseExplanationDigit(r)
			if !ok {
				return nil, false
			}
			numbers.WriteByte(byte(value) + '0')
		}
		return new(big.Int).SetString(numbers.String(), 10)
	}
	var total, group int64
	var previousSmall int64 = 10000
	var previousLarge int64 = 10000000000
	var digit int64 = -1
	for i, r := range text {
		if value, ok := chineseExplanationDigit(r); ok {
			if digit > 0 {
				return nil, false
			}
			digit = value
			continue
		}
		var unit int64
		switch r {
		case '十':
			unit = 10
		case '百':
			unit = 100
		case '千':
			unit = 1000
		case '万':
			unit = 10000
		case '亿':
			unit = 100000000
		default:
			return nil, false
		}
		if unit < 10000 {
			if i == 0 && unit == 10 {
				digit = 1
			}
			if digit < 1 || unit >= previousSmall {
				return nil, false
			}
			group += digit * unit
			previousSmall = unit
		} else {
			group += max(digit, 0)
			if group == 0 || unit >= previousLarge || group > (MaxCollectionCount-total)/unit {
				return nil, false
			}
			total += group * unit
			group, previousSmall, previousLarge = 0, 10000, unit
		}
		digit = -1
	}
	return big.NewInt(total + group + max(digit, 0)), true
}
