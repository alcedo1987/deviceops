package jarvisquery

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Intent struct {
	Query          *Query
	Target         string
	Remote         bool
	ExplicitAction bool
	Organization   string
}

var (
	entitySlot      = regexp.MustCompile("(?i)(设备\\s*id|设备名称包含|设备名包含|设备名称|设备名|组织)(?:\\s*[:：=]\\s*|\\s*为\\s*|\\s*)(?:[“「]([^”」]+)[”」]|\"([^\"]+)\"|\\x60([^\\x60]+)\\x60)")
	plainSlot       = regexp.MustCompile("(?i)(设备\\s*id|设备名称包含|设备名包含|设备名称|设备名|组织)(?:\\s*[:：=]\\s*|\\s*为\\s*|\\s+)([^\\s，,。！!？?；;]+)")
	platformVersion = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])(?:win(?:dows)?\s*(?:xp|vista|7|8(?:\.1)?|10|11)|windows\s+server(?:\s+\d{4})?|(?:android|安卓|macos|osx)\s*(?:版本\s*)?\d{1,2}(?:\.\d+){0,2})(?:$|[^a-z0-9_-])`)
)

var (
	futureMonitoringPrediction = regexp.MustCompile(`(?:明天|后天|下周|下个月|未来|接下来).{0,6}(?:会|可能|将).{0,4}(?:有|发生|出现)`)
	scopedFaultRange           = regexp.MustCompile(`^(?:查看|列出)?(?:(?:(?:当前|现在|目前)?(?:全部|所有)|当前可见|当前范围内|权限范围内)(?:设备|终端)?的?|当前有哪些)(?:(未解决|已解决)的?)?(?:故障详情|故障明细|故障问题)$`)
)

var shortcutPhrases = map[string][]string{
	"todos":         {"待办", "今天待办", "今日待办", "汇总今天待办", "今天的待办汇总", "待处置", "总览"},
	"devices":       {"设备管理", "设备列表", "异常和离线设备"},
	"remote":        {"远程桌面入口"},
	"recovery":      {"待审批的恢复提案", "恢复提案", "待审批提案"},
	"files":         {"终端拉取文件", "终端文件拉取", "文件拉取", "拉取文件"},
	"release":       {"升级与下发", "软件发布", "发布任务"},
	"investigation": {"设备调查", "恢复事件中心"},
	"setup":         {"快速装机"},
	"credentials":   {"自动化装机密钥", "装机密钥"},
}

var phraseTokens = func() []string {
	tokens := []string{
		"帮我搜一下", "帮我搜索", "帮我搜", "帮我查一下", "帮我查", "带我去", "打开", "列出来", "列出",
		"现在有多少", "一共有多少", "有多少", "还有多少", "多少", "有几台", "几台", "总数", "数量", "统计",
		"分别按平台", "按平台分组", "按平台", "分别按状态", "按状态分组", "按状态",
		"远程桌面", "远程操作", "远程连接", "远控", "连上",
		"windows", "macos", "android", "unknown", "linux", "安卓", "苹果电脑", "未知平台",
		"online", "offline", "error", "maintenance", "在线", "离线", "掉线", "故障", "维护中", "连着网", "活着",
		"设备", "终端", "机器", "机子", "有哪些", "哪些", "查看", "查找", "搜索",
		"给我看一下", "查一下", "帮我", "我想", "请问", "请", "现在", "当前", "目前", "一下", "一台", "台", "的", "个", "吗", "呢", "有", "看", "在",
	}
	slices.SortStableFunc(tokens, func(a, b string) int { return len(b) - len(a) })
	return tokens
}()

var enumAliases = map[string]Filter{
	"windows": {"platform", "eq", "windows"}, "linux": {"platform", "eq", "linux"},
	"macos": {"platform", "eq", "macos"}, "android": {"platform", "eq", "android"},
	"unknown": {"platform", "eq", "unknown"}, "未知平台": {"platform", "eq", "unknown"},
	"安卓": {"platform", "eq", "android"}, "苹果电脑": {"platform", "eq", "macos"},
	"online": {"status", "eq", "online"}, "在线": {"status", "eq", "online"}, "连着网": {"status", "eq", "online"}, "活着": {"status", "eq", "online"},
	"offline": {"status", "eq", "offline"}, "离线": {"status", "eq", "offline"}, "掉线": {"status", "eq", "offline"},
	"error": {"status", "eq", "error"}, "故障": {"status", "eq", "error"},
	"maintenance": {"status", "eq", "maintenance"}, "维护中": {"status", "eq", "maintenance"},
}

var enumWords = []string{"windows", "linux", "macos", "android", "unknown", "online", "offline", "error", "maintenance"}

// ResolveIntent handles bounded Buddy requests and Console fallback queries.
// Resolve any organization against the actor's tree before building a plan.
func ResolveIntent(ctx context.Context, retriever Retriever, input string, catalog []CatalogEntry) (Intent, error) {
	var result Intent
	filters := make([]Filter, 0, 4)
	left, valid := extractEntities(input, &result, &filters)
	if !valid || unsupportedQuestion(left) {
		return Intent{}, nil
	}
	matches, err := retriever.Search(ctx, left, catalog)
	if err != nil {
		return Intent{}, err
	}
	if len(matches) > 0 && len(filters) == 0 && result.Organization == "" {
		for _, match := range matches {
			target := match.Entry.ID
			if exactShortcut(left, shortcutPhrases[target]) {
				return Intent{Target: target, ExplicitAction: true}, nil
			}
		}
	}

	if matched, ok := semanticDeviceIntent(left, filters, result.Organization, matches); ok {
		return matched, nil
	}
	parsed := parseDevicePhrase(left, filters)
	if parsed == nil {
		return Intent{}, nil
	}
	result.ExplicitAction = parsed.explicit
	if parsed.unrecognized != "" {
		// An unmarked organization must match a visible node exactly.
		if result.Organization != "" || !parsed.device || !bareOrganization(parsed.unrecognized) {
			return Intent{}, nil
		}
		result.Organization = parsed.unrecognized
	}
	if parsed.remote {
		if !candidateMatched(matches, RemotePicker) {
			return Intent{}, ErrRemoteForbidden
		}
		unknownPlatform := slices.Contains(parsed.filters, Filter{"platform", "eq", "unknown"})
		if parsed.action == Aggregate || len(parsed.groups) != 0 || unknownPlatform ||
			!setFilter(&parsed.filters, Filter{"status", "eq", "online"}) {
			return Intent{}, nil
		}
		result.Remote = true
		result.Target = "remote"
		result.Query = &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
			Filters: parsed.filters, Limit: RemoteLimit, RemoteSelection: true}
		return result, nil
	}
	platformOnly := len(parsed.filters) == 1 && parsed.filters[0].Field == "platform"
	if !candidateMatched(matches, DatasetDevices) ||
		parsed.action == "" && !parsed.lookup ||
		!parsed.device && len(parsed.filters) == 0 && result.Organization == "" ||
		!parsed.device && platformOnly && !parsed.lookup && !(parsed.deviceUnit && parsed.action == Aggregate) {
		return Intent{}, nil
	}
	if parsed.lookup && parsed.action == "" {
		parsed.action = Lookup
	}
	if len(parsed.groups) != 0 && parsed.action != Aggregate {
		return Intent{}, nil
	}
	result.Target = "devices"
	result.Query = &Query{
		DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: parsed.action,
		Filters: parsed.filters, GroupBy: parsed.groups, Metrics: []string{DeviceCount},
	}
	return result, nil
}

func candidateMatched(matches []Match, id string) bool {
	return slices.ContainsFunc(matches, func(m Match) bool { return m.Entry.ID == id && m.Score > 0 })
}

func exactShortcut(text string, phrases []string) bool {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || strings.ContainsRune("。？！?!", r) {
			return -1
		}
		return r
	}, text)
	for _, prefix := range []string{"帮我打开", "帮我查看", "打开", "查看", "看看", "带我去"} {
		if next, ok := strings.CutPrefix(text, prefix); ok {
			text = next
			break
		}
	}
	return slices.Contains(phrases, text)
}

func extractEntities(input string, intent *Intent, filters *[]Filter) (string, bool) {
	for _, pattern := range []*regexp.Regexp{entitySlot, plainSlot} {
		valid := true
		input = pattern.ReplaceAllStringFunc(input, func(part string) string {
			values := pattern.FindStringSubmatch(part)
			marker := strings.Join(strings.Fields(strings.ToLower(values[1])), "")
			value := ""
			for _, v := range values[2:] {
				if v != "" {
					value = v
					break
				}
			}
			switch marker {
			case "组织":
				valid = valid && intent.Organization == "" && validValue(value, 256)
				intent.Organization = value
			case "设备名", "设备名称":
				valid = valid && validValue(value, 256) && setFilter(filters, Filter{"name", "eq", value})
			case "设备名包含", "设备名称包含":
				valid = valid && validValue(value, 256) && setFilter(filters, Filter{"name", "contains", value})
			case "设备id":
				valid = valid && validValue(value, 256) && setFilter(filters, Filter{"device_id", "eq", value})
			}
			return " 设备 "
		})
		if !valid {
			return "", false
		}
	}
	return input, true
}

type parsedPhrase struct {
	filters      []Filter
	groups       []string
	action       string
	unrecognized string
	device       bool
	deviceUnit   bool
	lookup       bool
	remote       bool
	explicit     bool
}

func parseDevicePhrase(input string, filters []Filter) *parsedPhrase {
	p := &parsedPhrase{filters: filters, lookup: len(filters) > 0}
	var unknown strings.Builder
	for rest := input; rest != ""; {
		word := prefixWord(strings.ToLower(rest), phraseTokens)
		if word != "" {
			rest = rest[len(word):]
		} else {
			r, n := utf8.DecodeRuneInString(rest)
			if asciiWord(r) {
				end := strings.IndexFunc(rest, func(c rune) bool { return !asciiWord(c) })
				if end < 0 {
					end = len(rest)
				}
				segment := rest[:end]
				rest = rest[end:]
				if corrected := correctEnum(strings.ToLower(segment)); corrected != "" {
					word = corrected
				} else {
					unknown.WriteString(segment)
					continue
				}
			} else {
				if !unicode.IsSpace(r) && !strings.ContainsRune("。？！?!，,、.\x60", r) {
					unknown.WriteRune(r)
				}
				rest = rest[n:]
				continue
			}
		}
		if enum, ok := enumAliases[word]; ok {
			if !setFilter(&p.filters, enum) {
				return nil
			}
			continue
		}
		switch word {
		case "设备", "终端", "机器", "机子":
			p.device = true
		case "远程桌面", "远程操作", "远程连接", "远控", "连上":
			p.remote = true
		case "有几台", "几台":
			p.deviceUnit = true
			p.action = Aggregate
		case "一台", "台":
			p.deviceUnit = true
		case "现在有多少", "一共有多少", "有多少", "还有多少", "多少", "总数", "数量", "统计":
			p.action = Aggregate
		case "帮我搜", "帮我搜索", "帮我搜一下", "帮我查", "帮我查一下", "打开", "列出", "列出来", "带我去", "查一下":
			p.explicit = true
			if p.action == "" {
				p.action = List
			}
		case "有哪些", "哪些", "查看", "查找", "搜索":
			if p.action == "" {
				p.action = List
			}
		case "按平台", "按平台分组", "分别按平台":
			p.groups = append(p.groups, "platform")
		case "按状态", "按状态分组", "分别按状态":
			p.groups = append(p.groups, "status")
		}
	}
	if p.lookup && p.action == List {
		p.action = Lookup
	}
	p.unrecognized = unknown.String()
	return p
}

func bareOrganization(raw string) bool {
	return validValue(raw, 96) && !strings.ContainsAny(raw, "和与或及") &&
		strings.IndexFunc(raw, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' }) < 0
}

func unsupportedQuestion(raw string) bool {
	return datasetQuestionRejection(raw, "") != ""
}

func unsupportedQuestionReason(raw string) QueryRejection {
	if platformVersion.MatchString(raw) {
		return rejectUnsupportedFilter
	}
	for _, word := range []string{"对比", "在线率", "离线率", "掉线率", "趋势", "下降"} {
		if strings.Contains(raw, word) {
			return rejectHistoricalTrend
		}
	}
	lower := strings.ToLower(raw)
	monitoring := mentionsAny(lower, "故障", "告警", "健康", "遥测", "cpu", "内存", "磁盘")
	if monitoring && (mentionsAny(lower, "诊断报告", "故障报告", "整改方案", "修复方案", "处置方案", "排查方案",
		"整改建议", "修复建议", "根因分析", "推断根因", "分析根因", "写报告", "生成报告") ||
		strings.Contains(lower, "根因") && mentionsAny(lower, "评估", "分析", "推断")) {
		return rejectMonitoringOperation
	}
	for _, word := range []string{"平均", "超过", "排除", "不是", "不要", "以外", "除外"} {
		if strings.Contains(raw, word) {
			return rejectUnsupportedFilter
		}
	}
	if monitoring && (mentionsAny(lower, "预测", "预判", "如何修复", "怎么修复", "自动修复", "帮我修复", "执行修复") ||
		futureMonitoringPrediction.MatchString(lower)) {
		return rejectMonitoringOperation
	}
	return ""
}

func datasetQuestionRejection(raw, dataset string) QueryRejection {
	if reason := unsupportedQuestionReason(raw); reason != "" {
		return reason
	}
	return datasetQualifierRejection(raw, dataset)
}

func datasetQualifierRejection(raw, dataset string) QueryRejection {
	switch dataset {
	case DatasetDeliveryOutcomes, DatasetFaultEvents:
		return ""
	case DatasetDeviceHealth:
		if mentionsAny(raw, "昨天", "上周", "上月") {
			return rejectHistoricalTrend
		}
	default:
		if mentionsAny(raw, "昨天", "上周", "上月", "最近") {
			return rejectHistoricalTrend
		}
		if strings.Contains(raw, "失败") {
			return rejectUnsupportedFilter
		}
	}
	return ""
}

// RequestedDataset finds explicit reporting intent for the native permission
// precheck. User-provided device and organization values are not intent words.
// A mixed question is left to the planner's cross-dataset rejection.
func RequestedDataset(input string) string {
	return analyzeConsoleQuestion(input).requestedDataset()
}

type consoleQuestion struct {
	entities              Intent
	filters               []Filter
	remaining             string
	valid                 bool
	dataset               string
	mixed                 bool
	unsupported           QueryRejection
	ref                   threadReference
	faultDetail           bool
	monitoring            monitoringPhrase
	faultInventory        bool
	explain               bool
	collection            *parsedPhrase
	collectionNeedsTarget bool
}

func analyzeConsoleQuestion(input string) consoleQuestion {
	var q consoleQuestion
	q.remaining, q.valid = extractEntities(strings.TrimSpace(input), &q.entities, &q.filters)
	if !q.valid {
		return q
	}
	lower := strings.ToLower(q.remaining)
	explicit := parseExplicitDeviceRefs(lower)
	q.faultDetail = faultDetailPhrase(lower)
	q.unsupported = unsupportedQuestionReason(q.remaining)
	key := monitoringPhraseKey(q.remaining)
	noSelector := len(q.filters) == 0 && q.entities.Organization == ""
	q.monitoring = classifyMonitoringPhrase(q.remaining, key, noSelector)
	q.dataset, q.mixed = reportingIntent(q.remaining, len(q.filters) > 0, q.monitoring)
	q.ref = contextReference(input, q.remaining, q.dataset, explicit, q.monitoring)
	explanation := resultExplanationPhrase(key, q.ref.kind == threadCollection)
	singleTarget := mentionsAny(lower, "远程", "远控", "连上", "接管", "单台", "某一台", "设备id", "选一台", "指定一台", "查找一台") ||
		!explanation && q.ref.kind == threadCollection && mentionsAny(lower, "一台", "一部", "单个")
	q.collectionNeedsTarget = q.ref.kind == threadCollection && (q.dataset == DatasetDeviceHealth || q.faultDetail || singleTarget)
	if q.dataset == "" && !q.mixed && noSelector && !q.faultDetail &&
		!singleTarget {
		if q.ref.kind == threadCollection {
			q.collection = parseCollectionRequest(lower)
		}
		if q.collection == nil && explanation && (q.ref.kind == noThreadReference || q.ref.kind == threadCollection || q.ref.kind == threadSameDataset) {
			q.explain = true
			// The confirmation phrase contains the existing negative-filter
			// marker "不是", but does not request a negated filter.
			q.unsupported = unsupportedQuestionReason(strings.ReplaceAll(q.remaining, "是不是", "是否"))
			if q.unsupported == "" && mentionsAny(lower, "修复", "处置", "根因", "诊断", "重启", "整改", "升级", "改配置", "排查", "预测") {
				q.unsupported = rejectMonitoringOperation
			}
		}
	}
	if q.ref.kind == threadCollection && q.collection == nil && !q.explain {
		q.ref.kind = threadAmbiguousDevices
	}
	if noSelector && isFaultInventoryPhrase(key) {
		if key == "只看故障设备" {
			q.faultInventory = q.ref.kind == threadSameDataset
		} else {
			q.faultInventory = q.ref.kind == noThreadReference
		}
	}
	// Existing reporting intent (including release references and mixed intent)
	// takes precedence over activating fault detail through a thread selector.
	if q.unsupported == "" && q.dataset == "" && !q.mixed && q.faultDetail &&
		q.ref.explicitDevice() && (q.ref.kind != threadDevicePosition || q.ref.position > 0) &&
		q.entities.Organization == "" {
		if parsed := parseDevicePhrase(q.remaining, q.filters); parsed != nil && !parsed.remote {
			q.dataset, q.mixed = reportingIntent(q.remaining, true, q.monitoring)
		}
	}
	return q
}

func (q consoleQuestion) requestedDataset() string {
	if !q.valid || q.unsupported != "" || q.mixed {
		return ""
	}
	return q.dataset
}

func (q consoleQuestion) needsThreadContext() bool {
	return q.valid && q.unsupported == "" && !q.mixed && !q.collectionNeedsTarget &&
		datasetQualifierRejection(q.remaining, q.dataset) == "" &&
		(q.ref.kind != noThreadReference || q.explain)
}

func resultExplanationPhrase(key string, explicitCollection bool) bool {
	resultMetric := mentionsAny(key, "未上报", "未归类", "系统平台", "平台类型", "平台字段", "未知平台", "识别平台", "没平台",
		"只显示", "没有显示", "显示了", "显示为", "截断", "总数", "统计口径", "归类", "归到其他", "算进", "算在") ||
		mentionsAny(key, "windows", "android", "linux", "macos", "安卓") && mentionsAny(key, "数量", "占比", "为0", "是0")
	aboutResult := resultMetric || mentionsAny(key, "在线", "离线", "心跳", "列表")
	return aboutResult && (mentionsAny(key, "为什么", "为何", "什么意思", "什么含义", "什么口径",
		"怎么理解", "说的是", "解释", "怎么只显示", "怎么只列", "怎么只有", "怎么会", "意味着",
		"怎么算", "怎么计算", "如何计算", "是什么原因", "表示什么", "代表什么", "指什么") ||
		(explicitCollection || resultMetric || mentionsAny(key, "在线是0", "在线为0", "在线是零", "在线为零")) &&
			(mentionsAny(key, "是不是", "是否") || mentionsAny(key, "没有", "都没", "算进", "算在") && strings.HasSuffix(key, "吗")))
}

func parseCollectionRequest(input string) *parsedPhrase {
	input = strings.TrimSpace(explicitDeviceReference.ReplaceAllString(input, ""))
	if mentionsAny(input, "一台", "一部", "单个") {
		return nil
	}
	// Only normalise phrasing surrounding a recognised collection filter or
	// explicit list/count. Unknown text does not acquire a query interpretation.
	narrow := mentionsAny(input, "只看", "筛选", "过滤", "仅看")
	input = strings.NewReplacer(
		"列出明细", "列出", "列成明细", "列出", "转成明细", "列出", "转为明细", "列出", "转明细", "列出", "查看明细", "列出",
		"列出列表", "列出", "列成列表", "列出", "转成列表", "列出", "转为列表", "列出", "查看列表", "列出",
		"未上报或其他", "未知平台", "未上报", "未知平台", "只看", "", "仅看", "", "筛选", "", "过滤", "", "把", "",
	).Replace(input)
	parsed := parseDevicePhrase(input, nil)
	if parsed == nil || parsed.remote || parsed.lookup || parsed.unrecognized != "" ||
		parsed.action == "" && (!narrow || len(parsed.filters) == 0) {
		return nil
	}
	return parsed
}

func (q consoleQuestion) usesClarificationBarrier() bool {
	return q.ref.kind == threadImplicitDevice || q.explain && q.ref.kind != threadCollection ||
		q.dataset == DatasetFaultEvents && q.faultDetail && q.ref.explicitDevice()
}

type monitoringPhrase struct {
	dataset     string
	implicit    bool
	scopedRange bool
	resolved    string
}

// Only the classification key drops a courtesy phrase and a request phrase.
// The original text still controls references, filters and rejections.
func monitoringPhraseKey(input string) string {
	input = strings.TrimSpace(strings.ToLower(input))
	input = stripMonitoringPrefix(input, "，,", "请帮我", "请问", "麻烦", "帮我", "给我", "请")
	input = stripMonitoringPrefix(input, "，,：:", "查一下", "看一下", "看看")
	return strings.Join(strings.Fields(strings.TrimRight(input, " \t\r\n？！。?!")), "")
}

func stripMonitoringPrefix(input, separators string, prefixes ...string) string {
	for _, prefix := range prefixes {
		if rest, ok := strings.CutPrefix(input, prefix); ok {
			rest = strings.TrimSpace(rest)
			first, size := utf8.DecodeRuneInString(rest)
			if strings.ContainsRune(separators, first) {
				rest = strings.TrimSpace(rest[size:])
			}
			return rest
		}
	}
	return input
}

func isFaultInventoryPhrase(key string) bool {
	switch key {
	case "有故障的设备", "有哪些故障设备", "列出全部故障设备", "查看所有故障设备", "当前全部故障终端", "只看故障设备", "再看这批里的故障设备":
		return true
	default:
		return false
	}
}

// The subject-less forms are deliberately bounded. In particular, bare
// "故障" in inventory requests remains the current device status.
func classifyMonitoringPhrase(input, key string, noSelector bool) monitoringPhrase {
	switch key {
	case "故障问题是什么", "什么故障", "故障原因是什么", "什么故障原因", "故障明细", "故障详情", "具体告警有哪些":
		return monitoringPhrase{dataset: DatasetFaultEvents, implicit: true}
	case "健康状况怎么样", "cpu和内存多少":
		return monitoringPhrase{dataset: DatasetDeviceHealth, implicit: true}
	case "最近有什么故障问题":
		return monitoringPhrase{dataset: DatasetFaultEvents, scopedRange: noSelector}
	}
	if noSelector {
		if match := scopedFaultRange.FindStringSubmatch(key); match != nil {
			m := monitoringPhrase{dataset: DatasetFaultEvents, scopedRange: true}
			switch match[1] {
			case "未解决":
				m.resolved = "false"
			case "已解决":
				m.resolved = "true"
			}
			return m
		}
	}
	input = strings.ToLower(input)
	if faultDetailPhrase(input) && (hasExplicitFaultPeriod(input) ||
		mentionsAny(input, "最近", "当前可见", "可见设备", "当前范围", "权限范围", "未解决", "已解决", "低级", "中级", "高级", "严重", "高危", "低危")) {
		return monitoringPhrase{dataset: DatasetFaultEvents}
	}
	return monitoringPhrase{}
}

func faultDetailPhrase(input string) bool {
	return mentionsAny(input, "故障问题", "故障原因", "什么故障", "故障明细", "故障详情")
}

func reportingIntent(raw string, hasDeviceSelector bool, monitoring monitoringPhrase) (dataset string, mixed bool) {
	raw = strings.ToLower(raw)
	release := mentionsAny(raw, DatasetDeliveryOutcomes, "发布结果", "发布任务", "升级结果", "下发结果",
		"安装成功", "安装失败", "下载成功", "下载失败", "release task", "release outcome", "task_id") ||
		mentionsAny(raw, "升级", "下发", "发布") && mentionsAny(raw, "本次", "这次", "此次", "成功", "失败", "完成", "结果", "重试", "统计")
	health := monitoring.dataset == DatasetDeviceHealth || mentionsAny(raw, DatasetDeviceHealth, "健康", "遥测", "cpu", "内存", "磁盘", "telemetry snapshot", "health snapshot")
	fault := monitoring.dataset == DatasetFaultEvents || hasDeviceSelector && faultDetailPhrase(raw) ||
		mentionsAny(raw, DatasetFaultEvents, "告警", "故障事件", "故障日志", "fault event", "alert", "按严重度", "按故障类型")
	if health && mentionsAny(raw, "告警数", "告警数量") && !mentionsAny(raw, DatasetFaultEvents, "告警明细", "故障事件", "故障日志") {
		fault = false
	}
	for _, candidate := range []struct {
		match bool
		id    string
	}{{release, DatasetDeliveryOutcomes}, {health, DatasetDeviceHealth}, {fault, DatasetFaultEvents}} {
		if candidate.match {
			if dataset != "" {
				return "", true
			}
			dataset = candidate.id
		}
	}
	return dataset, false
}

func mentionsAny(raw string, phrases ...string) bool {
	return slices.ContainsFunc(phrases, func(phrase string) bool { return strings.Contains(raw, phrase) })
}

var releaseTaskID = regexp.MustCompile("(?i)(?:task_id|任务\\s*(?:id|编号)|任务)\\s*(?:[:：=]|为)?\\s*[\"“「\x60]?([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\\b")

func explicitReleaseTaskID(raw string) string {
	match := releaseTaskID.FindStringSubmatch(raw)
	if len(match) != 0 {
		return strings.ToLower(match[1])
	}
	return ""
}

func setFilter(filters *[]Filter, f Filter) bool {
	for _, previous := range *filters {
		if previous.Field == f.Field {
			return previous == f
		}
	}
	*filters = append(*filters, f)
	return true
}

func correctEnum(word string) string {
	if len(word) < 4 {
		return ""
	}
	var match string
	for _, candidate := range enumWords {
		if oneEditApart(word, candidate) {
			if match != "" {
				return ""
			}
			match = candidate
		}
	}
	return match
}

func oneEditApart(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 || a == b {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	return a[i+1:] == b[i+1:] ||
		i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
