package jarvisquery

import (
	"context"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type CatalogEntry struct {
	ID          string
	Version     int
	Description string
	Examples    []string
	Terms       []string
	Fields      []string
	Actions     []string
	Metrics     []string
	GroupBy     []string
}

type Match struct {
	Entry CatalogEntry
	Score float64
	// Semantic holds the cosine similarity when semantic retrieval admitted
	// this match. It is independent of the fused ranking score.
	Semantic float64
}

type Retriever interface {
	Search(ctx context.Context, query string, authorizedCatalog []CatalogEntry) ([]Match, error)
}

const RemotePicker = "remote_picker"

func AuthorizedCatalog(scope Scope, canOperate, canManageCredentials bool) []CatalogEntry {
	if !scope.Allowed() {
		return nil
	}
	entries := []CatalogEntry{
		{ID: DatasetDevices, Version: DatasetVersion,
			Description: "当前终端库存，查询数量、清单、系统平台和当前运行状态。",
			Examples:    []string{"统计还在联网的机器数量", "找出目前停止运行的设备"},
			Terms:       []string{"设备", "在线", "离线", "故障", "维护中", "平台", "状态", "windows", "linux", "macos", "android", "unknown", "设备名", "设备id"},
			Fields:      []string{"device_id", "name", "platform", "status", "project_id", "org_node_id", "org_path"},
			Actions:     []string{Aggregate, List, Lookup}, Metrics: []string{DeviceCount}, GroupBy: []string{"platform", "status"}},
		{ID: "todos", Version: 1, Description: "打开运维首页的今日待办与待处置事项。", Terms: []string{"待办", "今日待办", "待处置", "总览", "今天的待办汇总"}},
		{ID: "devices", Version: 1, Description: "打开设备管理页面。", Terms: []string{"设备管理", "设备列表", "异常和离线设备"}},
		{ID: "recovery", Version: 1, Description: "打开待审批恢复提案页面。", Terms: []string{"待审批的恢复提案", "恢复提案", "待审批提案"}},
		{ID: "files", Version: 1, Description: "打开文件拉取页面。", Terms: []string{"终端拉取文件", "文件拉取", "拉取文件"}},
		{ID: "release", Version: 1, Description: "打开软件发布任务页面。", Terms: []string{"升级与下发", "软件发布", "发布任务"}},
		{ID: "investigation", Version: 1, Description: "打开设备调查与恢复事件页面。", Terms: []string{"设备调查", "恢复事件中心"}},
	}
	if canOperate {
		entries = append(entries,
			CatalogEntry{ID: RemotePicker, Version: 1, Description: "人工发起远程桌面选台，先选择可远程操作的在线终端，再进入预检。", Examples: []string{"挑一台平板操作屏幕", "选择能远程查看的 Linux 电脑"}, Terms: []string{"远程桌面", "远程操作", "远控", "远程连接", "连上"}},
			CatalogEntry{ID: "remote", Version: 1, Description: "打开远程桌面管理入口页面。", Terms: []string{"远程桌面入口"}},
			CatalogEntry{ID: "setup", Version: 1, Description: "打开快速装机页面。", Terms: []string{"快速装机"}},
		)
	}
	if canManageCredentials {
		entries = append(entries, CatalogEntry{ID: "credentials", Version: 1, Description: "打开自动化装机密钥管理页面。", Terms: []string{"自动化装机密钥", "装机密钥"}})
	}
	return entries
}

// ConsoleCatalog returns only tools the current principal can use. The
// Buddy shortcuts retain their separate legacy catalog and routes.
func ConsoleCatalog(scope Scope, allowRemote, allowRelease, allowMonitor bool) []CatalogEntry {
	if !scope.Allowed() {
		return nil
	}
	entries := slices.DeleteFunc(AuthorizedCatalog(scope, allowRemote, false), func(entry CatalogEntry) bool {
		return entry.ID != DatasetDevices && entry.ID != RemotePicker
	})
	add := func(id, description string, examples, terms, fields []string) {
		contract := reportingContracts[id]
		entries = append(entries, CatalogEntry{
			ID: id, Version: DatasetVersion, Description: description, Examples: examples, Terms: terms, Fields: fields,
			Actions: slices.Clone(contract.actions), Metrics: slices.Clone(contract.metrics), GroupBy: slices.Clone(contract.groups),
		})
	}
	if allowRelease {
		add(DatasetDeliveryOutcomes, "发布任务逐批次逐设备的下载或安装结果，统计台次或去重设备数。",
			[]string{"列出发布任务的升级失败设备", "按平台统计安装成功设备数"},
			[]string{"发布结果", "发布任务", "升级", "下发", "安装", "下载", "失败", "成功", "重试"},
			[]string{"task_id", "task_name", "file_name", "batch_id", "batch_number", "device_id", "device_name", "platform", "device_status", "outcome_status", "error_code", "retry_count", "failed_at", "installed_at", "updated_at"})
	}
	if allowMonitor {
		add(DatasetDeviceHealth, "按设备 ID 或精确名称查询最新健康与遥测快照，包括未解决告警数。",
			[]string{"查询某台设备的最新 CPU 和内存使用率", "查看指定设备当前健康状态"},
			[]string{"健康", "快照", "遥测", "cpu", "内存", "磁盘", "心跳", "未解决告警数"},
			[]string{"device_id", "device_name", "platform", "device_status", "last_heartbeat", "cpu_percent", "memory_percent", "disk_percent", "network_rx_bytes", "network_tx_bytes", "uptime_seconds", "telemetry_received_at", "telemetry_reported_at", "open_fault_count"})
		add(DatasetFaultEvents, "查询有界故障事件，包含低、中、高及严重等级。原生告警页仅展示高及严重等级。",
			[]string{"列出最近的严重告警", "按类型统计未解决故障事件"},
			[]string{"告警", "故障事件", "故障日志", "严重度", "严重", "未解决", "fault"},
			[]string{"fault_id", "device_id", "device_name", "platform", "device_status", "fault_type", "severity", "resolved", "occurred_at", "resolved_at"})
	}
	return entries
}

type BM25 struct{}

func (BM25) Search(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, error) {
	if err := ctx.Err(); err != nil || len(catalog) == 0 {
		return nil, err
	}
	terms := make(map[string]int)
	lexicon := make([]string, 0)
	lengths := make([]int, len(catalog))
	frequencies := make([]map[string]int, len(catalog))
	var totalLength int
	for i, entry := range catalog {
		frequencies[i] = make(map[string]int, len(entry.Terms))
		for _, term := range entry.Terms {
			if frequencies[i][term] == 0 {
				if terms[term] == 0 {
					lexicon = append(lexicon, term)
				}
				terms[term]++
			}
			frequencies[i][term]++
			lengths[i]++
		}
		totalLength += lengths[i]
	}
	if totalLength == 0 {
		return nil, nil
	}
	slices.SortFunc(lexicon, func(a, b string) int { return len(b) - len(a) })
	queryTerms := make(map[string]bool)
	for rest := normalizeRetrieval(query); rest != ""; {
		term := prefixWord(rest, lexicon)
		if term != "" {
			queryTerms[term] = true
			rest = rest[len(term):]
		} else {
			_, n := utf8.DecodeRuneInString(rest)
			rest = rest[n:]
		}
	}
	average := float64(totalLength) / float64(len(catalog))
	matches := make([]Match, 0, len(catalog))
	const k1, b = 1.2, 0.75
	for i, entry := range catalog {
		var score float64
		for _, term := range lexicon {
			if !queryTerms[term] || frequencies[i][term] == 0 {
				continue
			}
			tf := float64(frequencies[i][term])
			df := float64(terms[term])
			idf := math.Log1p((float64(len(catalog)) - df + 0.5) / (df + 0.5))
			score += idf * tf * (k1 + 1) / (tf + k1*(1-b+b*float64(lengths[i])/average))
		}
		if score > 0 {
			matches = append(matches, Match{Entry: entry, Score: score})
		}
	}
	slices.SortStableFunc(matches, func(a, b Match) int {
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		default:
			return 0
		}
	})
	return matches, nil
}

var retrievalAliases = strings.NewReplacer(
	"安卓", "android", "苹果电脑", "macos", "终端", "设备", "机器", "设备", "机子", "设备",
	"连着网", "在线", "活着", "在线", "掉线", "离线",
)

func normalizeRetrieval(input string) string {
	// Preserve exact shortcut phrases before applying generic aliases.
	for _, name := range []string{"终端拉取文件", "终端文件拉取"} {
		if strings.Contains(input, name) {
			input = strings.ReplaceAll(input, name, "文件拉取")
		}
	}
	return retrievalAliases.Replace(strings.ToLower(input))
}

func prefixWord(s string, terms []string) string {
	for _, term := range terms {
		if !strings.HasPrefix(s, term) {
			continue
		}
		if term[0] < utf8.RuneSelf && len(s) > len(term) {
			r, _ := utf8.DecodeRuneInString(s[len(term):])
			if asciiWord(r) {
				continue
			}
		}
		return term
	}
	return ""
}

func asciiWord(r rune) bool {
	return r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-')
}
