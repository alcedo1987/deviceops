package jarvisquery

import (
	"strings"
	"unicode"
)

// Retrieval selects a capability. Narrow, explicit cues still determine the
// supported operation, so a high semantic score alone never executes a query.
func semanticDeviceIntent(input string, filters []Filter, org string, matches []Match) (Intent, bool) {
	if len(filters) != 0 || org != "" || len(matches) == 0 {
		return Intent{}, false
	}
	line := compactIntentPhrase(input)
	entry := matches[0]
	if entry.Semantic < 0.82 {
		return Intent{}, false
	}
	for _, other := range matches[1:] {
		if other.Semantic > entry.Semantic-0.08 {
			return Intent{}, false
		}
	}
	q := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion}
	switch {
	case entry.Entry.ID == DatasetDevices && (strings.HasPrefix(line, "哪些") || strings.HasPrefix(line, "哪几台")):
		noun := strings.TrimPrefix(strings.TrimPrefix(line, "哪些"), "哪几台")
		noun = strings.TrimSuffix(strings.TrimSuffix(noun, "了"), "罢工")
		if !strings.Contains(line, "罢工") || !oneDeviceNoun(noun) {
			return Intent{}, false
		}
		q.Action = List
		q.Filters = []Filter{{Field: "status", Op: "eq", Value: "error"}}
		return Intent{Target: "devices", Query: &q}, true
	case entry.Entry.ID == RemotePicker:
		// The reference is deliberately unresolved. A tablet/screen does not
		// prove a platform, and the user still has to select an online device.
		if !colloquialRemoteChooser(line) {
			return Intent{}, false
		}
		q.Action, q.Limit, q.RemoteSelection = List, RemoteLimit, true
		q.Filters = []Filter{{Field: "status", Op: "eq", Value: "online"}}
		return Intent{Target: "remote", Remote: true, Query: &q}, true
	default:
		return Intent{}, false
	}
}

func compactIntentPhrase(input string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || strings.ContainsRune("？?。！!", r) {
			return -1
		}
		return r
	}, input)
}

// colloquialRemoteChooser recognizes a class of screens without resolving any
// particular device. Additional qualifiers require ordinary intent handling.
func colloquialRemoteChooser(input string) bool {
	line := strings.TrimPrefix(compactIntentPhrase(input), "帮我")
	target, found := strings.CutPrefix(line, "连一下")
	if !found {
		return false
	}
	switch strings.TrimPrefix(target, "那台") {
	case "平板屏幕", "平板的屏幕", "终端屏幕", "终端的屏幕", "电脑屏幕", "电脑的屏幕":
		return true
	}
	return false
}

func oneDeviceNoun(s string) bool {
	switch s {
	case "终端", "设备", "机子", "机器":
		return true
	}
	return false
}
