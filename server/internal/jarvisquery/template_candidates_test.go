package jarvisquery

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReadJarvisCandidates(t *testing.T) {
	const envelope = `"window":"day","start":"2026-12-09T00:00:00Z","end":"2026-12-10T00:00:00Z"`
	raw := `{` + envelope + `,"privacy_mode":"standard","phrase_buckets":[
		{"phrase":"为什么没有系统平台","phrase_version":2,"phrase_key":"platform_unknown","count":4},
		{"phrase":"怎样理解心跳超时口径","phrase_version":2,"phrase_key":"heartbeat_policy","count":3,
			"previous_card_context":{"summary":2,"list":1},"signal":"safe_fallback_high"},
		{"phrase":"怎样理解设备在线状态","count":1}
	],"unclassified":2}`
	packet, err := ReadJarvisCandidates([]byte(raw))
	if err != nil || packet.Schema != JarvisCandidateSchema || len(packet.Candidates) != 2 {
		t.Fatalf("candidate projection: %+v %v", packet, err)
	}
	if row := packet.Candidates[0]; row.PhraseKey != "heartbeat_policy" || row.PhraseVersion != 2 ||
		row.Count != 3 || row.PreviousCardContext["summary"] != 2 {
		t.Fatalf("context distribution missing: %+v", row)
	}
	if row := packet.Candidates[1]; row.PhraseVersion != 1 || row.PhraseKey != "status_meaning" {
		t.Fatalf("exact legacy inference failed: %+v", row)
	}
	wire, err := json.Marshal(packet)
	if err != nil || strings.Contains(string(wire), "safe_fallback_high") || strings.Contains(string(wire), "怎样理解") {
		t.Fatalf("candidate output persisted extra fields: %s %v", wire, err)
	}
	roundtrip, err := ReadJarvisCandidates(wire)
	if err != nil || len(roundtrip.Candidates) != 2 || roundtrip.Candidates[0].PreviousCardContext["list"] != 1 {
		t.Fatalf("browser packet roundtrip: %+v %v", roundtrip, err)
	}
	for _, input := range []string{
		strings.Replace(raw, "怎样理解心跳超时口径", "synthetic-private-ask", 1),
		strings.Replace(raw, `"list":1`, `"synthetic-identity":1`, 1),
		strings.Replace(raw, `"list":1`, `"list":2`, 1),
		strings.Replace(raw, `"list":1`, `"list":1,"list":1`, 1),
		strings.Replace(raw, `"standard"`, `"strict"`, 1),
		strings.Replace(raw, "2026-12-09T00:00:00Z", "2026-12-09T01:00:00Z", 1),
		strings.Replace(raw, "2026-12-09T00:00:00Z", "2026-12-09T00:00:00+00:00", 1),
		strings.Repeat(" ", MaxJarvisCandidateBytes+1),
		raw + "{}",
	} {
		if _, err := ReadJarvisCandidates([]byte(input)); err == nil {
			t.Fatalf("invalid candidate input accepted: %.500s", input)
		}
	}
}
