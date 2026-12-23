package jarvisquery

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	JarvisCandidateSchema   = "jarvis.stats.candidates.v1"
	MaxJarvisCandidateBytes = 64 * 1024
	maxCandidateRows        = 20
	maxCandidateCount       = 10_000
)

var errJarvisCandidateInput = errors.New("invalid or unsupported Jarvis candidate input")

type JarvisCandidatePacket struct {
	Schema     string            `json:"schema"`
	Window     string            `json:"window"`
	Start      string            `json:"start"`
	End        string            `json:"end"`
	Candidates []JarvisCandidate `json:"candidates"`
}

type JarvisCandidate struct {
	PhraseKey           string         `json:"phrase_key"`
	PhraseVersion       int            `json:"phrase_version"`
	Count               int            `json:"count"`
	PreviousCardContext map[string]int `json:"previous_card_context,omitempty"`
}

type publishedJarvisPhrase struct {
	JarvisCandidate
	Phrase string `json:"phrase"`
	Signal string `json:"signal,omitempty"`
}

type publishedJarvisReport struct {
	Window      string                  `json:"window"`
	Start       string                  `json:"start"`
	End         string                  `json:"end"`
	PrivacyMode string                  `json:"privacy_mode"`
	Phrases     []publishedJarvisPhrase `json:"phrase_buckets"`
}

var candidateReportFields = [...]string{
	"window", "start", "end", "privacy_mode", "phrase_buckets", "total", "decision_routes",
	"delivery_routes", "preflight", "context_bindings", "context_blocks", "retrieval", "first_answers",
	"repair_results", "templates", "guard_codes", "feedback", "template_hit", "b_share", "b_delivered",
	"b_safe_fallback", "zero_model_fallback", "guard_rate", "feedback_rate", "coverage", "unclassified",
	"previous_card_context",
}

// ReadJarvisCandidates accepts the sanitized browser export or the read-only
// stats report. The tool revalidates fixed identities against the embedded
// catalog and never treats a browser-supplied coverage label as authoritative.
func ReadJarvisCandidates(raw []byte) (JarvisCandidatePacket, error) {
	var packet JarvisCandidatePacket
	if len(raw) == 0 || len(raw) > MaxJarvisCandidateBytes || !utf8.Valid(raw) || !json.Valid(raw) ||
		!validJSONKeys(json.NewDecoder(bytes.NewReader(raw)), 0) {
		return packet, errJarvisCandidateInput
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return packet, errJarvisCandidateInput
	}
	minimum := 1
	if _, isPacket := fields["schema"]; isPacket {
		if !decodeCandidateObject(raw, &packet) || packet.Schema != JarvisCandidateSchema || packet.Candidates == nil {
			return JarvisCandidatePacket{}, errJarvisCandidateInput
		}
	} else {
		for field := range fields {
			if !slices.Contains(candidateReportFields[:], field) {
				return packet, errJarvisCandidateInput
			}
		}
		rows := fields["phrase_buckets"]
		if len(rows) != 0 {
			var checked []publishedJarvisPhrase
			if !decodeCandidateObject(rows, &checked) {
				return packet, errJarvisCandidateInput
			}
		}
		var report publishedJarvisReport
		if json.Unmarshal(raw, &report) != nil || !slices.Contains([]string{"", "standard", "strict"}, report.PrivacyMode) {
			return packet, errJarvisCandidateInput
		}
		// A response predating privacy_mode came from the strict-only endpoint.
		if report.PrivacyMode != "standard" {
			minimum = 10
		}
		packet = JarvisCandidatePacket{Schema: JarvisCandidateSchema, Window: report.Window, Start: report.Start, End: report.End}
		for _, row := range report.Phrases {
			if row.PhraseKey == "" && row.PhraseVersion == 0 {
				row.PhraseVersion, row.PhraseKey = 1, legacyJarvisPhraseKey(row.Phrase)
			}
			label, ok := ObservationPhrase(row.PhraseKey, row.PhraseVersion)
			if !ok || label == "" || label != row.Phrase ||
				!optionalEnum(row.Signal, "safe_fallback_high", "not_helpful_high", "b_delivery_high") ||
				(report.PrivacyMode != "standard" && row.Signal != "") {
				return JarvisCandidatePacket{}, errJarvisCandidateInput
			}
			packet.Candidates = append(packet.Candidates, row.JarvisCandidate)
		}
	}
	if !candidateWindow(packet.Window, packet.Start, packet.End) || len(packet.Candidates) > maxCandidateRows {
		return JarvisCandidatePacket{}, errJarvisCandidateInput
	}
	type phraseIdentity struct {
		version int
		key     string
	}
	seen := make(map[phraseIdentity]bool)
	matched := make([]JarvisCandidate, 0, len(packet.Candidates))
	for _, row := range packet.Candidates {
		label, ok := ObservationPhrase(row.PhraseKey, row.PhraseVersion)
		key := phraseIdentity{row.PhraseVersion, row.PhraseKey}
		if !ok || label == "" || row.Count < minimum || row.Count > maxCandidateCount || seen[key] ||
			!validCandidateCardCounts(row, minimum) {
			return JarvisCandidatePacket{}, errJarvisCandidateInput
		}
		seen[key] = true
		if entry, ok := JarvisPhraseCoverage(row.PhraseVersion, row.PhraseKey); ok && entry.State == "candidate" {
			matched = append(matched, row)
		}
	}
	slices.SortFunc(matched, func(a, b JarvisCandidate) int {
		if order := cmp.Compare(b.Count, a.Count); order != 0 {
			return order
		}
		if order := cmp.Compare(a.PhraseVersion, b.PhraseVersion); order != 0 {
			return order
		}
		return strings.Compare(a.PhraseKey, b.PhraseKey)
	})
	packet.Candidates = matched
	return packet, nil
}

func decodeCandidateObject(raw []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}

func candidateWindow(kind, rawStart, rawEnd string) bool {
	start, startErr := time.Parse(time.RFC3339Nano, rawStart)
	end, endErr := time.Parse(time.RFC3339Nano, rawEnd)
	if startErr != nil || endErr != nil || !strings.HasSuffix(rawStart, "Z") || !strings.HasSuffix(rawEnd, "Z") ||
		!start.Equal(start.Truncate(24*time.Hour)) || !end.Equal(end.Truncate(24*time.Hour)) {
		return false
	}
	switch kind {
	case "day":
		return end.Sub(start) == 24*time.Hour
	case "week":
		return start.Weekday() == time.Monday && end.Sub(start) == 7*24*time.Hour
	default:
		return false
	}
}

func validCandidateCardCounts(row JarvisCandidate, minimum int) bool {
	sum := 0
	for code, count := range row.PreviousCardContext {
		if !slices.Contains([]string{"summary", "list", "none"}, code) || count < minimum || count > row.Count {
			return false
		}
		sum += count
	}
	if minimum > 1 && sum > 0 && sum != row.Count && row.Count-sum < minimum {
		return false
	}
	return sum <= row.Count
}

func legacyJarvisPhraseKey(phrase string) string {
	for _, key := range ObservationPhraseKeys(1) {
		if label, _ := ObservationPhrase(key, 1); label == phrase {
			return key
		}
	}
	return ""
}
