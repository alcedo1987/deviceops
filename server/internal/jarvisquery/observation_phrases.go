package jarvisquery

import (
	_ "embed"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

//go:embed observation_phrases.json
var observationPhraseJSON string

const ObservationPhraseVersion = 2

type observationPhraseCatalog struct {
	Prefixes map[string]string `json:"prefixes"`
	V1       map[string]string `json:"v1"`
	V2Added  map[string]string `json:"v2_additions"`
}

var (
	observationPhraseKey                      = regexp.MustCompile(`^[a-z][a-z_]{0,30}$`)
	observationPhraseText                     = regexp.MustCompile(`^[\p{Han} ]+$`)
	observationPhrases, observationPhrasesErr = loadObservationPhraseCatalog(observationPhraseJSON)
)

func loadObservationPhraseCatalog(raw string) (observationPhraseCatalog, error) {
	var catalog observationPhraseCatalog
	expectedPrefixes := map[string]string{
		"": "", "device": "<DEVICE> ", "org": "<ORG> 范围内 ", "device:org": "<ORG> 范围内的 <DEVICE> ",
	}
	badCatalog := errors.New("invalid observation phrase catalog")
	if !strictExplanationDecode(raw, &catalog) || !maps.Equal(catalog.Prefixes, expectedPrefixes) ||
		len(catalog.V1) != 9 || len(catalog.V2Added) == 0 || len(catalog.V2Added) > 23 {
		return observationPhraseCatalog{}, badCatalog
	}
	seenKeys, seenDisplays := make(map[string]bool), make(map[string]bool)
	for _, topics := range []map[string]string{catalog.V1, catalog.V2Added} {
		for key, label := range topics {
			if !observationPhraseKey.MatchString(key) || key == "unclassified" || seenKeys[key] ||
				strings.TrimSpace(label) != label || !observationPhraseText.MatchString(strings.ReplaceAll(label, "<NUMBER>", "")) {
				return observationPhraseCatalog{}, badCatalog
			}
			seenKeys[key] = true
			for suffix, prefix := range catalog.Prefixes {
				display := prefix + label
				if len(key)+len(suffix)+1 > 48 || len(display) > 240 || utf8.RuneCountInString(display) > 80 || seenDisplays[display] {
					return observationPhraseCatalog{}, badCatalog
				}
				seenDisplays[display] = true
			}
		}
	}
	return catalog, nil
}

// ObservationPhrase reconstructs display text from static vocabulary. The
// unclassified bucket has no display phrase. V2 keeps every V1 key and label.
func ObservationPhrase(key string, version int) (string, bool) {
	if observationPhrasesErr != nil || !validObservationPhraseVersion(version) || len(key) > 48 {
		return "", false
	}
	if key == "unclassified" {
		return "", true
	}
	base, suffix, hasSuffix := strings.Cut(key, ":")
	prefix, validPrefix := observationPhrases.Prefixes[suffix]
	if !validPrefix || hasSuffix && suffix == "" {
		return "", false
	}
	question, ok := observationPhrases.V1[base]
	if !ok && version == ObservationPhraseVersion {
		question, ok = observationPhrases.V2Added[base]
	}
	if !ok {
		return "", false
	}
	return prefix + question, true
}

func validObservationPhraseVersion(version int) bool {
	return version == 1 || version == ObservationPhraseVersion
}

// ObservationPhraseKeys supplies the classified, public vocabulary to offline
// tools. Unclassified observations have no display phrase and cannot be exported.
func ObservationPhraseKeys(version int) []string {
	if observationPhrasesErr != nil || !validObservationPhraseVersion(version) {
		return nil
	}
	topics := maps.Clone(observationPhrases.V1)
	if version == ObservationPhraseVersion {
		maps.Copy(topics, observationPhrases.V2Added)
	}
	keys := make([]string, 0, len(topics)*len(observationPhrases.Prefixes))
	for key := range topics {
		for suffix := range observationPhrases.Prefixes {
			if suffix == "" {
				keys = append(keys, key)
			} else {
				keys = append(keys, key+":"+suffix)
			}
		}
	}
	slices.Sort(keys)
	return keys
}
