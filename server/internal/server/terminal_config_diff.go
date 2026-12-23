package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v2"
)

var (
	errConfigFormat = errors.New("invalid configuration format")
	errConfigSize   = errors.New("configuration exceeds 256 KiB")
	errConfigDigest = errors.New("configuration digest mismatch")
)

const maxConfigDepth = 24

func configJSON(data []byte, out any) bool {
	var fields map[string]json.RawMessage
	if !strictPolicyJSON(data) || json.Unmarshal(data, &fields) != nil || fields == nil {
		return false
	}
	for key, field := range fields {
		if key != strings.ToLower(key) || bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
			return false
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(out) == nil
}

func configText(data []byte) bool {
	return utf8.Valid(data) && !bytes.ContainsFunc(data, func(c rune) bool {
		return (unicode.IsControl(c) && !strings.ContainsRune("\t\n\r", c)) ||
			unicode.Is(unicode.Cf, c) || c == '\u2028' || c == '\u2029'
	})
}

func validateConfigArtifact(filename string, data []byte) error {
	if len(data) > TerminalConfigMaxContent {
		return errConfigSize
	}
	if len(bytes.TrimSpace(data)) == 0 || !configText(data) {
		return errConfigFormat
	}
	var valid bool
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".json":
		valid = strictPolicyJSON(data)
	case ".yaml", ".yml":
		valid = validConfigYAML(data)
	case ".xml":
		valid = validConfigXML(data)
	case ".ini", ".conf":
		valid = validConfigProperties(data)
	}
	if !valid {
		return errConfigFormat
	}
	return nil
}

func validConfigYAML(data []byte) bool {
	// Reject anchors, aliases and explicit tags before invoking a decoder.
	// Bound flow nesting and indentation before allocation or recursion.
	var quote byte
	flow, indent := 0, 0
	start, comment, escape := true, false, false
	for i, c := range data {
		if c == '\n' {
			start, comment, indent = true, false, 0
			if quote != 0 {
				return false
			}
			continue
		}
		if comment {
			continue
		}
		if quote != 0 {
			if escape {
				escape = false
			} else if c == '\\' && quote == '"' {
				escape = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if start && c == ' ' {
			indent++
			if indent > maxConfigDepth*2 {
				return false
			}
			continue
		}
		start = false
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			comment = i == 0 || strings.ContainsRune(" \t\n", rune(data[i-1]))
		case '&', '*', '!', '%':
			return false
		case '{', '[':
			flow++
			if flow > maxConfigDepth {
				return false
			}
		case '}', ']':
			flow--
			if flow < 0 {
				return false
			}
		}
	}
	if quote != 0 || flow != 0 {
		return false
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.SetStrict(true)
	var value any
	if decoder.Decode(&value) != nil || !configYAMLDepth(value, 0) {
		return false
	}
	return errors.Is(decoder.Decode(&value), io.EOF)
}

func configYAMLDepth(value any, depth int) bool {
	if depth > maxConfigDepth {
		return false
	}
	switch v := value.(type) {
	case map[any]any:
		for key, child := range v {
			if _, ok := key.(string); !ok || !configYAMLDepth(child, depth+1) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !configYAMLDepth(child, depth+1) {
				return false
			}
		}
	}
	return true
}

func validConfigXML(data []byte) bool {
	parser := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	for {
		t, err := parser.Token()
		if errors.Is(err, io.EOF) {
			return roots == 1 && depth == 0
		}
		if err != nil {
			return false
		}
		switch token := t.(type) {
		case xml.Directive:
			return false
		case xml.ProcInst:
			if token.Target != "xml" || roots != 0 || depth != 0 {
				return false
			}
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			if depth > maxConfigDepth || roots > 1 {
				return false
			}
			names := make(map[xml.Name]bool)
			for _, a := range token.Attr {
				if names[a.Name] {
					return false
				}
				names[a.Name] = true
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(token)) != 0 {
				return false
			}
		}
	}
}

func validConfigProperties(data []byte) bool {
	entries := make(map[string]bool)
	section := ""
	for _, raw := range bytes.Split(data, []byte{'\n'}) {
		line := strings.TrimSpace(string(raw))
		switch {
		case len(line) > 8192:
			return false
		case line == "" || line[0] == '#' || line[0] == ';':
			continue
		case line[0] == '[' && line[len(line)-1] == ']':
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == "" || strings.ContainsAny(section, "[]\t\r") {
				return false
			}
		default:
			key, value, ok := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			if !ok || key == "" || strings.ContainsAny(key, " \t\r[]") ||
				strings.HasSuffix(strings.TrimSpace(value), "\\") || entries[section+"\x00"+key] {
				return false
			}
			entries[section+"\x00"+key] = true
		}
	}
	return len(entries) > 0
}

type terminalConfigDiffLine struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// The two inputs are authorized server originals. A device supplies only a
// digest, which has to match the previous approved original for this target.
func terminalConfigTextDiff(observed, approved, target []byte, before, after []byte) ([]terminalConfigDiffLine, string) {
	if len(observed) != sha256.Size || !bytes.Equal(observed, approved) {
		return nil, "baseline_not_approved"
	}
	a, b := sha256.Sum256(before), sha256.Sum256(after)
	if !bytes.Equal(a[:], approved) || !bytes.Equal(b[:], target) ||
		len(before) > TerminalConfigMaxContent || len(after) > TerminalConfigMaxContent ||
		!configText(before) || !configText(after) {
		return nil, "original_unavailable"
	}
	if bytes.Equal(before, after) {
		return []terminalConfigDiffLine{}, ""
	}
	x, y := strings.Split(string(before), "\n"), strings.Split(string(after), "\n")
	for len(x) > 0 && len(y) > 0 && x[0] == y[0] {
		x, y = x[1:], y[1:]
	}
	for len(x) > 0 && len(y) > 0 && x[len(x)-1] == y[len(y)-1] {
		x, y = x[:len(x)-1], y[:len(y)-1]
	}
	if len(x)+len(y) > 80 {
		return nil, "diff_too_large"
	}
	lines := make([]terminalConfigDiffLine, 0, len(x)+len(y))
	size := 0
	for _, set := range []struct {
		kind string
		rows []string
	}{{"remove", x}, {"add", y}} {
		for _, line := range set.rows {
			size += len(line)
			if len(line) > 512 || size > 8192 {
				return nil, "diff_too_large"
			}
			lines = append(lines, terminalConfigDiffLine{Kind: set.kind, Text: line})
		}
	}
	return lines, ""
}
