package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/google/uuid"
)

var (
	terminalParameterKeyRE = regexp.MustCompile("^[a-z][a-z0-9_]{1,63}$")
	terminalVersionRE      = regexp.MustCompile("^[0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5}$")
	terminalTimeRE         = regexp.MustCompile("^([01][0-9]|2[0-3]):[0-5][0-9]$")
	terminalExtensionRE    = regexp.MustCompile("^\\*\\.[a-z0-9]{1,12}$")
	terminalWinReservedRE  = regexp.MustCompile("(?i)^(con|prn|aux|nul|conin\\$|conout\\$|com[0-9¹²³]|lpt[0-9¹²³])($|\\.)")
	terminalDOSShortRE     = regexp.MustCompile("(?i)~[0-9]+($|\\.)")
)

var terminalPolicyPlatforms = []string{"android", "linux", "macos", "windows"}

func ValidTerminalParameterKey(key string) bool {
	return terminalParameterKeyRE.MatchString(key) && key != "constructor" && key != "prototype" && key != "__proto__"
}

func terminalPolicyText(v string, min, max int) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) >= min && utf8.RuneCountInString(v) <= max &&
		strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

func ValidateTerminalPolicyReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if !terminalPolicyText(reason, 1, 280) {
		return "", ErrTerminalPolicyReasonRequired
	}
	return reason, nil
}

func normalizeTerminalPolicyQuery(q TerminalPolicyQuery) (TerminalPolicyQuery, error) {
	if q.Page == 0 {
		q.Page = 1
	}
	if q.PageSize == 0 {
		q.PageSize = 10
	}
	if q.Page < 1 || (q.PageSize != 10 && q.PageSize != 20 && q.PageSize != 50) || q.Page > 1+10000/q.PageSize ||
		!terminalPolicyText(q.Search, 0, 120) {
		return q, ErrInvalidTerminalPolicy
	}
	return q, nil
}

func invalidPolicyField(field string) error {
	return fmt.Errorf("%w: %s", ErrInvalidTerminalPolicy, field)
}

func parseTerminalPolicyNode(raw json.RawMessage, allowAll bool) (*string, error) {
	if allowAll && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	var node string
	if len(raw) == 0 || json.Unmarshal(raw, &node) != nil || !IsOrganizationNodeID(node) {
		return nil, invalidPolicyField("org_node_id")
	}
	return &node, nil
}

var protectedPolicySegments = strings.Fields("shadow shadow- gshadow passwd sudoers sudoers.d sudo.conf ssh sshd_config .ssh .gnupg .aws sam system32 ntds security keychains credentials hosts authtok pam.d ssl pki crypto")
var protectedUnixPolicyRoots = strings.Fields("boot dev bin sbin proc sys root lib lib32 lib64 usr system private")
var broadUnixPolicyRoots = strings.Fields("etc var data home users library tmp run opt volumes mnt media")
var protectedUnixPolicyTrees = []string{"etc/init.d", "etc/systemd", "var/lib/dpkg", "data/system", "data/misc", "library/keychains"}
var protectedWindowsPolicyRoots = []string{"windows", "winnt", "$recycle.bin", "system volume information", "recovery"}
var broadWindowsPolicyRoots = []string{"programdata", "users", "program files", "program files (x86)"}

func validPolicySegment(part string, windows bool) bool {
	if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part ||
		slices.Contains(protectedPolicySegments, strings.ToLower(part)) || terminalWinReservedRE.MatchString(part) ||
		terminalDOSShortRE.MatchString(part) {
		return false
	}
	if windows {
		stem, _, _ := strings.Cut(part, ".")
		if strings.ContainsAny(part, `<>:"|?*`) || terminalWinReservedRE.MatchString(strings.TrimRight(stem, " ")) {
			return false
		}
	}
	for _, r := range part {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) && !strings.ContainsRune("-_. ()", r) {
			return false
		}
	}
	return true
}

func policyPath(raw, platform string, absolute bool) (string, string, error) {
	if !terminalPolicyText(raw, 1, 1024) || strings.TrimSpace(raw) != raw || strings.Contains(raw, "~") {
		return "", "", invalidPolicyField("path")
	}
	win := platform == "windows"
	prefix := ""
	rest := raw
	if win {
		rest = strings.ReplaceAll(rest, "\\", "/")
	} else if strings.Contains(rest, "\\") {
		return "", "", invalidPolicyField("path")
	}
	if absolute {
		if win {
			if len(rest) < 4 || !((rest[0] >= 'a' && rest[0] <= 'z') || (rest[0] >= 'A' && rest[0] <= 'Z')) || rest[1:3] != ":/" {
				return "", "", invalidPolicyField("path")
			}
			prefix, rest = strings.ToUpper(rest[:1])+":/", rest[3:]
		} else {
			if !strings.HasPrefix(rest, "/") {
				return "", "", invalidPolicyField("path")
			}
			prefix, rest = "/", rest[1:]
		}
	}
	parts := strings.Split(rest, "/")
	lower := make([]string, len(parts))
	for i, part := range parts {
		if !validPolicySegment(part, win) {
			return "", "", invalidPolicyField("path")
		}
		lower[i] = strings.ToLower(part)
	}
	if absolute && win && (slices.Contains(protectedWindowsPolicyRoots, lower[0]) ||
		(len(lower) == 1 && slices.Contains(broadWindowsPolicyRoots, lower[0]))) {
		return "", "", invalidPolicyField("path")
	}
	if absolute && !win {
		if slices.Contains(protectedUnixPolicyRoots, lower[0]) || len(lower) == 1 && slices.Contains(broadUnixPolicyRoots, lower[0]) {
			return "", "", invalidPolicyField("path")
		}
		name := strings.Join(lower, "/")
		for _, protected := range protectedUnixPolicyTrees {
			if name == protected || strings.HasPrefix(name, protected+"/") {
				return "", "", invalidPolicyField("path")
			}
		}
	}
	path := prefix + rest
	if win {
		path = strings.ReplaceAll(path, "/", "\\")
		return path, strings.ToLower(path), nil
	}
	return path, path, nil
}

var protectedPolicyServices = strings.Fields("lsass services winlogon rpcss dcomlaunch systemd init dbus dbus-daemon sshd launchd loginwindow system_server surfaceflinger deviceagent device-agent device_agent")

func validPolicyService(s string) bool {
	if !terminalPolicyText(s, 1, 80) || strings.TrimSpace(s) != s || strings.HasPrefix(s, "-") || strings.Contains(s, " -") {
		return false
	}
	for i, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune("_.-", r) &&
			!(i > 0 && strings.ContainsRune(" @", r)) {
			return false
		}
	}
	base := strings.ToLower(s)
	base = strings.TrimSuffix(strings.TrimSuffix(base, ".service"), ".exe")
	base, _, _ = strings.Cut(base, "@")
	base = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(base), ".service"), ".exe"))
	return !slices.Contains(protectedPolicyServices, base) && base != "device agent"
}

func validAppConfigExtension(path string) bool {
	suffix := strings.LastIndexByte(path, '.')
	return suffix >= 0 && slices.Contains(
		[]string{".json", ".ini", ".yaml", ".yml", ".xml", ".conf"}, strings.ToLower(path[suffix:]))
}

// ValidTerminalConfigPolicyTarget checks that a wire binding can be an exact
// C-5 app profile entry. The dispatch authority still matches profile ownership,
// revisions and enrolled-device scope before reserving individual commands.
func ValidTerminalConfigPolicyTarget(platform, root, relativePath, service string) bool {
	canonicalRoot, _, rootErr := policyPath(root, platform, true)
	canonicalPath, _, pathErr := policyPath(relativePath, platform, false)
	separator := "/"
	if platform == "windows" {
		separator = "\\"
	}
	_, _, fullErr := policyPath(root+separator+relativePath, platform, true)
	return rootErr == nil && pathErr == nil && fullErr == nil && root == canonicalRoot && relativePath == canonicalPath &&
		validAppConfigExtension(relativePath) && (service == "" || validPolicyService(service))
}

func validatedPullPolicy(i *PullPolicyInput, m TerminalPolicyMeta) (TerminalPolicyItem, error) {
	platform := string(capability.NormalizePlatform(i.Platform))
	if platform == "unknown" {
		return nil, invalidPolicyField("platform")
	}
	org, err := parseTerminalPolicyNode(i.OrgNodeID, true)
	if err != nil {
		return nil, err
	}
	path, _, err := policyPath(i.Path, platform, true)
	if err != nil {
		return nil, err
	}
	retention := 24
	if i.RetentionHours != nil {
		retention = *i.RetentionHours
	}
	if i.MaxMB < 1 || i.MaxMB > 100 || retention < 1 || retention > 168 {
		return nil, invalidPolicyField("limits")
	}
	if len(i.Extensions) < 1 || len(i.Extensions) > 32 {
		return nil, invalidPolicyField("extensions")
	}
	exts := make([]string, len(i.Extensions))
	for j, v := range i.Extensions {
		v = strings.ToLower(v)
		if !terminalExtensionRE.MatchString(v) {
			return nil, invalidPolicyField("extensions")
		}
		exts[j] = v
	}
	slices.Sort(exts)
	return &TerminalFilePullPolicy{TerminalPolicyMeta: m, Platform: platform, OrgNodeID: org, Path: path,
		Extensions: slices.Compact(exts), MaxMB: i.MaxMB, RetentionHours: retention}, nil
}

func validatedAppPolicy(i *AppConfigProfileInput, m TerminalPolicyMeta) (TerminalPolicyItem, error) {
	platform := string(capability.NormalizePlatform(i.Platform))
	if platform == "unknown" {
		return nil, invalidPolicyField("platform")
	}
	org, err := parseTerminalPolicyNode(i.OrgNodeID, false)
	if err != nil {
		return nil, err
	}
	root, _, err := policyPath(i.Root, platform, true)
	if err != nil {
		return nil, err
	}
	if len(i.Paths) < 1 || len(i.Paths) > 64 || len(i.Services) > 32 {
		return nil, invalidPolicyField("paths or services")
	}
	paths, seen := make([]string, 0, len(i.Paths)), make(map[string]bool)
	for _, raw := range i.Paths {
		path, comparable, err := policyPath(raw, platform, false)
		if err != nil || seen[comparable] || !ValidTerminalConfigPolicyTarget(platform, root, path, "") {
			return nil, invalidPolicyField("paths")
		}
		paths, seen[comparable] = append(paths, path), true
	}
	services, seen := make([]string, 0, len(i.Services)), make(map[string]bool)
	for _, service := range i.Services {
		name := service
		if platform == "windows" {
			name = strings.ToLower(name)
		}
		if !validPolicyService(service) || seen[name] {
			return nil, invalidPolicyField("services")
		}
		services, seen[name] = append(services, service), true
	}
	return &TerminalAppConfigProfile{TerminalPolicyMeta: m, Platform: platform, OrgNodeID: org, Root: root, Paths: paths, Services: services}, nil
}

func terminalVersion(v string) ([3]int, bool) {
	var out [3]int
	if !terminalVersionRE.MatchString(v) {
		return out, false
	}
	for i, part := range strings.Split(v, ".") {
		out[i], _ = strconv.Atoi(part)
	}
	return out, true
}

func normalizedParameterValue(d *TerminalParameterDefinition, raw json.RawMessage) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !utf8.Valid(raw) || bytes.Equal(raw, []byte("null")) {
		return nil, invalidPolicyField("parameter value")
	}
	var value any
	switch d.ControlType {
	case "number", "range":
		var v float64
		if json.Unmarshal(raw, &v) != nil || math.IsNaN(v) || math.IsInf(v, 0) || d.MinValue == nil || d.MaxValue == nil ||
			v < *d.MinValue || v > *d.MaxValue {
			return nil, invalidPolicyField("parameter value")
		}
		if v == 0 {
			mantissa := strings.SplitN(strings.ToLower(string(raw)), "e", 2)[0]
			if strings.ContainsAny(mantissa, "123456789") {
				return nil, invalidPolicyField("parameter value underflow")
			}
			v = 0
		}
		value = v
	case "boolean":
		var v bool
		if json.Unmarshal(raw, &v) != nil {
			return nil, invalidPolicyField("parameter value")
		}
		value = v
	case "time", "select", "text":
		var v string
		if json.Unmarshal(raw, &v) != nil || !terminalPolicyText(v, 0, 120) ||
			(d.ControlType == "time" && !terminalTimeRE.MatchString(v)) ||
			(d.ControlType == "select" && !slices.Contains(d.Options, v)) {
			return nil, invalidPolicyField("parameter value")
		}
		value = v
	default:
		return nil, invalidPolicyField("control_type")
	}
	return json.Marshal(value)
}

func validatedDefinition(i *ParameterDefinitionInput, m TerminalPolicyMeta, key string) (TerminalPolicyItem, error) {
	if key == "" {
		key = i.Key
	}
	if !ValidTerminalParameterKey(key) || i.Key != "" && i.Key != key {
		return nil, invalidPolicyField("key")
	}
	version, ok := terminalVersion(i.MinAgentVersion)
	if !ok || len(i.Platforms) < 1 || len(i.Platforms) > 4 {
		return nil, invalidPolicyField("version or platforms")
	}
	platforms := make([]string, len(i.Platforms))
	for j, p := range i.Platforms {
		platforms[j] = string(capability.NormalizePlatform(p))
		if !slices.Contains(terminalPolicyPlatforms, platforms[j]) {
			return nil, invalidPolicyField("platforms")
		}
	}
	slices.Sort(platforms)
	platforms = slices.Compact(platforms)
	numeric := i.ControlType == "range" || i.ControlType == "number"
	if numeric {
		if i.MinValue == nil || i.MaxValue == nil || math.IsNaN(*i.MinValue) || math.IsNaN(*i.MaxValue) ||
			math.IsInf(*i.MinValue, 0) || math.IsInf(*i.MaxValue, 0) || *i.MinValue >= *i.MaxValue {
			return nil, invalidPolicyField("bounds")
		}
	} else if i.MinValue != nil || i.MaxValue != nil {
		return nil, invalidPolicyField("bounds")
	}
	if i.ControlType == "select" {
		if len(i.Options) < 1 || len(i.Options) > 20 {
			return nil, invalidPolicyField("options")
		}
		seen := make(map[string]bool)
		for _, option := range i.Options {
			if !terminalPolicyText(option, 1, 120) || strings.TrimSpace(option) != option || seen[option] {
				return nil, invalidPolicyField("options")
			}
			seen[option] = true
		}
	} else if len(i.Options) > 0 {
		return nil, invalidPolicyField("options")
	}
	def := &TerminalParameterDefinition{TerminalPolicyMeta: m, Key: key, ControlType: i.ControlType,
		MinValue: i.MinValue, MaxValue: i.MaxValue, Options: append([]string{}, i.Options...), Platforms: platforms,
		MinAgentVersion: fmt.Sprintf("%d.%d.%d", version[0], version[1], version[2])}
	var err error
	def.DefaultValue, err = normalizedParameterValue(def, i.DefaultValue)
	return def, err
}

func validateTerminalPolicyItem(module TerminalPolicyModule, input TerminalPolicyInput, key string) (TerminalPolicyItem, error) {
	var item TerminalPolicyItem
	var err error
	metadata := func(name string, enabled bool) TerminalPolicyMeta {
		return TerminalPolicyMeta{Name: strings.TrimSpace(name), Enabled: enabled}
	}
	switch i := input.(type) {
	case *PullPolicyInput:
		item, err = validatedPullPolicy(i, metadata(i.Name, i.Enabled))
	case *AppConfigProfileInput:
		item, err = validatedAppPolicy(i, metadata(i.Name, i.Enabled))
	case *ParameterDefinitionInput:
		item, err = validatedDefinition(i, metadata(i.Name, i.Enabled), key)
	case *ParameterTemplateInput:
		if len(i.Values) == 0 || len(i.Values) > 256 {
			return nil, invalidPolicyField("values")
		}
		values := make(map[string]json.RawMessage, len(i.Values))
		for k, v := range i.Values {
			if !ValidTerminalParameterKey(k) {
				return nil, invalidPolicyField("values")
			}
			values[k] = bytes.Clone(v)
		}
		item = &TerminalParameterTemplate{TerminalPolicyMeta: metadata(i.Name, i.Enabled), Values: values}
	default:
		return nil, ErrInvalidTerminalPolicy
	}
	if err != nil {
		return nil, err
	}
	if !terminalPolicyMatchesModule(module, item) || !terminalPolicyText(item.policyMeta().Name, 1, 60) {
		return nil, ErrInvalidTerminalPolicy
	}
	if module != TerminalPolicyParams {
		if key == "" {
			key = uuid.NewString()
		}
		switch p := item.(type) {
		case *TerminalFilePullPolicy:
			p.ID = key
		case *TerminalAppConfigProfile:
			p.ID = key
		case *TerminalParameterTemplate:
			p.ID = key
		}
	}
	return item, nil
}

// Validate against the set of definitions held by the policy transaction. Use
// the same validator for template writes and a candidate definition change.
func validateTerminalTemplate(t *TerminalParameterTemplate, defs map[string]*TerminalParameterDefinition) error {
	platforms := slices.Clone(terminalPolicyPlatforms)
	maxVersion := [3]int{}
	for k, v := range t.Values {
		d := defs[k]
		if d == nil || !d.Enabled {
			return invalidPolicyField("template definition")
		}
		canonical, err := normalizedParameterValue(d, v)
		if err != nil {
			return err
		}
		t.Values[k] = canonical
		platforms = slices.DeleteFunc(platforms, func(p string) bool { return !slices.Contains(d.Platforms, p) })
		version, ok := terminalVersion(d.MinAgentVersion)
		if !ok {
			return invalidPolicyField("minimum version")
		}
		if slices.Compare(version[:], maxVersion[:]) > 0 {
			maxVersion = version
		}
	}
	if len(platforms) == 0 || len(t.Values) == 0 {
		return invalidPolicyField("template has no common platform")
	}
	t.Platforms = platforms
	t.MinAgentVersion = fmt.Sprintf("%d.%d.%d", maxVersion[0], maxVersion[1], maxVersion[2])
	return nil
}

func terminalParameterNarrows(before, after *TerminalParameterDefinition) bool {
	if before.ControlType != after.ControlType || !after.Enabled {
		return true
	}
	if before.MinValue != nil && (*after.MinValue > *before.MinValue || *after.MaxValue < *before.MaxValue) {
		return true
	}
	return slices.ContainsFunc(before.Options, func(v string) bool { return !slices.Contains(after.Options, v) }) ||
		slices.ContainsFunc(before.Platforms, func(p string) bool { return !slices.Contains(after.Platforms, p) })
}

func prepareTerminalPolicyChange(before, after TerminalPolicyItem, expected int64) (string, error) {
	if before == nil {
		after.policyMeta().Revision = 1
		return "create", nil
	}
	old := before.policyMeta()
	if expected != old.Revision || old.Revision == math.MaxInt64 {
		return "", ErrTerminalPolicyRevisionConflict
	}
	if after == nil {
		return "delete", nil
	}
	next := after.policyMeta()
	next.Revision = old.Revision
	if def, ok := after.(*TerminalParameterDefinition); ok {
		def.Builtin = before.(*TerminalParameterDefinition).Builtin
	}
	if reflect.DeepEqual(before, after) {
		return "", ErrNoPolicyChange
	}
	next.Revision++
	if old.Enabled != next.Enabled {
		if next.Enabled {
			return "enable", nil
		}
		return "disable", nil
	}
	return "update", nil
}
