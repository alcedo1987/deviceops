package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	configKindRuntime  = "runtime_parameters"
	configKindBusiness = "business_config"
	configMaxDevices   = 16
)

var errConfigRequest = errors.New("invalid configuration request")
var errConfigInvisible = errors.New("configuration target outside scope")
var errConfigUnavailable = errors.New("configuration service unavailable")
var errConfigChanged = errors.New("configuration authorization or baseline changed")

type configRevision uint64

func (r *configRevision) UnmarshalJSON(raw []byte) error {
	if len(raw) > 1 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	n, err := strconv.ParseUint(string(raw), 10, 63)
	if err != nil || n == 0 || string(raw) != strconv.FormatUint(n, 10) {
		return errConfigRequest
	}
	*r = configRevision(n)
	return nil
}

type terminalConfigPreviewInput struct {
	Kind             string                     `json:"kind"`
	DeviceIDs        []string                   `json:"device_ids"`
	TemplateID       string                     `json:"template_id"`
	TemplateRevision configRevision             `json:"template_revision"`
	SelectedKeys     []string                   `json:"selected_keys"`
	Parameters       map[string]json.RawMessage `json:"parameters"`
	AgentExtensions  map[string]json.RawMessage `json:"agent_extensions"`
	ProfileID        string                     `json:"profile_id"`
	ProfileRevision  configRevision             `json:"profile_revision"`
	PathOptionID     string                     `json:"path_option_id"`
	ServiceOptionID  string                     `json:"service_option_id"`
	Activation       string                     `json:"activation_mode"`
	FileID           string                     `json:"file_id"`
	Content          *string                    `json:"content_text"`
}

func decodeConfigPreview(data []byte) (terminalConfigPreviewInput, error) {
	var in terminalConfigPreviewInput
	if !configJSON(data, &in) || !configDeviceIDs(in.DeviceIDs) {
		return in, errConfigRequest
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return in, errConfigRequest
	}
	allowed := []string{"kind", "device_ids"}
	switch in.Kind {
	case configKindRuntime:
		allowed = append(allowed, "template_id", "template_revision", "selected_keys", "parameters", "agent_extensions")
		if !configUniqueKeys(in.SelectedKeys) || len(in.Parameters)+len(in.AgentExtensions) > 64 ||
			(in.TemplateID == "" != (in.TemplateRevision == 0)) || (in.TemplateID != "" && !validTerminalFileUUID(in.TemplateID)) {
			return in, errConfigRequest
		}
		for key, value := range in.AgentExtensions {
			if !configParameterKey(key) || bytes.Equal(value, []byte("null")) || in.Parameters[key] != nil {
				return in, errConfigRequest
			}
		}
		for key, value := range in.Parameters {
			if !configParameterKey(key) || bytes.Equal(value, []byte("null")) {
				return in, errConfigRequest
			}
		}
	case configKindBusiness:
		allowed = append(allowed, "profile_id", "profile_revision", "path_option_id", "service_option_id", "activation_mode", "file_id", "content_text")
		if !validTerminalFileUUID(in.ProfileID) || in.ProfileRevision == 0 || decodeConfigSHA(in.PathOptionID) == nil ||
			(in.FileID == "") == (in.Content == nil) || (in.FileID != "" && !validTerminalFileUUID(in.FileID)) {
			return in, errConfigRequest
		}
		mode, ok := configActivation(in.Activation)
		if !ok || (mode == v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED && in.ServiceOptionID != "") ||
			(mode != v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED && decodeConfigSHA(in.ServiceOptionID) == nil) {
			return in, errConfigRequest
		}
		if in.Content != nil && len(*in.Content) > TerminalConfigMaxContent {
			return in, errConfigSize
		}
	default:
		return in, errConfigRequest
	}
	for k, v := range fields {
		if !slices.Contains(allowed, k) || bytes.Equal(v, []byte("null")) {
			return in, errConfigRequest
		}
	}
	return in, nil
}

func configDeviceIDs(ids []string) bool {
	if len(ids) == 0 || len(ids) > configMaxDevices {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if len(id) > 100 || !validManagementDeviceID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func configParameterKey(key string) bool {
	if len(key) < 2 || len(key) > 64 || key[0] < 'a' || key[0] > 'z' ||
		oneOfConsoleTabs(key, "constructor", "prototype", "__proto__") {
		return false
	}
	for _, b := range []byte(key) {
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

func configUniqueKeys(keys []string) bool {
	if len(keys) == 0 || len(keys) > 64 {
		return false
	}
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if !configParameterKey(k) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

func decodeConfigSHA(s string) []byte {
	if len(s) != 64 || strings.ToLower(s) != s {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func configReason(value string) bool {
	return value == strings.TrimSpace(value) && value != "" &&
		utf8.RuneCountInString(value) <= 280 && validFileFilterText(value, 1120)
}

func configActivation(name string) (v1.ConfigApplyAction, bool) {
	switch name {
	case "reboot_required":
		return v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED, true
	case "hot_reload":
		return v1.ConfigApplyAction_CONFIG_APPLY_ACTION_HOT_RELOAD, true
	case "service_restart":
		return v1.ConfigApplyAction_CONFIG_APPLY_ACTION_SERVICE_RESTART, true
	}
	return 0, false
}

type configOptionItem struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

func configProfileOptions(profile *store.TerminalAppConfigProfile, kind string, values []string) []configOptionItem {
	options := make([]configOptionItem, 0, len(values))
	for _, value := range values {
		digest := sha256.Sum256([]byte(fmt.Sprintf("deviceops-config-option-v1\x00%s\x00%s\x00%d\x00%s",
			kind, profile.ID, profile.Revision, value)))
		options = append(options, configOptionItem{hex.EncodeToString(digest[:]), value})
	}
	return options
}

func configOptionValue(options []configOptionItem, id string) (string, bool) {
	for _, item := range options {
		if item.ID == id {
			return item.Label, true
		}
	}
	return "", false
}

func configBinding(profile *store.TerminalAppConfigProfile, in terminalConfigPreviewInput) (*v1.ConfigBinding, error) {
	if !profile.Enabled || profile.Revision != int64(in.ProfileRevision) {
		return nil, errConfigChanged
	}
	path, ok := configOptionValue(configProfileOptions(profile, "path", profile.Paths), in.PathOptionID)
	if !ok {
		return nil, errConfigChanged
	}
	service := ""
	if in.ServiceOptionID != "" {
		service, ok = configOptionValue(configProfileOptions(profile, "service", profile.Services), in.ServiceOptionID)
		if !ok {
			return nil, errConfigChanged
		}
	}
	action, ok := configActivation(in.Activation)
	if !ok {
		return nil, errConfigRequest
	}
	binding := &v1.ConfigBinding{
		ProfileId: profile.ID, ProfileRevision: uint64(profile.Revision), Platform: profile.Platform,
		Root: profile.Root, RelativePath: path, Action: action, ServiceId: service,
	}
	if !validTerminalConfigBinding(binding, true) {
		return nil, errConfigChanged
	}
	return binding, nil
}

func configVersionAtLeast(actual, minimum string) bool {
	if minimum == "" {
		return true
	}
	parse := func(raw string) ([3]uint64, bool, bool) {
		var out [3]uint64
		raw, _, _ = strings.Cut(strings.TrimPrefix(raw, "v"), "+")
		core, _, prerelease := strings.Cut(raw, "-")
		parts := strings.Split(core, ".")
		if len(parts) != 3 {
			return out, false, false
		}
		for i, part := range parts {
			n, err := strconv.ParseUint(part, 10, 32)
			if err != nil || strconv.FormatUint(n, 10) != part {
				return out, false, false
			}
			out[i] = n
		}
		return out, prerelease, true
	}
	got, prerelease, valid := parse(actual)
	want, minimumPrerelease, known := parse(minimum)
	if !valid || !known {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}
	return !prerelease || minimumPrerelease && actual == minimum
}

func configPlatformAllowed(platforms []string, d *device.Device) bool {
	return len(platforms) == 0 || slices.Contains(platforms, store.NormalizeFilePlatform(d.Platform))
}

func configParameterValue(def *store.TerminalParameterDefinition, raw json.RawMessage) (*v1.ParameterPatch, bool) {
	result := &v1.ParameterPatch{Key: def.Key, DefinitionRevision: uint64(def.Revision)}
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, false
	}
	switch def.Key {
	case "agent_log_level":
		var text string
		if def.ControlType != "select" || json.Unmarshal(raw, &text) != nil || !slices.Contains(def.Options, text) {
			return nil, false
		}
		result.Value = &v1.ParameterPatch_Text{Text: text}
	case "heartbeat_interval_sec":
		var n float64
		if def.ControlType != "number" || json.Unmarshal(raw, &n) != nil ||
			(def.MinValue != nil && n < *def.MinValue) || (def.MaxValue != nil && n > *def.MaxValue) {
			return nil, false
		}
		result.Value = &v1.ParameterPatch_Number{Number: n}
	default:
		return nil, false
	}
	_, ok := terminalConfigParameterDigest([]*v1.ParameterPatch{result}, false)
	return result, ok
}

func configAdapterV1(key string, revision int64) bool {
	return revision == 1 && oneOfConsoleTabs(key, "agent_log_level", "heartbeat_interval_sec")
}
