package server

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (srv *Server) handleConfigOptions(w http.ResponseWriter, r *http.Request) {
	m := srv.terminalConfig
	if !m.canStart() {
		writeConfigError(w, errConfigUnavailable)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	ids := q["device_id"]
	if err != nil || len(q) > 1 || len(q) == 1 && !configDeviceIDs(ids) {
		writeConfigError(w, errConfigRequest)
		return
	}
	ctx, p := r.Context(), principalFromRequest(r)
	facts := make([]configDeviceFact, 0, len(ids))
	if len(ids) != 0 {
		for _, id := range ids {
			item, err := srv.configDevice(ctx, p, id)
			if err != nil {
				writeConfigError(w, err)
				return
			}
			facts = append(facts, item)
		}
	}
	var choices []device.Device
	if len(facts) != 0 {
		for _, item := range facts {
			choices = append(choices, *item.device)
		}
	} else {
		choices, err = srv.scopedDevices(r, device.DeviceFilters{})
		if err != nil {
			writeConfigError(w, err)
			return
		}
		slices.SortFunc(choices, func(a, b device.Device) int {
			if a.ID < b.ID {
				return -1
			}
			if a.ID > b.ID {
				return 1
			}
			return 0
		})
		choices = choices[:min(200, len(choices))]
	}
	devices := make([]map[string]any, 0, len(choices))
	for _, d := range choices {
		devices = append(devices, map[string]any{
			"device_id": d.ID, "name": d.Name, "platform": store.NormalizeFilePlatform(d.Platform),
			"runtime_supported":  configCanDevice(&d, capability.ActionConfigRuntime),
			"business_supported": configCanDevice(&d, capability.ActionConfigBusinessFile),
		})
	}
	profiles := make([]map[string]any, 0)
	seenProfiles := make(map[string]bool)
	for _, row := range facts {
		options, err := m.db.ListApplicableAppConfigProfiles(ctx, UserFromContext(r).ID,
			row.device.ID, store.TerminalPolicyQuery{Page: 1, PageSize: 50, EnabledOnly: true})
		if err != nil {
			writeConfigError(w, err)
			return
		}
		for _, profile := range options.Profiles {
			if seenProfiles[profile.ID] {
				continue
			}
			seenProfiles[profile.ID] = true
			profiles = append(profiles, map[string]any{"id": profile.ID,
				"revision": strconv.FormatInt(profile.Revision, 10), "name": profile.Name, "platform": profile.Platform,
				"paths":    configProfileOptions(profile, "path", profile.Paths),
				"services": configProfileOptions(profile, "service", profile.Services),
			})
		}
	}
	defPage, err := m.db.ListTerminalPolicies(ctx, store.TerminalPolicyParams, store.TerminalPolicyQuery{Page: 1, PageSize: 50, EnabledOnly: true})
	if err != nil {
		writeConfigError(w, err)
		return
	}
	definitions := make([]map[string]any, 0, len(defPage.Items))
	for _, item := range defPage.Items {
		def, ok := item.(*store.TerminalParameterDefinition)
		if !ok {
			continue
		}
		options := make([]map[string]string, 0, len(def.Options))
		for _, opt := range def.Options {
			options = append(options, map[string]string{"value": opt, "label": opt})
		}
		definitions = append(definitions, map[string]any{
			"key": def.Key, "revision": strconv.FormatInt(def.Revision, 10), "name": def.Name,
			"control_type": def.ControlType, "min": def.MinValue, "max": def.MaxValue, "options": options,
			"platforms": def.Platforms, "min_agent_version": def.MinAgentVersion,
		})
	}
	templatePage, err := m.db.ListTerminalPolicies(ctx, store.TerminalPolicyTemplates, store.TerminalPolicyQuery{Page: 1, PageSize: 50, EnabledOnly: true})
	if err != nil {
		writeConfigError(w, err)
		return
	}
	templates := make([]map[string]any, 0, len(templatePage.Items))
	for _, item := range templatePage.Items {
		if template, ok := item.(*store.TerminalParameterTemplate); ok {
			templates = append(templates, map[string]any{
				"id": template.ID, "revision": strconv.FormatInt(template.Revision, 10), "name": template.Name,
				"values": template.Values, "platforms": template.Platforms, "min_agent_version": template.MinAgentVersion,
			})
		}
	}
	reader, err := srv.configArtifactReader(ctx, p)
	if err != nil {
		writeConfigError(w, err)
		return
	}
	fileScope := intersectFileCatalogScopes(fileCatalogScope(p), fileCatalogScope(reader))
	assets, _, err := m.db.ListFilteredFilesForScope(ctx, fileScope,
		store.FileCatalogQuery{Purpose: store.FilePurposeBusinessConfig}, 1, 100)
	if err != nil {
		writeConfigError(w, err)
		return
	}
	files := make([]map[string]any, 0, len(assets))
	for _, f := range assets {
		if f.SetupOnly || f.FileSize > TerminalConfigMaxContent || configArtifactExtension(f.FileName) == "" ||
			decodeConfigSHA(f.SHA256) == nil {
			continue
		}
		if slices.ContainsFunc(facts, func(item configDeviceFact) bool {
			return !configArtifactCovers(f, item.labels)
		}) {
			continue
		}
		files = append(files, map[string]any{"id": f.FileID, "name": f.FileName,
			"sha256": f.SHA256, "size_bytes": f.FileSize, "platform": f.Platform})
	}
	fileScopes := make([]map[string]string, 0)
	if fileScope.Global {
		fileScopes = append(fileScopes, map[string]string{"mode": store.FileLegacyGlobal, "key": "", "value": ""})
	} else if len(facts) > 0 {
		seen := make(map[[2]string]bool)
		for _, grant := range fileScope.Grants {
			key, value := grant.Key, facts[0].labels[grant.Key]
			if value == "" || grant.Value != "" && grant.Value != value || seen[[2]string{key, value}] ||
				slices.ContainsFunc(facts, func(item configDeviceFact) bool { return item.labels[key] != value }) {
				continue
			}
			valid, err := srv.filePartitionValid(ctx, key, value)
			if err != nil {
				writeConfigError(w, err)
				return
			}
			if valid {
				seen[[2]string{key, value}] = true
				fileScopes = append(fileScopes, map[string]string{"mode": store.FileRestricted, "key": key, "value": value})
			}
		}
	}
	previewScope, err := m.db.ReadRBACNodeProjection(ctx, p.id, "config.preview")
	if err != nil {
		writeConfigError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": devices, "profiles": profiles, "definitions": definitions,
		"templates": templates, "files": files, "file_scopes": fileScopes, "can_write": previewScope.Allowed(),
	})
}
