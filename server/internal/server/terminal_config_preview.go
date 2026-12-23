package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type terminalConfigPlan struct {
	spec  store.TerminalConfigPreviewSpec
	facts []configDeviceFact
}

func (srv *Server) configWriteUser(ctx context.Context, actor store.TerminalConfigActor) (*store.User, principal, error) {
	if len(actor.SessionDigest) != sha256.Size {
		return nil, principal{}, store.ErrTerminalConfigForbidden
	}
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return nil, principal{}, store.ErrTerminalConfigForbidden
	}
	user, err := pg.GetUserByTokenContext(ctx, hex.EncodeToString(actor.SessionDigest))
	if err != nil && !errors.Is(err, store.ErrAuthTokenNotFound) {
		return nil, principal{}, err
	}
	if user == nil || user.ID != actor.UserID || user.PrincipalKind != store.PrincipalHuman || user.ShareScope != nil {
		return nil, principal{}, store.ErrTerminalConfigForbidden
	}
	action := "config.preview"
	if access, ok := ctx.Value(rbacRouteScopeKey{}).(rbacRouteScope); ok {
		action = access.route.Action
	}
	scope, err := pg.ReadRBACNodeProjection(ctx, user.ID, action)
	if err != nil {
		return nil, principal{}, err
	}
	if !scope.Allowed() {
		return nil, principal{}, store.ErrTerminalConfigForbidden
	}
	access := &rbacRouteScope{route: store.RBACRoute{Action: action, Write: true}, scope: scope}
	return user, principal{id: user.ID, human: true, global: scope.Global, explicit: access}, nil
}

func (srv *Server) handleConfigCreatePreview(w http.ResponseWriter, r *http.Request, raw []byte) {
	m := srv.terminalConfig
	if !m.canStart() {
		writeConfigError(w, errConfigUnavailable)
		return
	}
	in, err := decodeConfigPreview(raw)
	if err != nil {
		writeConfigError(w, err)
		return
	}
	ctx, actor := r.Context(), configActor(r)
	var plan terminalConfigPlan
	var stageErr error
	err = m.db.WithScopeAuthorityContext(ctx, false, func(ctx context.Context) {
		_, p, err := srv.configWriteUser(ctx, actor)
		if err != nil {
			stageErr = err
			return
		}
		plan, stageErr = srv.planConfigPreview(ctx, actor, p, in)
	})
	if err = errors.Join(err, stageErr); err != nil {
		writeConfigError(w, err)
		return
	}

	// C-2 performs each bounded exchange under its own send-time authorization.
	// Holding the HTTP scope lease here could block a queued revocation.
	var pending sync.WaitGroup
	for i := range plan.spec.Targets {
		target := &plan.spec.Targets[i]
		if target.State != "QUEUED" {
			continue
		}
		pending.Go(func() {
			srv.inspectConfigTarget(ctx, actor, &plan.spec, target)
		})
	}
	pending.Wait()
	if ctx.Err() != nil {
		writeConfigError(w, errConfigUnavailable)
		return
	}

	var preview store.TerminalConfigPreview
	var view map[string]any
	err = m.db.WithScopeAuthorityContext(ctx, false, func(ctx context.Context) {
		user, p, err := srv.configWriteUser(ctx, actor)
		if err != nil {
			stageErr = err
			return
		}
		group := make([]map[string]string, 0, len(plan.facts))
		for _, target := range plan.spec.Targets {
			if target.State != "QUEUED" {
				// Scope is still checked for identities shown in the result.
				if _, stageErr = srv.configDevice(ctx, p, target.DeviceID); stageErr != nil {
					return
				}
				continue
			}
			fact, err := srv.authorizeConfigSpec(ctx, actor, p, plan.spec, target, in.Content != nil)
			if err != nil {
				stageErr = err
				return
			}
			group = append(group, fact.labels)
		}
		if in.Content != nil && len(group) > 0 {
			f, err := srv.saveInlineConfig(ctx, user, p, plan.spec.Binding.Platform, plan.spec.Binding.RelativePath, []byte(*in.Content), group)
			if err != nil {
				stageErr = err
				return
			}
			plan.spec.ArtifactID = f.FileID
		}
		preview, stageErr = m.db.CreateTerminalConfigPreview(ctx, actor, plan.spec)
		if stageErr == nil {
			view = srv.configPreviewView(ctx, actor, p, preview)
		}
	})
	if err = errors.Join(err, stageErr); err != nil {
		writeConfigError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (srv *Server) planConfigPreview(ctx context.Context, actor store.TerminalConfigActor, p principal,
	in terminalConfigPreviewInput) (terminalConfigPlan, error) {
	plan := terminalConfigPlan{spec: store.TerminalConfigPreviewSpec{Kind: in.Kind, TemplateID: in.TemplateID,
		TemplateRevision: uint64(in.TemplateRevision)}}
	for _, id := range in.DeviceIDs {
		row, err := srv.configDevice(ctx, p, id)
		if err != nil {
			return plan, err
		}
		plan.facts = append(plan.facts, row)
	}
	if in.Kind == configKindBusiness {
		return srv.planBusinessConfig(ctx, actor, p, plan, in)
	}
	return srv.planRuntimeConfig(ctx, plan, in)
}

func configPreviewDevice(f configDeviceFact) store.TerminalConfigPreviewTarget {
	return store.TerminalConfigPreviewTarget{DeviceID: f.device.ID, Platform: store.NormalizeFilePlatform(f.device.Platform),
		State: "SKIPPED_UNSUPPORTED", Reason: "capability_unavailable"}
}

func (srv *Server) planBusinessConfig(ctx context.Context, actor store.TerminalConfigActor, p principal,
	plan terminalConfigPlan, in terminalConfigPreviewInput) (terminalConfigPlan, error) {
	db := srv.terminalConfig.db
	var binding *v1.ConfigBinding
	var visibleProfile bool
	for _, fact := range plan.facts {
		t := configPreviewDevice(fact)
		if configCanDevice(fact.device, capability.ActionConfigBusinessFile) {
			item, err := db.ApplicableAppConfigProfile(ctx, actor.UserID, t.DeviceID, in.ProfileID)
			if errors.Is(err, store.ErrTerminalPolicyNotFound) || errors.Is(err, store.ErrTerminalPolicyDeviceNotFound) || err == nil && item == nil {
				t.State, t.Reason = "SKIPPED_SCOPE", "profile_not_applicable"
			} else if err != nil {
				return plan, err
			} else {
				visibleProfile = true
				binding, err = configBinding(item, in)
				if err != nil {
					return plan, err
				}
				t.State, t.Reason = "QUEUED", ""
			}
		}
		plan.spec.Targets = append(plan.spec.Targets, t)
	}
	if !visibleProfile {
		if slices.ContainsFunc(plan.spec.Targets, func(t store.TerminalConfigPreviewTarget) bool { return t.State == "SKIPPED_SCOPE" }) {
			return plan, errConfigInvisible
		}
		return plan, nil
	}
	plan.spec.Binding = &store.TerminalConfigBinding{ProfileID: binding.ProfileId, ProfileRevision: binding.ProfileRevision,
		Platform: binding.Platform, Root: binding.Root, RelativePath: binding.RelativePath,
		Action: in.Activation, ServiceID: binding.ServiceId}
	plan.spec.ArtifactID = in.FileID
	if in.Content != nil {
		data := []byte(*in.Content)
		if err := validateConfigArtifact(binding.RelativePath, data); err != nil {
			return plan, err
		}
		digest := sha256.Sum256(data)
		plan.spec.ArtifactSHA256 = digest[:]
	} else {
		var visibleFile bool
		for i, t := range plan.spec.Targets {
			if t.State != "QUEUED" {
				continue
			}
			f, _, err := srv.configArtifact(ctx, p, in.FileID, binding.Platform, binding.RelativePath, plan.facts[i].labels)
			if errors.Is(err, errConfigArtifactHidden) || errors.Is(err, errConfigInvisible) {
				plan.spec.Targets[i].State, plan.spec.Targets[i].Reason = "SKIPPED_SCOPE", "artifact_not_applicable"
				continue
			}
			if err != nil {
				return plan, err
			}
			visibleFile = true
			plan.spec.ArtifactSHA256 = decodeConfigSHA(f.SHA256)
		}
		if !visibleFile {
			return plan, errConfigArtifactHidden
		}
	}
	return plan, nil
}

func (srv *Server) planRuntimeConfig(ctx context.Context, plan terminalConfigPlan,
	in terminalConfigPreviewInput) (terminalConfigPlan, error) {
	db := srv.terminalConfig.db
	var template *store.TerminalParameterTemplate
	if in.TemplateID != "" {
		item, err := db.GetTerminalPolicy(ctx, store.TerminalPolicyTemplates, in.TemplateID)
		if err != nil {
			return plan, err
		}
		template, _ = item.(*store.TerminalParameterTemplate)
		if template == nil || !template.Enabled || uint64(template.Revision) != uint64(in.TemplateRevision) {
			return plan, errConfigChanged
		}
	}
	values := make(map[string]json.RawMessage)
	if template != nil {
		for key, value := range template.Values {
			values[key] = value
		}
	}
	for _, input := range []map[string]json.RawMessage{in.Parameters, in.AgentExtensions} {
		for key, value := range input {
			if values[key] != nil {
				return plan, errConfigRequest
			}
			item, err := db.GetTerminalPolicy(ctx, store.TerminalPolicyParams, key)
			if errors.Is(err, store.ErrTerminalPolicyNotFound) {
				return plan, errConfigRequest
			}
			if err != nil {
				return plan, err
			}
			def, ok := item.(*store.TerminalParameterDefinition)
			if !ok {
				return plan, errConfigRequest
			}
			values[key], err = store.NormalizeTerminalConfigParameterValue(def, value)
			if err != nil {
				return plan, errConfigRequest
			}
		}
	}
	defs := make([]*store.TerminalParameterDefinition, 0, len(in.SelectedKeys))
	desired := make(map[string]*v1.ParameterPatch)
	for _, key := range in.SelectedKeys {
		item, err := db.GetTerminalPolicy(ctx, store.TerminalPolicyParams, key)
		if errors.Is(err, store.ErrTerminalPolicyNotFound) || values[key] == nil {
			return plan, errConfigRequest
		}
		if err != nil {
			return plan, err
		}
		def, ok := item.(*store.TerminalParameterDefinition)
		if !ok || !def.Enabled {
			return plan, errConfigChanged
		}
		value, err := store.NormalizeTerminalConfigParameterValue(def, values[def.Key])
		if err != nil {
			return plan, errConfigRequest
		}
		if configAdapterV1(def.Key, def.Revision) {
			patch, ok := configParameterValue(def, value)
			if !ok {
				return plan, errConfigRequest
			}
			desired[def.Key] = patch
		}
		defs = append(defs, def)
	}
	for _, fact := range plan.facts {
		t := configPreviewDevice(fact)
		if configCanDevice(fact.device, capability.ActionConfigRuntime) &&
			(template == nil || configPlatformAllowed(template.Platforms, fact.device) &&
				configVersionAtLeast(fact.device.AgentVersion, template.MinAgentVersion)) {
			for _, def := range defs {
				patch := desired[def.Key]
				if patch == nil || !configPlatformAllowed(def.Platforms, fact.device) ||
					!configVersionAtLeast(fact.device.AgentVersion, def.MinAgentVersion) {
					t.SkippedKeys = append(t.SkippedKeys, def.Key)
					continue
				}
				t.Parameters = append(t.Parameters, configParameterStore(patch))
			}
			if len(t.Parameters) > 0 {
				t.State, t.Reason = "QUEUED", ""
				if len(t.SkippedKeys) != 0 {
					t.Reason = "parameter_subset_unsupported"
				}
			} else {
				t.Reason = "parameters_unsupported"
			}
		}
		plan.spec.Targets = append(plan.spec.Targets, t)
	}
	return plan, nil
}

func configParameterStore(p *v1.ParameterPatch) store.TerminalConfigParameter {
	v := store.TerminalConfigParameter{Key: p.Key, DefinitionRevision: p.DefinitionRevision}
	switch value := p.Value.(type) {
	case *v1.ParameterPatch_Text:
		v.Text = &value.Text
	case *v1.ParameterPatch_Number:
		v.Number = &value.Number
	}
	return v
}

func configWireBinding(b *store.TerminalConfigBinding) *v1.ConfigBinding {
	action, _ := configActivation(b.Action)
	return &v1.ConfigBinding{ProfileId: b.ProfileID, ProfileRevision: b.ProfileRevision, Platform: b.Platform,
		Root: b.Root, RelativePath: b.RelativePath, ServiceId: b.ServiceID, Action: action}
}

func (srv *Server) inspectConfigTarget(ctx context.Context, actor store.TerminalConfigActor,
	spec *store.TerminalConfigPreviewSpec, t *store.TerminalConfigPreviewTarget) {
	var inspect *v1.ConfigInspect
	action := capability.ActionConfigRuntime
	if spec.Binding != nil {
		action = capability.ActionConfigBusinessFile
		binding := configWireBinding(spec.Binding)
		inspect = &v1.ConfigInspect{Target: &v1.ConfigInspect_Binding{Binding: binding}}
	} else {
		keys := make([]string, 0, len(t.Parameters))
		for _, parameter := range t.Parameters {
			keys = append(keys, parameter.Key)
		}
		inspect = &v1.ConfigInspect{Target: &v1.ConfigInspect_Parameters{Parameters: &v1.ParameterKeys{Keys: keys}}}
	}
	perDevice, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	receipt, err := srv.terminalConfig.carrier.Inspect(perDevice, t.DeviceID, action, inspect, func(check context.Context) error {
		_, p, err := srv.configWriteUser(check, actor)
		if err != nil {
			return err
		}
		_, err = srv.authorizeConfigSpec(check, actor, p, *spec, *t, spec.Binding != nil && spec.ArtifactID == "")
		return err
	})
	if err != nil || receipt.GetPhase() != v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED {
		t.State, t.Reason, t.Parameters = "EXPIRED", "inspect_unavailable", nil
		return
	}
	observation := receipt.GetObservation()
	if spec.Binding != nil {
		file := observation.GetFile()
		if file.GetState() != v1.ConfigFileState_CONFIG_FILE_STATE_AVAILABLE || !terminalConfigDigest(file.GetSha256()) {
			t.State, t.Reason = "EXPIRED", "current_file_unavailable"
			return
		}
		t.BaselineSHA256, t.TargetSHA256 = file.GetSha256(), spec.ArtifactSHA256
		return
	}
	got := observation.GetParameters()
	if len(got.GetValues()) != len(t.Parameters) {
		t.State, t.Reason, t.Parameters = "EXPIRED", "parameter_observation_mismatch", nil
		return
	}
	byKey := make(map[string]*v1.ParameterPatch)
	for _, p := range got.GetValues() {
		byKey[p.GetKey()] = p
	}
	target := make([]*v1.ParameterPatch, 0, len(t.Parameters))
	for _, parameter := range t.Parameters {
		observed := byKey[parameter.Key]
		if observed.GetDefinitionRevision() != parameter.DefinitionRevision || observed.GetValue() == nil {
			t.State, t.Reason, t.Parameters, t.BaselineParameters = "EXPIRED", "parameter_observation_mismatch", nil, nil
			return
		}
		t.BaselineParameters = append(t.BaselineParameters, configParameterStore(observed))
		target = append(target, parameter.Wire())
	}
	var valid bool
	t.BaselineSHA256, t.TargetSHA256 = got.GetProjectionSha256(), nil
	t.TargetSHA256, valid = terminalConfigParameterDigest(target, false)
	if !valid {
		t.State, t.Reason, t.Parameters, t.BaselineParameters = "EXPIRED", "parameter_observation_mismatch", nil, nil
	}
}

func (srv *Server) authorizeConfigSpec(ctx context.Context, actor store.TerminalConfigActor, p principal,
	spec store.TerminalConfigPreviewSpec, target store.TerminalConfigPreviewTarget, inline bool) (configDeviceFact, error) {
	fact, err := srv.configDevice(ctx, p, target.DeviceID)
	if err != nil {
		return fact, err
	}
	d, db := fact.device, srv.terminalConfig.db
	if target.Platform != store.NormalizeFilePlatform(d.Platform) {
		return fact, errConfigChanged
	}
	if spec.Kind == configKindBusiness {
		if spec.Binding == nil || !configCanDevice(d, capability.ActionConfigBusinessFile) {
			return fact, errConfigChanged
		}
		b := spec.Binding
		profile, err := db.ApplicableAppConfigProfile(ctx, actor.UserID, d.ID, b.ProfileID)
		if err != nil {
			return fact, err
		}
		if profile == nil || !profile.Enabled || uint64(profile.Revision) != b.ProfileRevision ||
			profile.Platform != b.Platform || profile.Root != b.Root || !slices.Contains(profile.Paths, b.RelativePath) ||
			b.ServiceID != "" && !slices.Contains(profile.Services, b.ServiceID) ||
			!validTerminalConfigBinding(configWireBinding(b), true) {
			return fact, errConfigChanged
		}
		if inline {
			return fact, nil
		}
		f, _, err := srv.configArtifact(ctx, p, spec.ArtifactID, b.Platform, b.RelativePath, fact.labels)
		if err != nil || !bytes.Equal(decodeConfigSHA(f.SHA256), spec.ArtifactSHA256) {
			if err != nil {
				return fact, err
			}
			return fact, errConfigChanged
		}
		return fact, nil
	}
	if !configCanDevice(d, capability.ActionConfigRuntime) {
		return fact, errConfigChanged
	}
	if spec.TemplateID != "" {
		item, err := db.GetTerminalPolicy(ctx, store.TerminalPolicyTemplates, spec.TemplateID)
		if err != nil {
			return fact, err
		}
		template, ok := item.(*store.TerminalParameterTemplate)
		if !ok || !template.Enabled || uint64(template.Revision) != spec.TemplateRevision ||
			!configPlatformAllowed(template.Platforms, d) || !configVersionAtLeast(d.AgentVersion, template.MinAgentVersion) {
			return fact, errConfigChanged
		}
	}
	for _, parameter := range target.Parameters {
		item, err := db.GetTerminalPolicy(ctx, store.TerminalPolicyParams, parameter.Key)
		if err != nil {
			return fact, err
		}
		def, ok := item.(*store.TerminalParameterDefinition)
		if !ok || !def.Enabled || uint64(def.Revision) != parameter.DefinitionRevision ||
			!configPlatformAllowed(def.Platforms, d) || !configVersionAtLeast(d.AgentVersion, def.MinAgentVersion) {
			return fact, errConfigChanged
		}
	}
	return fact, nil
}

func (srv *Server) authorizeTerminalConfigApply(ctx context.Context, row store.TerminalConfigDispatch) error {
	actor := store.TerminalConfigActor{UserID: row.Attempt.ActorID, SessionDigest: row.Attempt.SessionDigest}
	_, p, err := srv.configWriteUser(ctx, actor)
	if err != nil {
		return err
	}
	_, err = srv.authorizeConfigSpec(ctx, actor, p, row.Task.Spec, row.Target.Spec, false)
	return err
}
