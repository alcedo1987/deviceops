package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

func jarvisDraftRequiredActions(action string) ([]string, error) {
	switch action {
	case RBACActionDraftCreate, RBACActionDraftRead, RBACActionDraftCancel:
		return []string{action, "device.read"}, nil
	case RBACActionDraftConfirm:
		return []string{action, RBACActionDraftRead, "device.read", "device.reboot"}, nil
	default:
		return nil, ErrRBACPolicyUnavailable
	}
}

// AdmitJarvisActionDraftTx permits resource resolution before any exact target
// is known. It cannot authorize a draft, expose an original or reserve a reboot.
func AdmitJarvisActionDraftTx(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, action string) error {
	actions, err := jarvisDraftRequiredActions(action)
	if err != nil {
		return err
	}
	for _, name := range actions {
		capability, err := ReadRBACActionCapabilityTx(ctx, tx, p.UserID, name)
		if err != nil {
			return err
		}
		if !capability.Allowed {
			return ErrJarvisAgentForbidden
		}
	}
	return nil
}

// AuthorizeJarvisActionDraftTx checks the exact device and the phase's required
// actions. A stable digest pins relevant grants independently of the phase
// and of unrelated changes to the global authorization version.
func AuthorizeJarvisActionDraftTx(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, id, action string, preflight ...func(*device.Device) error) (JarvisActionDraftTarget, [32]byte, error) {
	var target JarvisActionDraftTarget
	var zero [32]byte
	required, err := jarvisDraftRequiredActions(action)
	if err != nil {
		return target, zero, err
	}
	if id == "" || device.IsTaskLabDevice(id) {
		return target, zero, ErrJarvisAgentForbidden
	}

	frozenActions := []string{RBACActionDraftCreate, RBACActionDraftRead, RBACActionDraftConfirm, "device.read", "device.reboot"}
	states := make(map[string]rbacActionState, len(frozenActions)+1)
	var bindings []rbacBinding
	for _, name := range append(slices.Clone(frozenActions), RBACActionDraftCancel) {
		if name == RBACActionDraftCancel && action != RBACActionDraftCancel {
			continue
		}
		state, err := readRBACActionState(ctx, tx, p.UserID, name)
		if err != nil {
			return target, zero, err
		}
		if slices.Contains(required, name) && !state.available {
			return target, zero, ErrJarvisAgentForbidden
		}
		states[name] = state
		bindings = append(bindings, state.bindings...)
	}
	targets, err := readRBACDeviceTargets(ctx, tx, []string{id})
	if err != nil {
		return target, zero, err
	}
	if len(targets) != 1 {
		return target, zero, ErrJarvisAgentForbidden
	}
	org, err := readRBACOrganization(ctx, tx, bindings, targets)
	if err != nil {
		return target, zero, err
	}
	var stamps []configRBACActionStamp
	var matchedNodes []rbacBinding
	for name, state := range states {
		var matches []rbacBinding
		for _, binding := range state.bindings {
			if rbacBindingsAllow([]rbacBinding{binding}, targets, org) {
				matches = append(matches, binding)
				if name != RBACActionDraftCancel && binding.selector == "device_node" {
					matchedNodes = append(matchedNodes, binding)
				}
			}
		}
		if len(matches) == 0 && slices.Contains(required, name) {
			return target, zero, ErrJarvisAgentForbidden
		}
		if name != RBACActionDraftCancel {
			stamps = append(stamps, configRBACActionStamp{name, hashRBACProjection(p.UserID, name, matches, nil)})
		}
	}
	slices.SortFunc(stamps, func(a, b configRBACActionStamp) int { return strings.Compare(a.Action, b.Action) })
	target, _, err = readJarvisActionDraftTarget(ctx, tx, id, preflight...)
	if err != nil {
		return target, zero, err
	}
	scope, err := jarvisDraftPlacementStamp(ctx, tx, target, matchedNodes)
	if err != nil {
		return target, zero, err
	}
	targetStamp := target
	targetStamp.ReadyForReboot = false
	raw, err := json.Marshal(struct {
		Format, Action, UserID, Generation, SessionID string
		Force                                         bool
		Target                                        JarvisActionDraftTarget
		Placement                                     json.RawMessage
		Actions                                       []configRBACActionStamp
	}{
		Format: "jarvis-action-draft-authority-v3", Action: JarvisDraftControlledReboot,
		UserID: p.UserID, Generation: p.Generation.UTC().Format(jarvisDraftMicros), SessionID: p.SessionID,
		Target: targetStamp, Placement: scope, Actions: stamps,
	})
	if err != nil {
		return target, zero, err
	}
	return target, sha256.Sum256(raw), nil
}

// Replacing a device's organization labels or deleting and restoring a
// bindable path cannot restore a previously frozen placement generation.
func jarvisDraftPlacementStamp(ctx context.Context, tx *sql.Tx, target JarvisActionDraftTarget, nodes []rbacBinding) (json.RawMessage, error) {
	projects, ids := []string{target.ProjectID}, []string{target.OrgNodeID}
	for _, node := range nodes {
		projects = append(projects, node.project)
		ids = append(ids, node.node)
	}
	var raw json.RawMessage
	err := tx.QueryRowContext(ctx, `SELECT jsonb_build_array(
		(SELECT jsonb_object_agg(l.key,jsonb_build_array(l.value,EXTRACT(epoch FROM l.updated_at)))
		 FROM fleet.device_labels l WHERE l.device_id=$1 AND EXISTS (
		   SELECT 1 FROM fleet.projects p WHERE p.id=ANY($2::text[]) AND l.key=ANY(p.dimensions)
		 )),
		(SELECT jsonb_agg(jsonb_build_array(o.project_id,o.node_id,EXTRACT(epoch FROM o.created_at))
		 ORDER BY o.project_id,o.node_id)
		 FROM fleet.project_organization_paths o JOIN unnest($2::text[],$3::text[]) n(project_id,node_id)
		 ON o.project_id=n.project_id AND o.node_id=n.node_id)
	)`, target.DeviceID, pq.Array(projects), pq.Array(ids)).Scan(&raw)
	return raw, err
}

const jarvisDraftMicros = "2006-01-02T15:04:05.000000Z"

func readJarvisActionDraftTarget(ctx context.Context, tx *sql.Tx, id string, preflight ...func(*device.Device) error) (JarvisActionDraftTarget, map[string]string, error) {
	target := JarvisActionDraftTarget{DeviceID: id}
	var labels map[string]string
	var labelJSON, orgPath, manifestJSON []byte
	var capabilityAt, enrolledAt sql.NullTime
	var active, online bool
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT d.name,COALESCE(d.platform,''),COALESCE(e.id::text,''),e.approved_at,
		COALESCE(e.target_org_project_id,''),e.target_org_labels, labels.values, d.capabilities,d.capabilities_received_at,
		COALESCE(e.status='active' AND e.revoked_at IS NULL AND e.device_token IS NOT NULL AND e.device_token<>'' AND e.device_token=d.token,false),
		d.status='online' AND d.last_heartbeat<=clock_timestamp() AND d.last_heartbeat>clock_timestamp()-($2 * interval '1 second'),
		clock_timestamp()`+configDeviceFrom+` WHERE d.id=$1`, id, int64(DeviceLivenessTimeout.Seconds())).
		Scan(&target.DisplayName, &target.Platform, &target.EnrollmentID, &enrolledAt, &target.ProjectID, &orgPath, &labelJSON,
			&manifestJSON, &capabilityAt, &active, &online, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return target, nil, ErrJarvisAgentForbidden
	}
	if err != nil {
		return target, nil, err
	}
	if err := json.Unmarshal(labelJSON, &labels); err != nil {
		return target, nil, err
	}
	if enrolledAt.Valid {
		target.EnrollmentGeneration = enrolledAt.Time.UTC()
	}
	org, orgErr := decodeEnrollmentTarget(target.ProjectID, orgPath)
	matchesOrg := orgErr == nil && org != nil
	if matchesOrg {
		project := Project{ID: org.ProjectID}
		target.OrgNodeID = OrganizationNodeID(org.ProjectID, org.Path)
		err := tx.QueryRowContext(ctx, `SELECT p.dimensions FROM fleet.projects p
			JOIN fleet.project_organization_paths o ON o.project_id=p.id AND o.node_id=$2
			WHERE p.id=$1`, org.ProjectID, target.OrgNodeID).Scan(pq.Array(&project.Dimensions))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return target, nil, err
		}
		matchesOrg = err == nil && validateOrganizationPathShape(project, org.Path) == nil
		for _, part := range org.Path {
			if labels[part.Key] != part.Value {
				matchesOrg = false
			}
		}
	}

	platform := capability.NormalizePlatform(target.Platform)
	target.Platform = string(platform)
	desktop := platform == capability.PlatformMacOS || platform == capability.PlatformWindows || platform == capability.PlatformLinux
	if desktop && active && online && enrolledAt.Valid && matchesOrg && capabilityAt.Valid && !capabilityAt.Time.After(now) {
		var manifest device.DeviceCapability
		if json.Unmarshal(manifestJSON, &manifest) == nil {
			facts := capability.Facts{Platform: target.Platform, SupportedFeatures: manifest.SupportedFeatures, CapabilitiesReceivedAt: &capabilityAt.Time}
			decision := capability.MustNewEvaluator(capability.DefaultMaxAge).Evaluate(capability.ActionCommandReboot, facts, now)
			target.ReadyForReboot = decision.Eligible && decision.ManifestMode == capability.ManifestAuthoritative &&
				slices.Contains(manifest.SupportedFeatures, "command_reboot")
			if target.ReadyForReboot && len(preflight) != 0 && preflight[0] != nil {
				dev := &device.Device{ID: id, Platform: target.Platform, Capabilities: manifest,
					CapabilitiesReceivedAt: &capabilityAt.Time}
				target.ReadyForReboot = preflight[0](dev) == nil
			}
		}
	}
	return target, labels, nil
}

// ResolveJarvisActionDraftName accepts one exact, authorized name. It fails
// closed on ambiguity within the current action's scope before model invocation.
func (s *PGStore) ResolveJarvisActionDraftName(ctx context.Context, access JarvisActionDraftAccess, name string) (string, error) {
	var selected string
	var resultErr error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, _ *sql.Conn) {
		tx, err := beginJarvisActionDraftTx(held, s.db)
		if err != nil {
			resultErr = err
			return
		}
		defer tx.Rollback()
		p, err := readJarvisActionDraftPrincipal(held, tx, access.Actor)
		if err != nil {
			resultErr = err
			return
		}
		if err := admitJarvisDraftAccess(held, tx, p, access); err != nil {
			resultErr = err
			return
		}
		const match = `SELECT d.id FROM fleet.devices d WHERE d.name COLLATE "C"=$1 AND NOT starts_with(d.id,$2)`
		query, args, err := jarvisDraftCollectionScope(held, tx, p, RBACActionDraftCreate, "d.id", match, []any{name, device.TaskLabDevicePrefix})
		if err != nil {
			resultErr = err
			return
		}
		rows, err := tx.QueryContext(held, query+` ORDER BY d.id LIMIT 2`, args...)
		if err != nil {
			resultErr = err
			return
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				resultErr = err
				return
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			resultErr = err
			return
		}
		for _, id := range ids {
			_, _, err := access.Authorize(held, tx, p, id)
			if errors.Is(err, ErrJarvisAgentForbidden) {
				continue
			}
			if err != nil {
				resultErr = err
				return
			}
			if selected != "" {
				resultErr = ErrJarvisAgentInvalid
				return
			}
			selected = id
		}
		if selected == "" {
			resultErr = ErrJarvisAgentInvalid
			return
		}
		resultErr = tx.Commit()
	})
	if err != nil {
		return "", err
	}
	return selected, resultErr
}

// jarvisDraftCollectionScope applies both exact device projections before a
// collection is paged or tested for ambiguity. deviceColumn is a fixed caller
// SQL identifier and never originates from a request.
func jarvisDraftCollectionScope(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, action, deviceColumn, query string, args []any) (string, []any, error) {
	for _, name := range []string{action, "device.read"} {
		scope, err := ReadRBACNodeProjectionTx(ctx, tx, p.UserID, name)
		if err != nil {
			return "", nil, err
		}
		if !scope.Allowed() {
			return "", nil, ErrJarvisAgentForbidden
		}
		if scope.Global {
			continue
		}
		raw, err := json.Marshal(scope.Nodes)
		if err != nil {
			return "", nil, err
		}
		args = append(args, string(raw))
		query += fmt.Sprintf(` AND EXISTS (SELECT 1 FROM jsonb_to_recordset($%d::jsonb)
			AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
			WHERE reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,%s))`, len(args), deviceColumn)
	}
	return query, args, nil
}
