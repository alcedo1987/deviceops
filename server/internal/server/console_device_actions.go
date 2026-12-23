package server

import (
	"net/http"
	"slices"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

var deviceListActionNames = []string{"remote_desktop.session.manage", "device.reboot", "operation.reboot.draft.create"}

func (srv *Server) deviceDetailActions(r *http.Request, deviceID string) ([]string, error) {
	actions := []string{
		"catalog.write", "device.label.read", "device.monitor.read", "device.reboot", "device.tag.write", "operation.reboot.draft.create",
		"release.read", "remote_desktop.audit.read", "remote_desktop.session.manage", "terminal_policy.applicable.read",
	}
	if srv.terminalFiles != nil {
		actions = append(actions, "terminal_file.create", "terminal_file.listing.read", "terminal_file.read")
	}
	if srv.businessJarvis().pg != nil {
		actions = append(actions, "governance.recovery.write")
	}
	if srv.moleHTTP != nil {
		actions = append(actions, "mole.read")
		if srv.moleHTTP.ProcessEnabled {
			actions = append(actions, "mole.process.read", "mole.process.manage")
		}
	}
	byDevice, err := srv.consoleDeviceActions(r, []string{deviceID}, actions)
	return consoleDeviceActionsFor(byDevice, deviceID), err
}

func (srv *Server) consoleDeviceActions(r *http.Request, ids, actions []string) (map[string][]string, error) {
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil || isShare(r) {
		return nil, store.ErrAuthTokenNotFound
	}
	if pg, ok := srv.store.(*store.PGStore); ok {
		return pg.ReadConsoleDeviceActions(r.Context(), u.ID, ids, actions)
	}
	view, err := srv.readConsoleAuthority(r)
	if err != nil {
		return nil, err
	}
	allowed := []string{}
	for _, action := range actions {
		if slices.Contains(view.Capabilities, action) {
			allowed = append(allowed, action)
		}
	}
	slices.Sort(allowed)
	out := make(map[string][]string, len(ids))
	for _, id := range ids {
		out[id] = allowed
	}
	return out, nil
}

func consoleDeviceActionsFor(actions map[string][]string, deviceID string) []string {
	if values := actions[deviceID]; values != nil {
		return values
	}
	return []string{}
}
