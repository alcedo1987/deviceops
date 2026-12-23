package server

import (
	"net/http"
	"path"
	"strings"
)

func disabledReleaseForwardRequest(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
		return false
	}
	const base = "/api/v1/releases"
	if r.URL.Path == base {
		return true
	}
	rest, ok := strings.CutPrefix(r.URL.Path, base+"/")
	if !ok {
		return false
	}
	p := strings.Split(rest, "/")
	switch len(p) {
	case 2:
		return p[1] == "start" || p[1] == "resume"
	case 4:
		return p[1] == "batches" && p[3] == "push"
	case 6:
		return p[1] == "batches" && p[3] == "devices" && p[5] == "attend-install"
	default:
		return false
	}
}

func nativeRebootOperationRequest(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	p := path.Clean(r.URL.Path)
	if p == "/api/v1/ops/devices/reboot-batch" {
		return true
	}
	target, ok := strings.CutPrefix(p, "/api/v1/ops/devices/")
	if !ok {
		return false
	}
	parts := strings.Split(target, "/")
	return len(parts) == 2 && parts[1] == "reboot"
}
