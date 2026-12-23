//go:build rs4dev && ad5platform

package protectedtransport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
)

// Only the fixed app-private S2 fixture may select deterministic fault barriers.
// Release has no loader or endpoint control API; path/digest/authority checks stay original.
func platformEmbeddedOptions(o WorkerOptions) (WorkerOptions, error) {
	if runtime.GOOS != "android" {
		return o, nil
	}
	raw, e := os.ReadFile("/data/user/0/com.deviceops.protectedbroker/files/ad5-s2-world/bootstrap.json")
	if e != nil {
		return o, e
	}
	var x struct{ Worker WorkerOptions }
	if e = json.Unmarshal(raw, &x); e != nil {
		return o, e
	}
	if x.Worker.Path != o.Path || x.Worker.DBPath != o.DBPath {
		return o, errors.New("S2 fixed worker mismatch")
	}
	o.HoldPrepare = x.Worker.HoldPrepare
	o.HoldAfterBoundary = x.Worker.HoldAfterBoundary
	o.HoldHelper = x.Worker.HoldHelper
	return o, nil
}
func (x *EmbeddedEndpoint) PlatformTestControl(ctx context.Context, op string) (any, error) {
	if x == nil || x.self != x {
		return nil, ErrUnknown
	}
	x.mu.Lock()
	closed := x.closed
	x.mu.Unlock()
	if closed {
		return nil, ErrUnknown
	}
	switch op {
	case "query":
		return x.worker.QueryLocal(ctx)
	case "release-prepare":
		return nil, x.worker.ReleaseLocal(ctx, "prepare")
	case "release-after":
		return nil, x.worker.ReleaseLocal(ctx, "after")
	case "release-helper":
		return nil, x.worker.ReleaseLocal(ctx, "helper")
	case "fail-write":
		return nil, x.worker.FailWriteLocal(ctx)
	case "kill-worker":
		return nil, x.worker.KillLocal(ctx)
	}
	return nil, errors.New("fixed S2 control op")
}
