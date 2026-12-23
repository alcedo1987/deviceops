package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// decodeBody：解析 JSON body 到 dst；空 body 视为默认值（不报错）。
func decodeBody(r *http.Request, dst interface{}) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// The single-device console URL remains an intent-only alias. The
// generic operation API also accepts a separately obtained preview proof.
func (srv *Server) handleRebootDeviceAPI(w http.ResponseWriter, r *http.Request) {
	srv.handleNativeRebootIntent(w, r, store.OperationInput{
		Verb: store.OperationRebootDevice, DeviceIDs: []string{r.PathValue("device_id")},
	}, false)
}

func (srv *Server) handleBatchRebootAPI(w http.ResponseWriter, r *http.Request) {
	srv.handleNativeRebootIntent(w, r, store.OperationInput{Verb: store.OperationRebootBatch}, true)
}

func (srv *Server) handleNativeRebootIntent(w http.ResponseWriter, r *http.Request, input store.OperationInput, batch bool) {
	actor, ok := srv.operationBrowserActor(w, r)
	if !ok {
		return
	}
	var body struct {
		Force     json.RawMessage `json:"force,omitempty"`
		DeviceIDs json.RawMessage `json:"device_ids,omitempty"`
	}
	if (batch || r.Body != nil && r.Body != http.NoBody) && !readOperationJSON(w, r, &body) {
		return
	}
	if batch {
		if json.Unmarshal(body.DeviceIDs, &input.DeviceIDs) != nil || len(input.DeviceIDs) == 0 {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		if _, ok := operationIdempotencyKey(w, r, false); !ok {
			return
		}
	} else if len(body.DeviceIDs) != 0 {
		writeOperationError(w, store.ErrOperationInvalid)
		return
	}
	if len(body.Force) != 0 {
		if string(body.Force) != "true" && string(body.Force) != "false" {
			writeOperationError(w, store.ErrOperationInvalid)
			return
		}
		input.Input, _ = json.Marshal(struct {
			Force json.RawMessage `json:"force"`
		}{body.Force})
	}
	srv.submitNativeOperationIntent(w, r, actor, input)
}

// ─── GET /api/v1/ops/firmware/check?region= ───────────────
// 只读扫描：共用写端 evaluator，所有未登记真实 adapter 的平台均 fail closed。
func (srv *Server) handleFirmwareCheckAPI(w http.ResponseWriter, r *http.Request) {
	devices, err := srv.scopedDevices(r, device.DeviceFilters{Region: r.URL.Query().Get("region")})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}
	upgradable := make([]map[string]interface{}, 0)
	unsupported := make([]map[string]interface{}, 0)
	for _, d := range devices {
		eligibility := EvaluateConfiguredFirmwareEligibility(d)
		if !eligibility.Eligible {
			unsupported = append(unsupported, map[string]interface{}{
				"id":              d.ID,
				"name":            d.Name,
				"platform":        nullableAPIString(eligibility.Platform),
				"current_version": nullableAPIString(eligibility.CurrentVersion),
				"reason":          eligibility.Reason,
			})
			continue
		}
		if eligibility.Upgradable {
			upgradable = append(upgradable, map[string]interface{}{
				"id":              d.ID,
				"name":            d.Name,
				"platform":        nullableAPIString(eligibility.Platform),
				"current_version": eligibility.CurrentVersion,
				"latest_version":  eligibility.TargetVersion,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total":             len(upgradable),
		"upgradable":        upgradable,
		"unsupported_total": len(unsupported),
		"unsupported":       unsupported,
	})
}
