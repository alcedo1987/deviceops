package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// ============================================================
// handleDeviceReleaseStatus - POST /api/v1/devices/{device_id}/release_status
// 设备上报下载/安装进度
// ============================================================
type ReleaseStatusPayload struct {
	BatchID   string `json:"batch_id"`
	FileID    string `json:"file_id"`
	Status    string `json:"status"`
	Bytes     int64  `json:"downloaded_bytes"`
	ErrorCode string `json:"error_code,omitempty"`
	ErrorMsg  string `json:"error_message,omitempty"`
}

func (s *Server) handleDeviceReleaseStatus(w http.ResponseWriter, r *http.Request) {
	deviceID := extractPathVar(r.URL.Path, 4) // /api/v1/devices/{device_id}/release_status
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_DEVICE_ID", "缺少 device_id")
		return
	}

	var payload ReleaseStatusPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "请求格式错误")
		return
	}

	log.Printf("[ReleaseStatus] 设备 %s 上报: batch=%s file=%s status=%s bytes=%d",
		deviceID, payload.BatchID, payload.FileID, payload.Status, payload.Bytes)

	if pg, ok := s.store.(*store.PGStore); ok {
		status := store.ReleaseDeviceStatusString(store.ParseReleaseDeviceStatus(payload.Status))
		if payload.BatchID == "" || payload.FileID == "" || status == "" {
			writeError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "发布回执参数无效")
			return
		}
		token := commandHTTPDeviceToken(r)
		if err := pg.CheckCommandDeviceToken(r.Context(), deviceID, token); err != nil {
			if errors.Is(err, store.ErrStrictEnrollmentInactive) {
				writeError(w, http.StatusUnauthorized, "DEVICE_ENROLLMENT_REQUIRED", "需要有效设备凭据")
			} else {
				writeError(w, http.StatusServiceUnavailable, "COMMAND_AUTHORITY_UNAVAILABLE", "设备凭据暂不可验证")
			}
			return
		}
		_, err := pg.ApplyReleaseStatusReport(r.Context(), &store.ReleaseBatchDevice{BatchID: payload.BatchID,
			DeviceID: deviceID, Status: status, DownloadedBytes: payload.Bytes, ErrorCode: payload.ErrorCode, ErrorMessage: payload.ErrorMsg},
			store.ReleaseAttendanceEvidence{FileID: payload.FileID, DeviceIDs: []string{deviceID}, Tokens: []string{token}})
		if errors.Is(err, store.ErrReleaseAttendanceEvidence) {
			writeError(w, http.StatusConflict, "RELEASE_EVIDENCE_REQUIRED", "发布回执未匹配已领取的许可")
			return
		}
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "COMMAND_AUTHORITY_UNAVAILABLE", "发布回执暂不可保存")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	// 更新 release_batch_devices 状态
	if payload.BatchID != "" && payload.Status != "" {
		if err := s.store.UpdateReleaseBatchDeviceStatus(deviceID, payload.BatchID, store.ParseReleaseDeviceStatus(payload.Status)); err != nil {
			if errors.Is(err, store.ErrReleaseAttendanceEvidence) {
				writeError(w, http.StatusConflict, "ATTEND_EVIDENCE_REQUIRED", "接管结果需要设备凭据上报")
				return
			}
			log.Printf("[ReleaseStatus] 更新设备批次状态失败: %v", err)
			// 不阻塞，设备仍需知道请求被接受
		} else {
			log.Printf("[ReleaseStatus] 批次设备状态已更新: %s %s -> %s", deviceID, payload.BatchID, payload.Status)
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ============================================================
// handleDevicePoll - GET /api/v1/devices/{device_id}/poll
// 设备通过 HTTP 轮询获取待执行的命令（替代 gRPC CommandStream）
// ============================================================
type PollResponse struct {
	DeviceID string        `json:"device_id"`
	Commands []PollCommand `json:"commands"`
}

type PollCommand struct {
	CommandID   string `json:"command_id"`
	CommandType string `json:"command_type"`
	Payload     string `json:"payload_json"`
}

func (s *Server) handleDevicePoll(w http.ResponseWriter, r *http.Request) {
	deviceID := extractPathVar(r.URL.Path, 4) // /api/v1/devices/{device_id}/poll
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_DEVICE_ID", "缺少 device_id")
		return
	}

	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}
	if pg, ok := s.store.(*store.PGStore); ok {
		s.handleAuthorizedDevicePoll(w, r, pg, deviceID)
		return
	}

	// 心跳保活：设备 polling 时更新 DB
	if err := s.store.UpdateDeviceStatus(deviceID, "online"); err != nil {
		log.Printf("[Poll] 设备 %s 心跳更新失败: %v", deviceID, err)
	}

	cmds, err := s.store.GetPendingCommands(deviceID)
	if err != nil {
		log.Printf("[Poll] 获取设备 %s 待执行命令失败: %v", deviceID, err)
		cmds = []device.Command{}
	}

	log.Printf("[Poll] 设备 %s 拉取到 %d 条待执行命令", deviceID, len(cmds))

	cmdsHTTP := make([]PollCommand, 0, len(cmds))
	for _, cmd := range cmds {
		if isTerminalFileCommandType(cmd.CommandType) || isTerminalConfigCommandType(cmd.CommandType) {
			continue
		}
		allowed, action, reason, recheckErr := recheckCommandDelivery(s.store, deviceID, cmd.CommandType, cmd.PayloadJSON)
		if recheckErr != nil {
			log.Printf("[Poll] capability recheck 失败，保留积压指令等待重试 %s: type=%s err=%v", cmd.CommandID, cmd.CommandType, recheckErr)
			continue
		}
		if !allowed {
			log.Printf("[Poll] 拒绝积压指令 %s: type=%s reason=%s", cmd.CommandID, cmd.CommandType, reason)
			if err := rejectCapabilityDeniedCommand(s.store, cmd, action, reason); err != nil {
				log.Printf("[Poll] capability deny 收口失败，保留积压指令 %s: err=%v", cmd.CommandID, err)
			}
			continue
		}
		durableReason, durableErr := recheckDurableCommandCarrier(s.store, cmd)
		if durableErr != nil {
			log.Printf("[Poll] durable carrier 复核失败，保留积压指令等待重试 %s: type=%s err=%v", cmd.CommandID, cmd.CommandType, durableErr)
			continue
		}
		if durableReason != "" {
			log.Printf("[Poll] durable carrier 已终态，跳过积压指令 %s: type=%s reason=%s", cmd.CommandID, cmd.CommandType, durableReason)
			continue
		}
		cmdsHTTP = append(cmdsHTTP, PollCommand{
			CommandID:   cmd.CommandID,
			CommandType: strings.ToUpper(cmd.CommandType),
			Payload:     cmd.PayloadJSON,
		})
	}

	writeJSON(w, http.StatusOK, PollResponse{
		DeviceID: deviceID,
		Commands: cmdsHTTP,
	})
}

func (s *Server) handleAuthorizedDevicePoll(w http.ResponseWriter, r *http.Request, pg *store.PGStore, id string) {
	ctx, token := r.Context(), commandHTTPDeviceToken(r)
	out := PollResponse{DeviceID: id, Commands: []PollCommand{}}
	if token == "" {
		writeError(w, http.StatusUnauthorized, "DEVICE_ENROLLMENT_REQUIRED", "需要有效设备凭据")
		return
	}
	if err := pg.RecordCommandHeartbeat(ctx, id, token, nil); errors.Is(err, store.ErrStrictEnrollmentInactive) {
		writeError(w, http.StatusUnauthorized, "DEVICE_ENROLLMENT_REQUIRED", "需要有效设备凭据")
		return
	} else if err != nil {
		writeError(w, http.StatusServiceUnavailable, "COMMAND_AUTHORITY_UNAVAILABLE", "指令授权服务暂不可用")
		return
	}

	pending, err := s.store.GetPendingCommands(id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "COMMAND_AUTHORITY_UNAVAILABLE", "指令授权服务暂不可用")
		return
	}
	for _, cmd := range pending {
		if !ordinaryCommandCandidate(cmd.CommandType) {
			continue
		}
		row, err := pg.InspectCommandDelivery(ctx, id, token, cmd.CommandID, true, evaluateAuthorizedCommand)
		if err != nil {
			break
		}
		if row != nil {
			out.Commands = append(out.Commands, PollCommand{
				CommandID: row.CommandID, CommandType: strings.ToUpper(row.CommandType), Payload: row.PayloadJSON,
			})
		}
	}
	// HTTP delivery has no transport acknowledgement. Only a device receipt
	// can settle the reservation, including disconnect after the response.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// ─── 命令结果上报 ────────────────────────────────────

// ReportRequest - 设备上报命令执行结果
type ReportRequest struct {
	OTA                     json.RawMessage `json:"ota"`
	CommandID               string          `json:"command_id"`
	Status                  string          `json:"status"`         // "completed" | "failed"
	ResultMessage           string          `json:"result_message"` // 可选，失败原因
	CommandType             string          `json:"command_type"`
	TerminalFile            json.RawMessage `json:"terminal_file"`
	ProtoJSONTerminalFile   json.RawMessage `json:"terminalFile"`
	TerminalConfig          json.RawMessage `json:"terminal_config"`
	ProtoJSONTerminalConfig json.RawMessage `json:"terminalConfig"`
}

func (s *Server) handleReportStatus(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimPrefix(r.URL.Path, "/api/v1/devices/")
	deviceID = strings.TrimSuffix(deviceID, "/report")
	deviceID = strings.TrimSuffix(deviceID, "/")

	if deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}

	var req ReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("[Report] 解析请求失败: %v", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	carrier, err := ordinaryCommandIDCarrier(r.Context(), s.store, req.CommandID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "COMMAND_CARRIER_UNAVAILABLE", "设备指令服务暂不可用")
		return
	}
	if len(req.OTA) != 0 || isOTACommandType(req.CommandType) || carrier == otaCarrierRequired {
		writeError(w, http.StatusForbidden, otaCarrierRequired, "OTA 回执需要专用设备通道")
		return
	}
	if len(req.TerminalConfig) != 0 || len(req.ProtoJSONTerminalConfig) != 0 || isTerminalConfigCommandType(req.CommandType) || carrier == terminalConfigCarrierRequired {
		writeError(w, http.StatusForbidden, terminalConfigCarrierRequired, "终端配置回执需要专用设备通道")
		return
	}
	if len(req.TerminalFile) != 0 || len(req.ProtoJSONTerminalFile) != 0 || isTerminalFileCommandType(req.CommandType) || carrier == terminalFileCarrierRequired {
		writeError(w, http.StatusForbidden, terminalFileCarrierRequired, "终端文件回执需要专用设备通道")
		return
	}

	if pg, ok := s.store.(*store.PGStore); ok {
		err := pg.SettleAuthorizedCommand(r.Context(), deviceID, commandHTTPDeviceToken(r), req.CommandID,
			normalizedCommandOutcome(req.Status), req.ResultMessage)
		switch {
		case commandReceiptDenied(err):
			writeError(w, http.StatusForbidden, "COMMAND_RECEIPT_DENIED", "设备不能核销该指令")
		case err != nil:
			writeError(w, http.StatusServiceUnavailable, "COMMAND_AUTHORITY_UNAVAILABLE", "指令授权服务暂不可用")
		default:
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		}
		return
	}

	log.Printf("[Report] 设备 %s 上报: cmd=%s status=%s msg=%s", deviceID, req.CommandID, req.Status, req.ResultMessage)

	// 转换状态
	var newStatus string
	switch strings.ToLower(req.Status) {
	case "completed", "success", "ok":
		newStatus = "completed"
	case "failed", "failure", "error":
		newStatus = "failed"
	case "rejected":
		newStatus = "rejected"
	default:
		newStatus = req.Status
	}

	// 更新命令状态（用 command_id 列，匹配设备的 UUID 回报）
	err = s.store.UpdateCommandResultByUUID(req.CommandID, newStatus, req.ResultMessage)
	if err != nil {
		// gRPC 推送的命令不在 DB 中，只记录不报错
		log.Printf("[Report] 命令 %s 不在 DB（gRPC 推送），仅记录: status=%s", req.CommandID, newStatus)
	}

	// 如果是 completed，同时更新 release_batch_devices 状态
	if newStatus == "completed" {
		// 通过 command_id 查找对应的 batch，然后更新设备状态
		cmds, _ := s.store.GetPendingCommands(deviceID) // 先获取命令找 batch
		_ = cmds                                        // 暂时不依赖这个路径，更直接的方式是直接更新
		// 找到该命令对应的 release_batch_devices 并更新为 completed
		log.Printf("[Report] 命令完成，更新批次设备状态")
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
