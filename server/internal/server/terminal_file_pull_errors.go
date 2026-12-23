package server

import (
	"errors"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

var errTerminalFileStorageUnavailable = errors.New("terminal file storage unavailable")

func terminalFileCarrierError(err error) error {
	switch {
	case errors.Is(err, store.ErrTerminalFileDispatchTarget):
		return ErrTerminalFileTargetMismatch
	case errors.Is(err, store.ErrTerminalFileDispatchConflict),
		errors.Is(err, store.ErrTerminalFilePolicyChanged),
		errors.Is(err, store.ErrTerminalFileEntryChanged),
		errors.Is(err, store.ErrTerminalFileInvalidState),
		errors.Is(err, store.ErrTerminalFileListingExpired),
		errors.Is(err, store.ErrTerminalFilePullExpired):
		return ErrTerminalFileReceiptConflict
	default:
		return err
	}
}

func writeTerminalFileError(w http.ResponseWriter, err error) {
	var preflight *TerminalFilePreflightError
	if errors.As(err, &preflight) {
		writeError(w, preflight.Status, preflight.Code, "终端文件通道当前不可用")
		return
	}
	for _, mapping := range []struct {
		err           error
		status        int
		code, message string
	}{
		{store.ErrTerminalPolicyDeviceNotFound, 404, "DEVICE_NOT_FOUND", "设备不存在"},
		{store.ErrTerminalPolicyNotFound, 404, "TERMINAL_FILE_POLICY_NOT_FOUND", "适用白名单规则不存在"},
		{store.ErrTerminalPolicyForbidden, 403, "FORBIDDEN", "当前账号无权执行此操作"},
		{store.ErrTerminalFileListingNotFound, 404, "TERMINAL_FILE_LISTING_NOT_FOUND", "目录会话不存在"},
		{store.ErrTerminalFilePullNotFound, 404, "TERMINAL_FILE_PULL_NOT_FOUND", "拉取作业不存在"},
		{store.ErrTerminalFileInvalidTarget, 400, "INVALID_TARGET", "终端文件标识无效"},
		{store.ErrTerminalFileInvalidReason, 400, "INVALID_REASON", "请填写有效的拉取原因"},
		{store.ErrTerminalFileInvalidSelection, 400, "INVALID_SELECTION", "文件选择无效"},
		{store.ErrTerminalFileListingExpired, 410, "LISTING_EXPIRED", "目录会话已过期"},
		{store.ErrTerminalFilePullExpired, 410, "PULL_EXPIRED", "拉取文件已过期"},
		{store.ErrTerminalFilePolicyChanged, 409, "POLICY_REVISION_CHANGED", "白名单规则已变更"},
		{store.ErrTerminalFileEntryChanged, 409, "ENTRY_CHANGED", "目录条目已变更"},
		{store.ErrTerminalFileInvalidState, 409, "INVALID_PULL_STATE", "当前拉取状态不允许该操作"},
		{store.ErrTerminalFileIdempotencyConflict, 409, "IDEMPOTENCY_CONFLICT", "请求键已用于其他请求"},
		{store.ErrTerminalFileSizeLimit, 413, "SIZE_LIMIT_EXCEEDED", "文件超过允许体积"},
		{store.ErrTerminalFileQuotaExceeded, 429, "RATE_LIMITED", "在途作业已达上限"},
		{errTerminalFileStorageUnavailable, 503, "TERMINAL_FILE_STORAGE_UNAVAILABLE", "终端文件暂存不可用"},
	} {
		if errors.Is(err, mapping.err) {
			if mapping.status == 429 {
				w.Header().Set("Retry-After", "4")
			}
			writeError(w, mapping.status, mapping.code, mapping.message)
			return
		}
	}
	terminalFileAuthorityUnavailable(w)
}
