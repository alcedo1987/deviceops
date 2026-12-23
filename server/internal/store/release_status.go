package store

import (
	"strings"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

// NeedsAttendedSentinelPrefix 标记一条「形为 INSTALL_FAILED、实为需人工接管」的上报。
// device-agent(Slice E1)在试静默软超时判定不可静默时,以
// ReportReleaseStatus(status=INSTALL_FAILED, error_code=BUSINESS_ERROR,
// error_message="NEEDS_ATTENDED: <reason> package=<path>") 上报。
// 零 proto:不新增枚举值,backend 据此 sentinel 前缀物化新子态。
const NeedsAttendedSentinelPrefix = "NEEDS_ATTENDED:"

// ReleaseDeviceStatusNeedsAttended 是 backend 据 sentinel 物化进
// release_batch_devices.status(VARCHAR(30) 可容,14 字符)的 DB 子态字符串。
// 它**不**对应任何 proto 枚举值,只在 DB/看板层存在;不计入灰度"已装",
// 不当普通 install_failed 自动重试。
const ReleaseDeviceStatusNeedsAttended = "needs_attended"

// ParseNeedsAttended 识别 sentinel 前缀;命中则返回去前缀+去空白后的人工接管原因。
func ParseNeedsAttended(errorMessage string) (reason string, ok bool) {
	trimmed := strings.TrimSpace(errorMessage)
	if !strings.HasPrefix(trimmed, NeedsAttendedSentinelPrefix) {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(trimmed, NeedsAttendedSentinelPrefix)), true
}

// ReleaseDeviceStatusString converts the proto source-of-truth enum to the DB string value.
func ReleaseDeviceStatusString(status v1.ReleaseDeviceStatus) string {
	switch status {
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_PENDING:
		return "pending"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY:
		return "ready"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING:
		return "downloading"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED:
		return "downloaded"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLING:
		return "installing"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED:
		return "installed"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED:
		return "download_failed"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED:
		return "install_failed"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_CANCELLED:
		return "cancelled"
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_RETRYING:
		return "retrying"
	default:
		return ""
	}
}

// ParseReleaseDeviceStatus converts legacy string input to the proto enum.
func ParseReleaseDeviceStatus(status string) v1.ReleaseDeviceStatus {
	switch status {
	case "pending":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_PENDING
	case "ready":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY
	case "downloading":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING
	case "downloaded":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED
	case "installing":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLING
	case "installed":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED
	case "download_failed":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED
	case "install_failed":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED
	case "cancelled":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_CANCELLED
	case "retrying":
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_RETRYING
	default:
		return v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_UNSPECIFIED
	}
}

// ReleaseErrorCodeString converts the proto error enum to the DB string value.
func ReleaseErrorCodeString(code v1.ReleaseErrorCode) string {
	switch code {
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_NETWORK_ERROR:
		return "NETWORK_ERROR"
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_SERVER_ERROR:
		return "SERVER_ERROR"
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_STORAGE_ERROR:
		return "STORAGE_ERROR"
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_CHECKSUM_FAILED:
		return "CHECKSUM_FAILED"
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_INSTALL_ERROR:
		return "INSTALL_ERROR"
	case v1.ReleaseErrorCode_RELEASE_ERROR_CODE_BUSINESS_ERROR:
		return "BUSINESS_ERROR"
	default:
		return ""
	}
}

// CompletionPathString converts the proto completion path enum to the DB string value.
func CompletionPathString(path v1.CompletionPath) string {
	switch path {
	case v1.CompletionPath_P2P_PRIMARY:
		return "P2P_PRIMARY"
	case v1.CompletionPath_WEB_SEED_PRIMARY:
		return "WEB_SEED_PRIMARY"
	case v1.CompletionPath_HTTP_FALLBACK_STALL:
		return "HTTP_FALLBACK_STALL"
	case v1.CompletionPath_HTTP_FALLBACK_SHA_MISMATCH:
		return "HTTP_FALLBACK_SHA_MISMATCH"
	default:
		return ""
	}
}
