package server

import (
	"net/http"
	"path"
)

const recoveryApprovalPath = "/api/v1/ops/recovery/approve"

func isRecoveryApproval(r *http.Request) bool {
	return r.Method == http.MethodPost && path.Clean(r.URL.Path) == recoveryApprovalPath
}
