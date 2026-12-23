package server

import (
	"errors"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// writeOperationReviewError handles the self-review denial shared by operation
// review adapters. It leaves unrelated errors to the caller.
func writeOperationReviewError(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, store.ErrOperationSelfApproval) {
		return false
	}
	writeError(w, http.StatusForbidden, "OPERATION_SELF_APPROVAL_FORBIDDEN", "发起人不能复核自己的工单")
	return true
}
