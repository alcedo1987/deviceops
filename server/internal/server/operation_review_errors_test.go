package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestOperationReviewSelfApprovalHTTPError(t *testing.T) {
	w := httptest.NewRecorder()
	if !writeOperationReviewError(w, fmt.Errorf("decision rejected: %w", store.ErrOperationSelfApproval)) {
		t.Fatal("self-review was not handled")
	}
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusForbidden || response.Error != "OPERATION_SELF_APPROVAL_FORBIDDEN" {
		t.Fatalf("unexpected self-review denial: %d %s", w.Code, response.Error)
	}
	other := httptest.NewRecorder()
	if writeOperationReviewError(other, store.ErrRBACMutationConflict) || other.Body.Len() != 0 {
		t.Fatal("self-review mapping captured an unrelated version conflict")
	}
}
