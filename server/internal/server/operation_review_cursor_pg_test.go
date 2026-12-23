//go:build integration

package server

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestOperationReviewListCursorSignaturePG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	a, b := f.handlers[0], f.handlers[1]
	maker := w1aPGLogin(t, a, "5b-maker", f.password)
	type item struct {
		ID string `json:"request_id"`
	}
	create := func() item {
		t.Helper()
		r := w1aPGRequest(http.MethodPost, "/api/v1/ops/devices/"+f.device+"/reboot", `{}`, maker)
		r.Header.Set("Idempotency-Key", uuid.NewString())
		var out item
		jarvisTestRead(t, w1aPGExpect(t, a, r, http.StatusAccepted), &out)
		if !validTerminalFileUUID(out.ID) {
			t.Fatalf("invalid fixture operation ID %q", out.ID)
		}
		return out
	}
	first := create()
	// Settle the isolated command before submitting another for the same target.
	w1aPGExec(t, f.db, `UPDATE ops.commands SET status='failed' WHERE command_id=(
		SELECT command_id FROM ops.operation_domain_bindings WHERE request_id=$1 AND command_id IS NOT NULL)`, first.ID)
	second := create()
	type page struct {
		Items []item `json:"items"`
		Next  string `json:"next_cursor"`
	}
	list := operationRequestPath + "?limit=1"
	var firstPage page
	jarvisTestRead(t, w1aPGExpect(t, a, w1aPGRequest(http.MethodGet, list, "", maker), http.StatusOK), &firstPage)
	if len(firstPage.Items) != 1 || firstPage.Next == "" {
		t.Fatalf("first page is not paginated: %+v", firstPage)
	}
	var nextPage page
	jarvisTestRead(t, w1aPGExpect(t, b, w1aPGRequest(http.MethodGet, list+"&cursor="+url.QueryEscape(firstPage.Next), "", maker), http.StatusOK), &nextPage)
	if len(nextPage.Items) != 1 || nextPage.Items[0] == firstPage.Items[0] || nextPage.Next != "" {
		t.Fatalf("valid cursor did not advance the page: %+v", nextPage)
	}
	if got := [2]item{firstPage.Items[0], nextPage.Items[0]}; got != [2]item{first, second} && got != [2]item{second, first} {
		t.Fatalf("expected both submitted operations, got %+v", got)
	}

	raw, err := base64.RawURLEncoding.DecodeString(firstPage.Next)
	if err != nil {
		t.Fatal(err)
	}
	after, signature, found := strings.Cut(string(raw), ".")
	mac, err := base64.RawURLEncoding.DecodeString(signature)
	if !found || after != firstPage.Items[0].ID || err != nil || len(mac) != 32 {
		t.Fatal("malformed cursor fixture")
	}
	mac[0] ^= 1
	tampered := base64.RawURLEncoding.EncodeToString([]byte(after + "." + base64.RawURLEncoding.EncodeToString(mac)))
	w := w1aPGExpect(t, b, w1aPGRequest(http.MethodGet, list+"&cursor="+url.QueryEscape(tampered), "", maker), http.StatusBadRequest)
	if !containsOperationError(w.Body.Bytes(), "INVALID_OPERATION_REQUEST") {
		t.Fatalf("unexpected response to changed signature: %s", w.Body.Bytes())
	}
}
