package server

import (
	"errors"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (s *setupHTTP) androidPair(w http.ResponseWriter, r *http.Request) {
	// Native clients pass a per-session credential, never a browser only flow.
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
		setupError(w, store.ErrSetupUnavailable, true)
		return
	}
	var in store.SetupPair
	if !setupJSON(w, r, &in) {
		return
	}
	in.PairingTicket = setupBearer(r)
	ip, valid := s.peerIP(r)
	if !valid {
		setupError(w, errors.New("setup peer IP unavailable"), true)
		return
	}
	in.PeerIP = ip
	handoff, err := s.store.Pair(r.Context(), in)
	setupResponse(w, http.StatusOK, s.handoffView(handoff), err, true)
}
