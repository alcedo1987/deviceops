package server

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func p2pPolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrControlledLabelValue):
		writeError(w, http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED", err.Error())
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	}
}

func (srv *Server) handleListP2PPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := srv.store.ListP2PPolicies(r.Context())
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"policies": policies, "total": len(policies)})
}

func (srv *Server) handleCreateP2PPolicy(w http.ResponseWriter, r *http.Request) {
	var body store.P2PPolicy
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	policy, err := srv.store.CreateP2PPolicy(r.Context(), body)
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, policy)
}

func (srv *Server) handleGetP2PPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parseP2PPolicyID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	policy, err := srv.store.GetP2PPolicy(r.Context(), id)
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policy)
}

func (srv *Server) handleUpdateP2PPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parseP2PPolicyID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	var body store.P2PPolicy
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	body.ID = id
	policy, err := srv.store.UpdateP2PPolicy(r.Context(), body)
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policy)
}

func (srv *Server) handleDeleteP2PPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := parseP2PPolicyID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	if err := srv.store.DeleteP2PPolicy(r.Context(), id); err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleImportP2PPolicies(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("读取请求体失败: %v", err))
		return
	}
	req, err := store.DecodeP2PPolicyImport(body, r.Header.Get("Content-Type"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	result, err := store.ImportP2PPolicies(r.Context(), srv.store, req)
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (srv *Server) handleP2PPolicySelectorOptions(w http.ResponseWriter, r *http.Request) {
	options, err := srv.store.ListP2PPolicySelectorOptions(r.Context())
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"selector_options": options, "total": len(options)})
}

func (srv *Server) handleResolveP2PPolicy(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	preview, err := srv.store.PreviewP2PPolicy(r.Context(), deviceID)
	if err != nil {
		p2pPolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func parseP2PPolicyID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("policy_id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("policy_id must be a positive integer")
	}
	return id, nil
}
