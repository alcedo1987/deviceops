package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const defaultInstallerKeyTTL = 30 * 24 * time.Hour

type installerKeyWriteBody struct {
	KeyOrigin       json.RawMessage `json:"key_origin"`
	ID              string          `json:"id"`
	TTLSeconds      int64           `json:"ttl_seconds"`
	MaxEnrollments  int             `json:"max_enrollments"`
	LabelKey        string          `json:"label_key"`
	LabelValue      string          `json:"label_value"`
	BatchLabel      string          `json:"batch_label"`
	RequireApproval bool            `json:"require_approval"`
	Reason          string          `json:"reason"`
}

type installerKeyResponse struct {
	ID                   string     `json:"id"`
	LabelKey             string     `json:"label_key,omitempty"`
	LabelValue           string     `json:"label_value,omitempty"`
	BatchLabel           string     `json:"batch_label,omitempty"`
	RequireApproval      bool       `json:"require_approval"`
	MaxEnrollments       int        `json:"max_enrollments"`
	EnrollCount          int        `json:"enroll_count"`
	RemainingEnrollments int        `json:"remaining_enrollments"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	Expired              bool       `json:"expired"`
	Revoked              bool       `json:"revoked"`
	Status               string     `json:"status"`
	CreatedBy            string     `json:"created_by,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
}

func (srv *Server) handleListInstallerKeys(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var revoked *bool
	if raw := r.URL.Query().Get("revoked"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "revoked 必须是 true/false")
			return
		}
		revoked = &v
	}
	if r.Context().Value(managementCookieKey{}) == true && revoked == nil && r.URL.Query().Get("include_revoked") != "true" {
		active := false
		revoked = &active
	}
	keys, err := srv.store.ListInstallerKeys(r.Context(), store.EnrollmentInstallerKeyFilter{
		ID:         r.URL.Query().Get("id"),
		BatchLabel: r.URL.Query().Get("batch_label"),
		LabelKey:   r.URL.Query().Get("label_key"),
		LabelValue: r.URL.Query().Get("label_value"),
		Revoked:    revoked,
		Limit:      limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询 installer key 失败: %v", err))
		return
	}
	resp := make([]installerKeyResponse, 0, len(keys))
	for _, key := range keys {
		resp = append(resp, installerKeyDTO(key, time.Now()))
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"installer_keys": resp, "total": len(resp)})
}

func (srv *Server) handleCreateInstallerKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body installerKeyWriteBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.KeyOrigin != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "不可设置装机密钥来源")
		return
	}
	key, raw, err := buildInstallerKey(body, enrollmentActor(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	if err := srv.store.CreateInstallerKey(r.Context(), key); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("创建 installer key 失败: %v", err))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"installer_key": raw,
		"key":           installerKeyDTO(key, time.Now()),
		"one_time":      true,
	})
}

func (srv *Server) handleRotateInstallerKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body installerKeyWriteBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.KeyOrigin != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "不可设置装机密钥来源")
		return
	}
	key, raw, err := buildInstallerKey(body, enrollmentActor(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	oldID := r.PathValue("key_id")
	if err := srv.store.RotateInstallerKey(r.Context(), oldID, key, enrollmentActor(r), body.Reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "installer key 不存在或已吊销")
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("轮换 installer key 失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"rotated":       true,
		"old_id":        oldID,
		"installer_key": raw,
		"key":           installerKeyDTO(key, time.Now()),
		"one_time":      true,
	})
}

func (srv *Server) handleRevokeInstallerKey(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var body struct {
		Reason    string          `json:"reason"`
		KeyOrigin json.RawMessage `json:"key_origin"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.KeyOrigin != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "不可设置装机密钥来源")
		return
	}
	id := r.PathValue("key_id")
	if err := srv.store.RevokeInstallerKey(r.Context(), id, enrollmentActor(r), body.Reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "installer key 不存在或已吊销")
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("吊销 installer key 失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"revoked": true, "id": id})
}

func (srv *Server) handleListInstallerKeyEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := srv.store.ListInstallerKeyEvents(r.Context(), r.PathValue("key_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询 installer key audit 失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events, "total": len(events)})
}

func buildInstallerKey(body installerKeyWriteBody, actor string) (store.EnrollmentInstallerKey, string, error) {
	id := strings.TrimSpace(body.ID)
	if id != "" && (len(id) > 128 || !isPlainFileID(id)) {
		return store.EnrollmentInstallerKey{}, "", errors.New("密钥 ID 最多 128 个字符，仅支持英文字母、数字、点、下划线和连字符，且不能为 . 或 ..")
	}
	var err error
	if id == "" {
		id, err = store.GenerateInstallerKeyID()
		if err != nil {
			return store.EnrollmentInstallerKey{}, "", err
		}
	}
	raw, err := store.GenerateInstallerKeySecret()
	if err != nil {
		return store.EnrollmentInstallerKey{}, "", err
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultInstallerKeyTTL
	}
	if body.MaxEnrollments < 0 {
		return store.EnrollmentInstallerKey{}, "", fmt.Errorf("max_enrollments 不能小于 0")
	}
	return store.EnrollmentInstallerKey{
		ID:              id,
		SecretPlaintext: raw,
		LabelKey:        body.LabelKey,
		LabelValue:      body.LabelValue,
		BatchLabel:      body.BatchLabel,
		RequireApproval: body.RequireApproval,
		MaxEnrollments:  body.MaxEnrollments,
		ExpiresAt:       time.Now().Add(ttl),
		CreatedBy:       actor,
		CreatedAt:       time.Now(),
	}, raw, nil
}

func installerKeyDTO(key store.EnrollmentInstallerKey, now time.Time) installerKeyResponse {
	var expires *time.Time
	expired := false
	if !key.ExpiresAt.IsZero() {
		t := key.ExpiresAt
		expires = &t
		expired = now.After(key.ExpiresAt)
	}
	remaining := 0
	if key.MaxEnrollments > 0 {
		remaining = key.MaxEnrollments - key.EnrollCount
		if remaining < 0 {
			remaining = 0
		}
	}
	status := "active"
	if key.Revoked {
		status = "revoked"
	} else if expired {
		status = "expired"
	} else if key.MaxEnrollments > 0 && remaining == 0 {
		status = "exhausted"
	}
	return installerKeyResponse{
		ID:                   key.ID,
		LabelKey:             key.LabelKey,
		LabelValue:           key.LabelValue,
		BatchLabel:           key.BatchLabel,
		RequireApproval:      key.RequireApproval,
		MaxEnrollments:       key.MaxEnrollments,
		EnrollCount:          key.EnrollCount,
		RemainingEnrollments: remaining,
		ExpiresAt:            expires,
		Expired:              expired,
		Revoked:              key.Revoked,
		Status:               status,
		CreatedBy:            key.CreatedBy,
		CreatedAt:            key.CreatedAt,
	}
}
