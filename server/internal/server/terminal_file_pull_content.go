package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const terminalFilePreviewLimit = 32 << 10

type terminalFileContent struct {
	lease store.TerminalFileReadLease
	file  *os.File
}

func (m *terminalFileManagement) acquireContent(ctx context.Context, actorID, pullID, purpose string) (terminalFileContent, error) {
	lease, err := m.store.AcquireTerminalFileRead(ctx, actorID, pullID, purpose)
	if err != nil {
		return terminalFileContent{}, err
	}
	content := terminalFileContent{lease: lease}
	if lease.Job.ArtifactSizeBytes != nil && lease.ExpiresAt.After(time.Now()) {
		content.file, err = m.files.Open(lease.Job.ObjectKey, *lease.Job.ArtifactSizeBytes, lease.Job.ObjectIdentity)
		if err == nil && content.file != nil {
			return content, nil
		}
	}
	return content, errTerminalFileStorageUnavailable
}

func (m *terminalFileManagement) finishContent(ctx context.Context, content terminalFileContent, outcome string) {
	if content.file != nil {
		_ = content.file.Close()
	}
	if content.lease.AttemptID == "" {
		return
	}
	short, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = m.store.FinishTerminalFileRead(short, content.lease.AttemptID, outcome)
}

func terminalFileDownloadName(job store.TerminalFilePullJob) string {
	if job.Encoding == "zip" {
		return "terminal-files.zip"
	}
	if len(job.Manifest) == 1 && validTerminalFileEntryName(job.Manifest[0].Name) {
		return job.Manifest[0].Name
	}
	return "terminal-file.bin"
}

type terminalFilePreviewPayload struct {
	Kind          string                    `json:"kind"`
	Text          string                    `json:"text,omitempty"`
	HeaderSummary string                    `json:"header_summary,omitempty"`
	Truncated     bool                      `json:"truncated"`
	Entries       []store.TerminalFileEntry `json:"entries,omitempty"`
	SHA256        string                    `json:"sha256"`
}

func decodeTerminalFilePreview(head []byte, truncated bool) (string, bool) {
	if bytes.IndexByte(head, 0) >= 0 {
		return "", false
	}
	for i := 0; i < len(head); {
		if truncated && !utf8.FullRune(head[i:]) {
			return string(head[:i]), true
		}
		r, size := utf8.DecodeRune(head[i:])
		if r == utf8.RuneError && size == 1 {
			return "", false
		}
		i += size
	}
	return string(head), true
}

func terminalFileLimitedPreview(src io.Reader, job store.TerminalFilePullJob) (terminalFilePreviewPayload, error) {
	textAllowed := job.Encoding != "zip" && oneOfConsoleTabs(strings.ToLower(filepath.Ext(terminalFileDownloadName(job))),
		".log", ".txt", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".md")
	limit := 64
	if textAllowed {
		limit = terminalFilePreviewLimit
	}
	data, err := io.ReadAll(io.LimitReader(src, int64(limit)+1))
	if err != nil {
		return terminalFilePreviewPayload{}, err
	}
	p := terminalFilePreviewPayload{Kind: "binary", SHA256: job.SHA256, Truncated: len(data) > 64}
	if job.Encoding == "zip" {
		p.Kind, p.Entries = "zip", job.Manifest
	} else if textAllowed {
		truncated := len(data) > terminalFilePreviewLimit
		if value, ok := decodeTerminalFilePreview(data[:min(len(data), terminalFilePreviewLimit)], truncated); ok {
			p.Kind, p.Text, p.Truncated = "text", value, truncated
			return p, nil
		}
	}
	p.HeaderSummary = hex.EncodeToString(data[:min(len(data), 64)])
	return p, nil
}

func (srv *Server) handleTerminalFilePreview(w http.ResponseWriter, r *http.Request, actor, pullID string) {
	m := srv.terminalFiles
	content, err := m.acquireContent(r.Context(), actor, pullID, "preview")
	if err != nil {
		m.finishContent(r.Context(), content, "unavailable")
		writeTerminalFileError(w, err)
		return
	}
	payload, err := terminalFileLimitedPreview(content.file, content.lease.Job)
	if err != nil {
		m.finishContent(r.Context(), content, "unavailable")
		writeTerminalFileError(w, errTerminalFileStorageUnavailable)
		return
	}
	m.finishContent(r.Context(), content, "complete")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(payload)
}

func (srv *Server) handleTerminalFileDownload(w http.ResponseWriter, r *http.Request) {
	input, prepared := r.Context().Value(terminalFileHTTPKey{}).(terminalFileHTTP)
	if !prepared || input.op != filePullDownload || input.digest == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return
	}
	m := srv.terminalFiles
	var content terminalFileContent
	var prepareErr error
	gate, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	err := withRequestScope(gate, srv.store, false, func(held context.Context) {
		authenticated, ok := authorizeTerminalFileHuman(w, r.WithContext(held), srv.store, input)
		if !ok || !terminalFileManagementEnabled(w, m) {
			return
		}
		if len(r.Header.Values("Range")) != 0 {
			writeError(w, http.StatusRequestedRangeNotSatisfiable, "RANGE_NOT_SUPPORTED", "终端文件附件不支持分段读取")
			return
		}
		content, prepareErr = m.acquireContent(authenticated.Context(), UserFromContext(authenticated).ID, r.PathValue("pull_id"), "download")
	})
	cancel()
	if err != nil {
		if m != nil {
			m.finishContent(r.Context(), content, "unavailable")
		}
		terminalFileAuthorityUnavailable(w)
		return
	}
	if prepareErr != nil {
		m.finishContent(r.Context(), content, "unavailable")
		writeTerminalFileError(w, prepareErr)
		return
	}
	if content.file == nil {
		return
	}
	outcome := "cancelled"
	defer func() { m.finishContent(r.Context(), content, outcome) }()
	if !time.Now().Before(content.lease.ExpiresAt) || r.Context().Err() != nil {
		writeTerminalFileError(w, store.ErrTerminalFilePullExpired)
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(content.lease.ExpiresAt) == nil {
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	}
	job := content.lease.Job
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(*job.ArtifactSizeBytes, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": terminalFileDownloadName(job)}))
	w.WriteHeader(http.StatusOK)
	if _, err := io.CopyN(w, content.file, *job.ArtifactSizeBytes); err == nil && r.Context().Err() == nil {
		outcome = "complete"
	}
}
