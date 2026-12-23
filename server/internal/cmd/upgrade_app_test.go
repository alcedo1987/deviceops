package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestUploadFile_HappyPath(t *testing.T) {
	apkPath := writeTempAPK(t)
	wantURL := "http://127.0.0.1/api/v1/files/file-1/download"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/files/upload" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		if got := r.Header.Get("X-Upload-By"); got != "cli-upgrade-app" {
			t.Fatalf("unexpected upload header: %s", got)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("ParseMultipartForm failed: %v", err)
		}
		if got := r.FormValue("file_type"); got != "apk" {
			t.Fatalf("unexpected file_type: %s", got)
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			t.Fatalf("missing file: %v", err)
		}
		defer file.Close()
		content, err := io.ReadAll(file)
		if err != nil {
			t.Fatalf("read uploaded file: %v", err)
		}
		if string(content) != "fake apk" {
			t.Fatalf("unexpected uploaded content: %q", string(content))
		}

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"http_url": wantURL})
	}))
	defer server.Close()

	gotURL, err := uploadFileHTTPURL(server.URL, apkPath, "apk")
	if err != nil {
		t.Fatalf("uploadFile returned error: %v", err)
	}
	if gotURL != wantURL {
		t.Fatalf("uploadFile url = %q, want %q", gotURL, wantURL)
	}
}

func TestUploadFile_NetworkError(t *testing.T) {
	apkPath := writeTempAPK(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.Close()

	_, err := uploadFileHTTPURL(server.URL, apkPath, "apk")
	if err == nil {
		t.Fatal("uploadFile returned nil error")
	}
	if !strings.Contains(err.Error(), "upload network error") {
		t.Fatalf("error = %q, want network wrapper", err.Error())
	}
}

func TestUploadFile_InvalidFileType(t *testing.T) {
	apkPath := writeTempAPK(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "INVALID_FILE_TYPE",
			"message": "file_type 必须是 apk 或 system",
		})
	}))
	defer server.Close()

	_, err := uploadFileHTTPURL(server.URL, apkPath, "archive")
	if err == nil {
		t.Fatal("uploadFile returned nil error")
	}
	if !strings.Contains(err.Error(), "backend 不支持") {
		t.Fatalf("error = %q, want backend 不支持", err.Error())
	}
}

func TestUploadFile_ServerError(t *testing.T) {
	apkPath := writeTempAPK(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	_, err := uploadFileHTTPURL(server.URL, apkPath, "apk")
	if err == nil {
		t.Fatal("uploadFile returned nil error")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error = %q, want HTTP 500", err.Error())
	}
}

func writeTempAPK(t *testing.T) string {
	t.Helper()

	file, err := os.CreateTemp(t.TempDir(), "upgrade-*.apk")
	if err != nil {
		t.Fatalf("CreateTemp failed: %v", err)
	}
	defer file.Close()

	if _, err := file.WriteString("fake apk"); err != nil {
		t.Fatalf("write temp apk: %v", err)
	}
	return file.Name()
}
