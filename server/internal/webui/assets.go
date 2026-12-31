// Package webui holds the independently built, same-origin browser resources.
package webui

import (
	"embed"
	"net/http"
	"path"
)

//go:embed dist/portal/*.html dist/portal/*.js dist/portal/*.css
//go:embed dist/portal/favicon.svg dist/portal/favicon.ico dist/portal/apple-touch-icon.png
//go:embed dist/recovery_preview/app.js dist/recovery_preview/app.css dist/recovery_preview/index.html
//go:embed dist/setup_static/setup.js dist/setup_static/setup.css dist/setup_static/index.html
var files embed.FS

// ReadFile is for route handlers with explicit asset names. The filesystem itself is private.
func ReadFile(name string) ([]byte, error) { return files.ReadFile("dist/" + name) }

func Page(w http.ResponseWriter, r *http.Request, status int, name string) {
	serve(w, r, status, name+".html", "text/html; charset=utf-8")
}

// Only non-sensitive scripts, styles and icons are public. Documents are served by
// their individual route handlers after authorization.
func Register(mux *http.ServeMux) {
	for route, media := range map[string]string{
		"/ui/board.js":          "text/javascript; charset=utf-8",
		"/ui/board.css":         "text/css; charset=utf-8",
		"/ui/portal.js":         "text/javascript; charset=utf-8",
		"/ui/portal.css":        "text/css; charset=utf-8",
		"/favicon.svg":          "image/svg+xml",
		"/favicon.ico":          "image/x-icon",
		"/apple-touch-icon.png": "image/png",
	} {
		name := path.Base(route)
		mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			serve(w, r, http.StatusOK, name, media)
		})
	}
}

func serve(w http.ResponseWriter, r *http.Request, status int, name, media string) {
	body, err := ReadFile("portal/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", media)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if name == "board.html" {
		// Native same-origin logout needs an Origin header.
		h.Set("Referrer-Policy", "same-origin")
	}
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
