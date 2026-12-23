package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

type previewReleaseFixture struct{ credential string }

func (f previewReleaseFixture) Read(_ context.Context, q releasereview.Query, send func(any, time.Time) error) error {
	if q.Credential != f.credential || q.Kind != "index" {
		return releasereview.ErrHidden
	}
	return send(releasereview.Index{Catalog: []releasereview.CatalogEntry{}, Plans: []releasereview.Reference{}}, time.Now().Add(time.Minute))
}

type previewShadowFixture struct{ credential string }

func (f previewShadowFixture) Read(ctx context.Context, q shadowoncall.Query, send func(any, time.Time) error) error {
	return f.ReadUnderScope(ctx, q, send)
}

func (f previewShadowFixture) ReadUnderScope(_ context.Context, q shadowoncall.Query, send func(any, time.Time) error) error {
	if q.Credential != f.credential || q.ID != "" {
		return shadowoncall.ErrHidden
	}
	board := shadowoncall.Board{Scope: "lab-preview", Revision: 1, Tick: 0, Period: 30, Expected: 1, Episodes: []shadowoncall.Episode{}}
	return send(shadowoncall.List{Boards: []shadowoncall.Board{board}}, time.Now().Add(time.Minute))
}

// This connector represents a single active synthetic enrollment. Every
// other statement fails, and it never opens a database connection.
type previewEnrollmentFixture string

func (f previewEnrollmentFixture) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (previewEnrollmentFixture) Driver() driver.Driver                          { return nil }
func (previewEnrollmentFixture) Close() error                                   { return nil }
func (previewEnrollmentFixture) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected statement")
}
func (previewEnrollmentFixture) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected transaction")
}
func (f previewEnrollmentFixture) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "FROM fleet.device_enrollments") || len(args) != 2 || args[0].Value != string(f) || args[1].Value != "win" {
		return nil, errors.New("unexpected enrollment query")
	}
	return &previewEnrollmentRow{}, nil
}

type previewEnrollmentRow struct{ read bool }

func (*previewEnrollmentRow) Columns() []string { return []string{"mark"} }
func (*previewEnrollmentRow) Close() error      { return nil }
func (r *previewEnrollmentRow) Next(values []driver.Value) error {
	if r.read {
		return io.EOF
	}
	r.read = true
	values[0] = strings.Repeat("c", 64)
	return nil
}

func assertRecoveryPreviewMetaOnly(t *testing.T, page []byte, names ...string) {
	t.Helper()
	embedded, err := webui.ReadFile("recovery_preview/index.html")
	if err != nil {
		t.Fatal(err)
	}
	original := page
	for _, name := range names {
		tag := []byte(`<meta name="` + name + `" content="1">`)
		if bytes.Count(original, tag) != 1 {
			t.Fatalf("expected exactly one %s bootstrap marker", name)
		}
		original = bytes.Replace(original, tag, nil, 1)
	}
	if !bytes.Equal(original, embedded) {
		t.Fatal("response deviates from embedded index outside the allowed bootstrap markers")
	}
}

func TestRecoveryPreviewSessionMenu(t *testing.T) {
	t.Setenv(multiEntryFlag, "1")
	t.Setenv(shadowoncall.Flag, "1")
	f, ledger, sessions := previewFixture(t)
	ledger.rows[0].Target = "win-" + strings.Repeat("7", 64)
	srv := NewServer(f.st, nil, "")
	srv.recovery = ledger
	srv.EnableLabRecoveryPreview()
	credential := hashDashboardAuthToken(sessions["admin"])
	srv.releaseReview = previewReleaseFixture{credential}
	srv.shadowOncall = previewShadowFixture{credential}
	db := sql.OpenDB(previewEnrollmentFixture(ledger.rows[0].Target))
	t.Cleanup(func() { db.Close() })
	if err := srv.EnableLabMultiEntry(db, MultiEntryBinding{EventID: ledger.rows[0].ID, Target: ledger.rows[0].Target}); err != nil {
		t.Fatal(err)
	}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), f.st))
	meta := []string{"deviceops-release-review", "deviceops-shadow-oncall", "deviceops-multi-entry"}
	for _, path := range []string{recoveryPreviewPath, recoveryPreviewPath + "?view=shadow", recoveryPreviewPath + "?view=canary",
		recoveryPreviewPath + "?view=catalog", multiEntryPage} {
		w := previewRequest(h, http.MethodGet, path, sessions["admin"], false)
		p001Status(t, w, http.StatusOK)
		for _, name := range meta {
			if strings.Count(w.Body.String(), `<meta name="`+name+`" content="1">`) != 1 {
				t.Fatalf("%s: missing or duplicated %s", path, name)
			}
		}
		if path != multiEntryPage {
			allowed := append([]string{"deviceops-management", "deviceops-recovery"}, meta...)
			if path == recoveryPreviewPath {
				allowed = append(allowed, "deviceops-recovery-standalone")
			}
			assertRecoveryPreviewMetaOnly(t, w.Body.Bytes(), allowed...)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatalf("%s: preview security headers missing", path)
		}
	}
	for _, view := range []string{"canary", "catalog", "signing"} {
		link := recoveryPreviewPath + "?view=" + view + "&id=fixture&revision=1&sha256=" + strings.Repeat("a", 64)
		w := previewRequest(h, http.MethodGet, link, sessions["admin"], false)
		p001Status(t, w, http.StatusOK)
		if !strings.Contains(w.Body.String(), `<meta name="deviceops-recovery-standalone" content="1">`) {
			t.Fatalf("%s review reference did not load the standalone view", view)
		}
	}
	viewer := previewRequest(h, http.MethodGet, recoveryPreviewPath, sessions["viewer"], false)
	p001Status(t, viewer, http.StatusOK)
	assertRecoveryPreviewMetaOnly(t, viewer.Body.Bytes(), "deviceops-management", "deviceops-recovery", "deviceops-recovery-standalone")
	for _, name := range meta {
		if strings.Contains(viewer.Body.String(), name) {
			t.Fatalf("viewer received an unauthorized module: %s", name)
		}
	}
	for _, path := range []string{recoveryPreviewPath + "?view=shadow", recoveryPreviewPath + "?view=canary",
		recoveryPreviewPath + "?view=catalog", multiEntryPage} {
		p001Status(t, previewRequest(h, http.MethodGet, path, sessions["viewer"], false), http.StatusNotFound)
	}
	const invalidMarker = `<meta name="deviceops-multi-entry-invalid" content="1">`
	foreign := multiEntryLink("outside-event", 1, "terminal")
	for _, path := range []string{multiEntryPage + "?event_id=scoped-event&view_revision=01&entry=recovery", foreign} {
		rejected := previewRequest(h, http.MethodGet, path, sessions["admin"], false)
		p001Status(t, rejected, http.StatusNotFound)
		if !strings.Contains(rejected.Body.String(), invalidMarker) || strings.Contains(rejected.Body.String(), "outside-event") ||
			rejected.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(rejected.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatalf("invalid link handling: %s", path)
		}
		unauthorized := previewRequest(h, http.MethodGet, path, sessions["viewer"], false)
		p001Status(t, unauthorized, http.StatusNotFound)
		if strings.Contains(unauthorized.Body.String(), invalidMarker) {
			t.Fatal("unauthorized response included the preview shell")
		}
	}
	older := previewRequest(h, http.MethodGet, multiEntryLink(ledger.rows[0].ID, 1, "terminal"), sessions["admin"], false)
	p001Status(t, older, http.StatusOK)
	if strings.Contains(older.Body.String(), invalidMarker) {
		t.Fatal("well-formed older revision was treated as an invalid link")
	}

	for _, tc := range []struct {
		session        string
		share, visible bool
	}{
		{sessions["operator"], false, true}, {sessions["share"], true, false},
	} {
		w := previewRequest(h, http.MethodGet, "/dashboard/recovery", tc.session, tc.share)
		want := http.StatusFound
		if tc.share {
			want = http.StatusUnauthorized
		}
		p001Status(t, w, want)
		if (w.Header().Get("Location") == recoveryPreviewPath) != tc.visible {
			t.Fatal("React recovery navigation did not respect session class")
		}
	}

	t.Setenv(shadowoncall.Flag, "")
	t.Setenv(multiEntryFlag, "")
	p001Status(t, previewRequest(h, http.MethodGet, multiEntryPage, sessions["admin"], false), http.StatusNotFound)
	p001Status(t, previewRequest(h, http.MethodGet, recoveryPreviewPath+"?view=shadow", sessions["admin"], false), http.StatusNotFound)

	srv.releaseReview = nil
	p001Status(t, previewRequest(h, http.MethodGet, recoveryPreviewPath+"?view=canary", sessions["admin"], false), http.StatusNotFound)
}
