//go:build integration

package server

import (
	"net/http"
	"slices"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestRBACStep4ReleaseDraftFilesPG(t *testing.T) {
	db, pg, _, _, f, handler, _ := step4ReportingFixture(t)
	const route = dashboardReleaseCreatePath + "/draft-files"
	list := func(cookie *http.Cookie, status int) []dashboardReleaseFile {
		t.Helper()
		response := w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, route, "", cookie), status)
		if status != http.StatusOK {
			return nil
		}
		var body struct {
			Files []dashboardReleaseFile `json:"files"`
		}
		jarvisTestRead(t, response, &body)
		if body.Files == nil {
			t.Fatal("draft file list must be a JSON array")
		}
		return body.Files
	}
	login := func(user string) *http.Cookie {
		t.Helper()
		return w1aPGLogin(t, handler, user, step4ReportingFixturePassword)
	}

	adminFiles := list(login(f.Users["admin"]), http.StatusOK)
	if !slices.ContainsFunc(adminFiles, func(file dashboardReleaseFile) bool { return file.FileID == f.OtherFileID }) {
		t.Fatal("protected administrator lost access to the B partition")
	}
	list(login(f.Users["viewer"]), http.StatusForbidden)

	const scopedWriter = "synthetic-draft-files-writer"
	const writerWithoutFileRead = "synthetic-draft-files-no-read"
	hash, err := bcrypt.GenerateFromPassword([]byte(step4ReportingFixturePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{scopedWriter, writerWithoutFileRead} {
		if err := pg.CreateUser(store.User{ID: user, Username: user, PasswordHash: string(hash)}); err != nil {
			t.Fatal(err)
		}
	}
	node := func(zone, site string) string {
		return store.OrganizationNodeID(f.ProjectID, []store.LabelValue{
			{Key: f.OrganizationKey, Value: zone}, {Key: f.LabelKey, Value: site},
		})
	}
	for _, account := range []string{scopedWriter, writerWithoutFileRead} {
		grantJarvisFixtureRole(t, db, account, f.ProjectID, node("东区", "A"), "release.create")
	}
	grantJarvisFixtureRole(t, db, scopedWriter, f.ProjectID, node("西区", "B"), "release.create")
	grantJarvisFixtureRole(t, db, scopedWriter, f.ProjectID, node("东区", "A"), "file.read")
	grantJarvisFixtureRole(t, db, scopedWriter, f.ProjectID, node("备用区", "A"), "file.read")

	fileA := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO delivery.files
		(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id)
		VALUES($1,'synthetic-private-a.exe',1,'windows_app',repeat('a',64),'/synthetic/a','restricted',$2,'A',$3)`,
		fileA, f.LabelKey, f.Users["admin"])
	// More than one page of newer private files outside the intersection.
	w1aPGExec(t, db, `INSERT INTO delivery.files
		(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id,created_at)
		SELECT gen_random_uuid(),'synthetic-private-' || seq || '.exe',1,'windows_app',repeat('b',64),
			'/synthetic/hidden','restricted',hidden.key,hidden.value,$3,NOW()+INTERVAL '1 minute'
		FROM generate_series(1,51) AS files(seq)
		CROSS JOIN (VALUES ($1::text,'B'),($2::text,'备用区')) AS hidden(key,value)`, f.LabelKey, f.OrganizationKey, f.Users["admin"])

	cookie := login(scopedWriter)
	w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, dashboardReleaseCreatePath, "", cookie), http.StatusForbidden)
	files := list(cookie, http.StatusOK)
	if len(files) != 4 || !slices.ContainsFunc(files, func(file dashboardReleaseFile) bool { return file.FileID == fileA }) {
		t.Fatalf("draft file list omitted an authorized file or included an unauthorized partition: %+v", files)
	}
	for _, file := range files {
		if file.FileID != fileA && file.FileID != f.FileID && file.FileID != f.PriorFileID && file.FileName != f.SetupBundleName {
			t.Fatalf("draft file list leaked %s", file.FileID)
		}
	}
	if files := list(login(writerWithoutFileRead), http.StatusOK); len(files) != 0 {
		t.Fatalf("release permission alone exposed %d candidate files", len(files))
	}
}
