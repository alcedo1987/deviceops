//go:build integration

package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTerminalConfigPGPrivateFileTorrentIsolation(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	st := NewPGStore(db)
	ctx := t.Context()
	cases := []struct {
		name, mode, purpose string
		setupOnly           bool
		eligible            bool
	}{
		{"business purpose only", "local", FilePurposeBusinessConfig, false, false},
		{"private storage mode only", FileStorageConfigPrivate, FilePurposeBusinessApp, false, false},
		{"both private markers", FileStorageConfigPrivate, FilePurposeBusinessConfig, false, false},
		{"setup-only installer", "local", FilePurposeInstallerBundle, true, false},
		{"ordinary explicit purpose", "local", FilePurposeBusinessApp, false, true},
		{"ordinary legacy fallback", "local", "", false, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			digest := fmt.Sprintf("%040x", i+1)
			file := &File{
				FileID: uuid.NewString(), FileName: "fixture.bin", FileType: "system",
				StorageMode: tc.mode, StoragePath: "synthetic/config-fixture", UploadMode: "http",
				FileSize: 64, SHA256: strings.Repeat("a", 64), SetupOnly: tc.setupOnly,
				FileMetadata: FileMetadata{Purpose: tc.purpose, Platform: "linux", ArtifactVersion: "1"},
			}
			if tc.setupOnly {
				file.ScopeMode, file.OwnerUserID = FileGlobalShared, "fixture-owner"
			}
			if err := st.CreateFile(file); err != nil {
				t.Fatal(err)
			}
			// Simulate an existing torrent record, including legacy rows that
			// were already populated before these exclusion predicates shipped.
			migrationExec(t, db, `UPDATE delivery.files SET torrent_path='synthetic/old.torrent',info_hash=$2 WHERE file_id=$1`,
				file.FileID, digest)
			known, err := st.TorrentInfoHashExists(ctx, digest)
			if err != nil || known != tc.eligible {
				t.Fatalf("historical tracker row matched=%v want=%v err=%v", known, tc.eligible, err)
			}
			before, err := st.GetFileByIDContext(ctx, file.FileID)
			if err != nil {
				t.Fatal(err)
			}
			next := fmt.Sprintf("%040x", i+101)
			if err := st.UpdateFileTorrent(file.FileID, "synthetic/new.torrent", next); err != nil {
				t.Fatal(err)
			}
			after, err := st.GetFileByIDContext(ctx, file.FileID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.eligible {
				if after.InfoHash != next || after.TorrentPath != "synthetic/new.torrent" {
					t.Fatalf("eligible torrent update fields did not change")
				}
			} else if after.InfoHash != before.InfoHash || after.TorrentPath != before.TorrentPath || !after.UpdatedAt.Equal(before.UpdatedAt) {
				t.Fatalf("excluded torrent row changed")
			}
			known, err = st.TorrentInfoHashExists(ctx, next)
			if err != nil || known != tc.eligible {
				t.Fatalf("updated tracker row matched=%v want=%v err=%v", known, tc.eligible, err)
			}

			if tc.setupOnly {
				return
			}
			reclassify := FilePurposeBusinessConfig
			if tc.purpose == reclassify {
				reclassify = FilePurposeBusinessApp
			}
			scope := FileCatalogScope{Global: true}
			if _, err := st.UpdateFileMetadata(ctx, scope, file.FileID, FileMetadataPatch{Purpose: &reclassify}); !errors.Is(err, ErrFileMetadataForbidden) {
				t.Fatalf("metadata classification escape: %v", err)
			}
			unchanged, err := st.GetFileByIDContext(ctx, file.FileID)
			if err != nil || unchanged.Purpose != tc.purpose || unchanged.StorageMode != tc.mode ||
				unchanged.InfoHash != after.InfoHash || !unchanged.UpdatedAt.Equal(after.UpdatedAt) {
				t.Fatalf("denied metadata transition changed the row: %v", err)
			}
		})
	}
}
