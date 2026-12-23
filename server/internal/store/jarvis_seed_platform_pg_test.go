//go:build integration

package store

import (
	"database/sql"
	"fmt"
	"maps"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
)

func TestJarvisSeedDevicePlatformsPostgres(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	open := func(t *testing.T) *sql.DB {
		t.Helper()
		db := pgtest.Open(t)
		migrationAssert(t, db, "seed uses isolated PostgreSQL 18.3", `SELECT
			current_setting('server_version_num')='180003' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)
		return db
	}
	snapshot := func(t *testing.T, db *sql.DB) string {
		t.Helper()
		var snapshot string
		if err := db.QueryRowContext(t.Context(), `SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]')::text
			FROM fleet.devices d`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	seed := func(t *testing.T, db *sql.DB) {
		t.Helper()
		if err := SeedData(db); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("fresh_then_replayed", func(t *testing.T) {
		db := open(t)
		migrationAssert(t, db, "device table starts empty", `SELECT NOT EXISTS(SELECT FROM fleet.devices)`)
		seed(t, db)
		assertJarvisSeedDevicePlatforms(t, db)
		before := snapshot(t, db)
		seed(t, db)
		if snapshot(t, db) != before {
			t.Fatal("replaying the device seed changed existing rows")
		}
	})
	t.Run("existing_device_unchanged", func(t *testing.T) {
		db := open(t)
		migrationExec(t, db, `INSERT INTO fleet.devices (id,name,type,address,status,platform,last_heartbeat,firmware,config,installed_at,stats)
			VALUES ('DEV-001','Synthetic existing device','fixture','','offline',NULL,now(),'fixture','{}',now(),'{}')`)
		before := snapshot(t, db)
		seed(t, db)
		if snapshot(t, db) != before {
			t.Fatal("seeding a populated database altered its device rows")
		}
	})
	t.Run("concurrent_seed", func(t *testing.T) {
		db := open(t)
		peer := pgtest.Peer(t, db)
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, conn := range []*sql.DB{db, peer} {
			go func() {
				<-start
				results <- SeedData(conn)
			}()
		}
		close(start)
		for range 2 {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		assertJarvisSeedDevicePlatforms(t, db)
	})
	t.Run("all_unknown_and_no_current_heartbeat", func(t *testing.T) {
		db := open(t)
		migrationExec(t, db, `INSERT INTO fleet.devices (id,name,type,address,status,platform,last_heartbeat,firmware,config,installed_at,stats)
			SELECT 'seed-control-'||n,'Synthetic unknown platform','fixture','','online',
				CASE WHEN n=39 THEN 'unrecognized-fixture' END, now()-interval '2 minutes','fixture','{}',now(),'{}'
			FROM generate_series(1,39) g(n)`)
		migrationAssert(t, db, "NULL and non-allowlisted platforms report unknown, while stale stored online reports offline", `SELECT
			count(*)=39 AND count(*) FILTER (WHERE platform='unknown' AND status='offline')=39
			FROM reporting.device_current_v`)
	})
}

func assertJarvisSeedDevicePlatforms(t *testing.T, db *sql.DB) {
	t.Helper()
	wantPlatforms := make(map[string]string, 39)
	for platform, numbers := range map[string][]int{
		"windows": {1, 5, 13, 17, 21, 25, 29, 33, 37},
		"android": {2, 6, 10, 14, 22, 26, 30, 34, 38},
		"linux":   {3, 7, 11, 15, 19, 23, 27, 31, 35},
		"macos":   {4, 8, 12, 16, 20, 24, 28, 32, 36},
		"":        {9, 18, 39},
	} {
		for _, n := range numbers {
			wantPlatforms[fmt.Sprintf("DEV-%03d", n)] = platform
		}
	}
	rows, err := db.QueryContext(t.Context(), `SELECT d.id,d.platform,l.value FROM fleet.devices d
		LEFT JOIN fleet.device_labels l ON l.device_id=d.id AND l.key='region'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	foundRegions := make(map[string]int, 5)
	for rows.Next() {
		var id string
		var platform, region sql.NullString
		if err := rows.Scan(&id, &platform, &region); err != nil {
			t.Fatal(err)
		}
		want, exists := wantPlatforms[id]
		if !exists || platform.Valid != (want != "") || platform.String != want || !region.Valid {
			t.Fatalf("unexpected seeded ID, platform, or region for %q: %+v / %+v", id, platform, region)
		}
		delete(wantPlatforms, id)
		foundRegions[region.String]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantRegions := map[string]int{"华东": 10, "华南": 8, "华北": 8, "西南": 6, "华中": 7}
	if len(wantPlatforms) != 0 || !maps.Equal(foundRegions, wantRegions) {
		t.Fatalf("seed missing %d devices, region counts %v", len(wantPlatforms), foundRegions)
	}
	migrationAssert(t, db, "reporting groups four known platforms and the SQL NULL cohort", `SELECT
		count(*)=39 AND count(*) FILTER (WHERE platform='windows')=9 AND count(*) FILTER (WHERE platform='android')=9
		AND count(*) FILTER (WHERE platform='linux')=9 AND count(*) FILTER (WHERE platform='macos')=9
		AND count(*) FILTER (WHERE platform='unknown')=3 FROM reporting.device_current_v`)
}
