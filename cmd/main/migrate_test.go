package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConfigPath(t *testing.T) {
	t.Setenv(configPathEnvVar, "")
	if got := resolveConfigPath(""); got != defaultConfigPath {
		t.Fatalf("expected default %q, got %q", defaultConfigPath, got)
	}

	t.Setenv(configPathEnvVar, "/etc/sarracenia/config.json")
	if got := resolveConfigPath(""); got != "/etc/sarracenia/config.json" {
		t.Fatalf("expected env path, got %q", got)
	}

	if got := resolveConfigPath("/custom/config.json"); got != "/custom/config.json" {
		t.Fatalf("expected CLI flag to override env, got %q", got)
	}
}

func TestMigrateConfigFileV0ToV1(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.json")

	// Missing file should be a clean no-op so LoadConfig can write defaults.
	missingRes, err := migrateConfigFile(configPath)
	if err != nil {
		t.Fatalf("missing config should not error: %v", err)
	}
	if len(missingRes.Changes) != 0 {
		t.Fatalf("expected no changes for missing config, got %v", missingRes.Changes)
	}

	legacyJSON := `{
  "server_config": {
    "server_addr": ":7277",
    "api_addr": ":7278",
    "dashboard_tmpl_path": "./data/dashboard/templates/",
    "dashboard_static_path": "./data/dashboard/static/",
    "stats_config": {
      "sync_interval_sec": 30
    }
  },
  "threat_config": {
    "base_threat": 0,
    "stages": {
      "stage_1": { "enabled": true, "threshold": 0 },
      "stage_2": { "enabled": true, "threshold": 25 },
      "stage_10": { "enabled": false, "threshold": 200 }
    }
  }
}`
	if err := os.WriteFile(configPath, []byte(legacyJSON), 0644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	res, err := migrateConfigFile(configPath)
	if err != nil {
		t.Fatalf("migrateConfigFile failed: %v", err)
	}
	if res.FromVersion != 0 || res.ToVersion != currentConfigVersion {
		t.Fatalf("unexpected versions: v%d -> v%d", res.FromVersion, res.ToVersion)
	}
	if res.BackupPath != configPath+".bak" {
		t.Fatalf("expected backup path %q, got %q", configPath+".bak", res.BackupPath)
	}
	if _, err := os.Stat(res.BackupPath); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}

	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig failed on migrated config: %v", err)
	}
	if loaded.ConfigVersion != currentConfigVersion {
		t.Fatalf("expected config_version=%d, got %d", currentConfigVersion, loaded.ConfigVersion)
	}
	if loaded.Server.DashboardPath != "./data/dashboard/" {
		t.Fatalf("expected dashboard_path './data/dashboard/', got %q", loaded.Server.DashboardPath)
	}
	if loaded.Server.BlacklistStatusCode != 404 {
		t.Fatalf("expected blacklist_status_code 404, got %d", loaded.Server.BlacklistStatusCode)
	}
	if loaded.Server.StatsConfig.MaxUniqueIPs != 10000 {
		t.Fatalf("expected max_unique_ips 10000, got %d", loaded.Server.StatsConfig.MaxUniqueIPs)
	}
	if len(loaded.Threat.Stages) != 3 {
		t.Fatalf("expected 3 migrated stages, got %d", len(loaded.Threat.Stages))
	}
	wantThresholds := []int{0, 25, 200}
	for i, want := range wantThresholds {
		if loaded.Threat.Stages[i].Threshold != want {
			t.Fatalf("stage %d: expected threshold %d, got %d", i, want, loaded.Threat.Stages[i].Threshold)
		}
	}

	// Second run must be an idempotent no-op.
	res2, err := migrateConfigFile(configPath)
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if len(res2.Changes) != 0 || res2.BackupPath != "" {
		t.Fatalf("expected no-op on second run, got %+v", res2)
	}
}

func TestMigrateAuthAndStatsDBV0ToV1(t *testing.T) {
	tmpDir := t.TempDir()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// 1. Legacy auth.db (user_version=0, no blacklist table, old whitelist:* scopes).
	authPath := filepath.Join(tmpDir, "auth.db")
	authDB, err := initDB(authPath)
	if err != nil {
		t.Fatalf("init auth DB: %v", err)
	}
	defer func() { _ = authDB.Close() }()

	if err := setupAuthSchema(authDB); err != nil {
		t.Fatalf("setup auth schema: %v", err)
	}
	if _, err := authDB.Exec(`INSERT INTO api_keys (key_hash, scopes, description) VALUES ('h1', '*', 'master')`); err != nil {
		t.Fatalf("insert master key: %v", err)
	}
	if _, err := authDB.Exec(`INSERT INTO api_keys (key_hash, scopes, description) VALUES ('h2', 'stats:read whitelist:read whitelist:write', 'ops')`); err != nil {
		t.Fatalf("insert legacy key: %v", err)
	}
	if _, err := authDB.Exec(`INSERT INTO api_keys (key_hash, scopes, description) VALUES ('h3', 'whitelist:read access:read', 'reader')`); err != nil {
		t.Fatalf("insert mixed key: %v", err)
	}

	if err := migrateOrStampDB(logger, authDB, "Auth DB", false, currentAuthDBVersion, authDBMigrations); err != nil {
		t.Fatalf("migrate auth DB: %v", err)
	}
	if ver, err := getDBSchemaVersion(authDB); err != nil || ver != currentAuthDBVersion {
		t.Fatalf("expected auth DB user_version=%d, got %d (err=%v)", currentAuthDBVersion, ver, err)
	}
	if ok, err := sqliteObjectExists(authDB, "table", "blacklist"); err != nil || !ok {
		t.Fatalf("expected blacklist table to exist (ok=%v, err=%v)", ok, err)
	}

	var s1, s2, s3 string
	_ = authDB.QueryRow("SELECT scopes FROM api_keys WHERE key_hash = 'h1'").Scan(&s1)
	_ = authDB.QueryRow("SELECT scopes FROM api_keys WHERE key_hash = 'h2'").Scan(&s2)
	_ = authDB.QueryRow("SELECT scopes FROM api_keys WHERE key_hash = 'h3'").Scan(&s3)
	if s1 != "*" || s2 != "stats:read access:read access:write" || s3 != "access:read" {
		t.Fatalf("unexpected migrated scopes: h1=%q h2=%q h3=%q", s1, s2, s3)
	}

	// 2. Legacy stats.db (user_version=0, tables without indexes).
	statsPath := filepath.Join(tmpDir, "stats.db")
	statsDB, err := initDB(statsPath)
	if err != nil {
		t.Fatalf("init stats DB: %v", err)
	}
	defer func() { _ = statsDB.Close() }()

	_, err = statsDB.Exec(`
		CREATE TABLE stats_ip (
			ip_address TEXT PRIMARY KEY,
			total_hits INTEGER NOT NULL DEFAULT 1,
			first_seen DATETIME NOT NULL,
			last_seen  DATETIME NOT NULL
		);
		CREATE TABLE stats_user_agent (
			user_agent TEXT PRIMARY KEY,
			total_hits INTEGER NOT NULL DEFAULT 1,
			first_seen DATETIME NOT NULL,
			last_seen  DATETIME NOT NULL
		);
	`)
	if err != nil {
		t.Fatalf("create legacy stats tables: %v", err)
	}

	if err := migrateOrStampDB(logger, statsDB, "Stats DB", false, currentStatsDBVersion, statsDBMigrations); err != nil {
		t.Fatalf("migrate stats DB: %v", err)
	}
	if ver, err := getDBSchemaVersion(statsDB); err != nil || ver != currentStatsDBVersion {
		t.Fatalf("expected stats DB user_version=%d, got %d (err=%v)", currentStatsDBVersion, ver, err)
	}
	for _, idx := range []string{
		"idx_stats_ip_last_seen",
		"idx_stats_ip_total_hits",
		"idx_stats_ua_last_seen",
		"idx_stats_ua_total_hits",
	} {
		if ok, err := sqliteObjectExists(statsDB, "index", idx); err != nil || !ok {
			t.Fatalf("expected stats index %s to exist (ok=%v, err=%v)", idx, ok, err)
		}
	}

	// Verify individual migration functions logged their actions.
	logs := logBuf.String()
	for _, want := range []string{
		"created blacklist table",
		"migrated whitelist scopes",
		"added missing indexes",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log output to contain %q, got:\n%s", want, logs)
		}
	}

	// 3. Fresh DB stamping sets user_version directly without running migrations.
	freshDB, err := initDB(filepath.Join(tmpDir, "fresh.db"))
	if err != nil {
		t.Fatalf("init fresh DB: %v", err)
	}
	defer func() { _ = freshDB.Close() }()
	fresh, err := isFreshDB(freshDB)
	if err != nil || !fresh {
		t.Fatalf("expected fresh DB (fresh=%v, err=%v)", fresh, err)
	}
	if err := migrateOrStampDB(logger, freshDB, "Fresh DB", true, currentAuthDBVersion, authDBMigrations); err != nil {
		t.Fatalf("stamp fresh DB: %v", err)
	}
	if ver, err := getDBSchemaVersion(freshDB); err != nil || ver != currentAuthDBVersion {
		t.Fatalf("expected stamped user_version=%d, got %d (err=%v)", currentAuthDBVersion, ver, err)
	}
}

func TestMigrateRejectsFutureVersions(t *testing.T) {
	tmpDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

	configPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"config_version": 999}`), 0644); err != nil {
		t.Fatalf("write future config: %v", err)
	}
	if _, err := migrateConfigFile(configPath); err == nil || !strings.Contains(err.Error(), "newer than") {
		t.Fatalf("expected future config version error, got %v", err)
	}

	db, err := initDB(filepath.Join(tmpDir, "future.db"))
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := setDBSchemaVersion(db, 999); err != nil {
		t.Fatalf("set user_version: %v", err)
	}
	if err := migrateOrStampDB(logger, db, "Auth DB", false, currentAuthDBVersion, authDBMigrations); err == nil || !strings.Contains(err.Error(), "newer than") {
		t.Fatalf("expected future DB version error, got %v", err)
	}
}
