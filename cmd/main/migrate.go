package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/amenyxia/Sarracenia/pkg/templating"
	"github.com/natefinch/atomic"
)

const (
	currentAuthDBVersion   = 1
	currentStatsDBVersion  = 1
	currentMarkovDBVersion = 1
)

type configMigration struct {
	fromVersion int
	toVersion   int
	apply       func(cfg map[string]any) []string
}

type dbMigration struct {
	fromVersion int
	toVersion   int
	apply       func(db *sql.DB, logger *slog.Logger) error
}

type configMigrationResult struct {
	FromVersion int
	ToVersion   int
	Changes     []string
	BackupPath  string
}

var configMigrations = []configMigration{
	{
		fromVersion: 0,
		toVersion:   1,
		apply:       migrateConfigV0ToV1,
	},
}

var authDBMigrations = []dbMigration{
	{
		fromVersion: 0,
		toVersion:   1,
		apply:       migrateAuthDBV0ToV1,
	},
}

var statsDBMigrations = []dbMigration{
	{
		fromVersion: 0,
		toVersion:   1,
		apply:       migrateStatsDBV0ToV1,
	},
}

var markovDBMigrations = []dbMigration{
	{
		fromVersion: 0,
		toVersion:   1,
		apply:       migrateMarkovDBV0ToV1,
	},
}

var trailingDigitsRe = regexp.MustCompile(`(\d+)$`)

// migrateConfigFile checks configPath and applies any pending config_version migrations in order.
// If the file does not exist yet, it returns a no-op result so LoadConfig can create defaults.
func migrateConfigFile(configPath string) (*configMigrationResult, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &configMigrationResult{FromVersion: currentConfigVersion, ToVersion: currentConfigVersion}, nil
		}
		return nil, fmt.Errorf("failed to read %s: %w", configPath, err)
	}

	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse %s as JSON: %w", configPath, err)
	}
	if cfg == nil {
		cfg = make(map[string]any)
	}

	startVersion := readConfigVersion(cfg)
	if startVersion > currentConfigVersion {
		return nil, fmt.Errorf("config_version %d is newer than this binary's supported version %d", startVersion, currentConfigVersion)
	}

	res := &configMigrationResult{
		FromVersion: startVersion,
		ToVersion:   startVersion,
	}

	version := startVersion
	for version < currentConfigVersion {
		step := findConfigMigration(version)
		if step == nil {
			return nil, fmt.Errorf("no config migration path defined from v%d to v%d", version, currentConfigVersion)
		}
		if step.apply != nil {
			res.Changes = append(res.Changes, step.apply(cfg)...)
		}
		cfg["config_version"] = step.toVersion
		res.Changes = append(res.Changes, fmt.Sprintf("Updated config_version v%d -> v%d", step.fromVersion, step.toVersion))
		version = step.toVersion
	}
	res.ToVersion = version

	if version == startVersion {
		return res, nil
	}

	migratedRaw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to encode migrated config: %w", err)
	}

	typedCfg := &Config{
		ConfigVersion: currentConfigVersion,
		Server:        DefaultServerConfig(),
		Templates:     templating.DefaultConfig(),
		Threat:        DefaultThreatConfig(),
	}
	if err := json.Unmarshal(migratedRaw, typedCfg); err != nil {
		return nil, fmt.Errorf("migrated config failed schema validation: %w", err)
	}
	typedCfg.ConfigVersion = currentConfigVersion

	formattedConfig, err := json.MarshalIndent(typedCfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to format migrated config: %w", err)
	}
	formattedConfig = append(formattedConfig, '\n')

	backupPath := configPath + ".bak"
	if err := os.WriteFile(backupPath, raw, 0600); err != nil {
		return nil, fmt.Errorf("failed to write backup %s: %w", backupPath, err)
	}
	res.BackupPath = backupPath

	if err := atomic.WriteFile(configPath, bytes.NewReader(formattedConfig)); err != nil {
		return nil, fmt.Errorf("failed to write %s: %w", configPath, err)
	}

	return res, nil
}

// migrateOrStampDB stamps PRAGMA user_version on a newly created DB,
// or applies any pending schema migrations in order on an existing DB.
func migrateOrStampDB(logger *slog.Logger, db *sql.DB, name string, fresh bool, currentVer int, steps []dbMigration) error {
	if fresh {
		if err := setDBSchemaVersion(db, currentVer); err != nil {
			return fmt.Errorf("stamp %s schema version %d: %w", name, currentVer, err)
		}
		return nil
	}

	version, err := getDBSchemaVersion(db)
	if err != nil {
		return fmt.Errorf("read %s user_version: %w", name, err)
	}
	if version > currentVer {
		return fmt.Errorf("%s schema version %d is newer than supported version %d", name, version, currentVer)
	}
	if version == currentVer {
		return nil
	}

	for version < currentVer {
		step := findDBMigration(steps, version)
		if step == nil {
			return fmt.Errorf("no %s migration path defined from v%d to v%d", name, version, currentVer)
		}

		if step.apply != nil {
			if err := step.apply(db, logger); err != nil {
				return fmt.Errorf("%s migration v%d->v%d failed: %w", name, step.fromVersion, step.toVersion, err)
			}
		}

		if err := setDBSchemaVersion(db, step.toVersion); err != nil {
			return fmt.Errorf("set %s user_version=%d: %w", name, step.toVersion, err)
		}
		logger.Info("Updated database schema version", "db", name, "from", step.fromVersion, "to", step.toVersion)
		version = step.toVersion
	}

	return nil
}

func findConfigMigration(fromVersion int) *configMigration {
	for i := range configMigrations {
		if configMigrations[i].fromVersion == fromVersion {
			return &configMigrations[i]
		}
	}
	return nil
}

func findDBMigration(steps []dbMigration, fromVersion int) *dbMigration {
	for i := range steps {
		if steps[i].fromVersion == fromVersion {
			return &steps[i]
		}
	}
	return nil
}

// getDBSchemaVersion reads SQLite's built-in PRAGMA user_version.
func getDBSchemaVersion(db *sql.DB) (int, error) {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

// setDBSchemaVersion updates SQLite's built-in PRAGMA user_version.
func setDBSchemaVersion(db *sql.DB, version int) error {
	_, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", version))
	return err
}

// isFreshDB reports whether the SQLite database has no user tables yet.
func isFreshDB(db *sql.DB) (bool, error) {
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").Scan(&count)
	if err != nil {
		return false, err
	}
	return count == 0, nil
}

func readConfigVersion(cfg map[string]any) int {
	raw, ok := cfg["config_version"]
	if !ok || raw == nil {
		return 0
	}
	switch v := raw.(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return 0
	}
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok {
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

// migrateConfigV0ToV1 upgrades an unversioned v0 config map to v1.
func migrateConfigV0ToV1(cfg map[string]any) []string {
	var changes []string

	server := ensureMap(cfg, "server_config")
	_, hadTmpl := server["dashboard_tmpl_path"]
	_, hadStatic := server["dashboard_static_path"]
	delete(server, "dashboard_tmpl_path")
	delete(server, "dashboard_static_path")

	if _, ok := server["dashboard_path"]; !ok {
		server["dashboard_path"] = "./data/dashboard/"
		if hadTmpl || hadStatic {
			changes = append(changes, "Replaced dashboard_tmpl_path/dashboard_static_path with dashboard_path='./data/dashboard/'")
		} else {
			changes = append(changes, "Added server_config.dashboard_path='./data/dashboard/'")
		}
	} else if hadTmpl || hadStatic {
		changes = append(changes, "Removed legacy dashboard_tmpl_path/dashboard_static_path")
	}

	if _, ok := server["blacklist_status_code"]; !ok {
		server["blacklist_status_code"] = 404
		changes = append(changes, "Added server_config.blacklist_status_code=404")
	}

	stats := ensureMap(server, "stats_config")
	statsDefaults := []struct {
		key string
		val int
	}{
		{"max_unique_ips", 10000},
		{"max_user_agent_bytes", 512},
		{"max_unique_user_agents", 1000},
	}
	for _, d := range statsDefaults {
		if _, ok := stats[d.key]; !ok {
			stats[d.key] = d.val
			changes = append(changes, fmt.Sprintf("Added server_config.stats_config.%s=%d", d.key, d.val))
		}
	}

	threat := ensureMap(cfg, "threat_config")
	switch stages := threat["stages"].(type) {
	case map[string]any:
		type namedStage struct {
			name string
			num  int
			val  map[string]any
		}
		var ordered []namedStage
		for k, v := range stages {
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			num := 0
			if match := trailingDigitsRe.FindStringSubmatch(k); len(match) == 2 {
				num, _ = strconv.Atoi(match[1])
			}
			ordered = append(ordered, namedStage{name: k, num: num, val: m})
		}
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].num != ordered[j].num {
				return ordered[i].num < ordered[j].num
			}
			return ordered[i].name < ordered[j].name
		})

		migrated := make([]any, 0, len(ordered))
		for _, item := range ordered {
			enabled, _ := item.val["enabled"].(bool)
			threshold := 0
			if f, ok := item.val["threshold"].(float64); ok {
				threshold = int(f)
			}
			autoIP, _ := item.val["auto_blacklist_ip"].(bool)
			autoUA, _ := item.val["auto_blacklist_ua"].(bool)
			migrated = append(migrated, map[string]any{
				"enabled":           enabled,
				"threshold":         threshold,
				"auto_blacklist_ip": autoIP,
				"auto_blacklist_ua": autoUA,
			})
		}
		threat["stages"] = migrated
		changes = append(changes, fmt.Sprintf("Converted threat_config.stages from object to list (%d stages)", len(migrated)))

	case []any:
		updatedFlags := false
		for _, item := range stages {
			if m, ok := item.(map[string]any); ok {
				if _, ok := m["auto_blacklist_ip"]; !ok {
					m["auto_blacklist_ip"] = false
					updatedFlags = true
				}
				if _, ok := m["auto_blacklist_ua"]; !ok {
					m["auto_blacklist_ua"] = false
					updatedFlags = true
				}
			}
		}
		if updatedFlags {
			changes = append(changes, "Added auto_blacklist_ip/auto_blacklist_ua fields to threat_config.stages")
		}
	}

	return changes
}

func sqliteObjectExists(db *sql.DB, objType, name string) (bool, error) {
	var found string
	err := db.QueryRow("SELECT name FROM sqlite_master WHERE type = ? AND name = ?", objType, name).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// migrateAuthDBV0ToV1 creates the blacklist table and rewrites legacy whitelist:* API key scopes to access:*.
func migrateAuthDBV0ToV1(db *sql.DB, logger *slog.Logger) error {
	hasBlacklist, err := sqliteObjectExists(db, "table", "blacklist")
	if err != nil {
		return err
	}
	if !hasBlacklist {
		if err := setupBlacklistSchema(db); err != nil {
			return fmt.Errorf("create blacklist table: %w", err)
		}
		logger.Info("Auth DB migration v0->v1: created blacklist table")
	}

	hasKeys, err := sqliteObjectExists(db, "table", "api_keys")
	if err != nil {
		return err
	}
	if hasKeys {
		rows, err := db.Query("SELECT id, scopes FROM api_keys")
		if err != nil {
			return fmt.Errorf("query api_keys: %w", err)
		}
		type keyUpdate struct {
			id        int
			newScopes string
		}
		var updates []keyUpdate
		for rows.Next() {
			var id int
			var scopesStr string
			if err := rows.Scan(&id, &scopesStr); err != nil {
				_ = rows.Close()
				return err
			}
			if migrated, changed := rewriteAccessScopes(scopesStr); changed {
				updates = append(updates, keyUpdate{id: id, newScopes: migrated})
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}

		if len(updates) > 0 {
			tx, err := db.Begin()
			if err != nil {
				return err
			}
			for _, u := range updates {
				if _, err := tx.Exec("UPDATE api_keys SET scopes = ? WHERE id = ?", u.newScopes, u.id); err != nil {
					_ = tx.Rollback()
					return fmt.Errorf("update api_key %d: %w", u.id, err)
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			logger.Info("Auth DB migration v0->v1: migrated whitelist scopes to access:read/write", "keys_updated", len(updates))
		}
	}

	return nil
}

func rewriteAccessScopes(scopesStr string) (string, bool) {
	parts := strings.Fields(scopesStr)
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	changed := false

	for _, s := range parts {
		mapped := s
		switch s {
		case "whitelist:read":
			mapped = "access:read"
			changed = true
		case "whitelist:write":
			mapped = "access:write"
			changed = true
		}
		if _, dup := seen[mapped]; dup {
			changed = true
			continue
		}
		seen[mapped] = struct{}{}
		out = append(out, mapped)
	}

	return strings.Join(out, " "), changed
}

// migrateStatsDBV0ToV1 ensures the last_seen and total_hits indexes exist on stats tables.
func migrateStatsDBV0ToV1(db *sql.DB, logger *slog.Logger) error {
	requiredIndexes := []string{
		"idx_stats_ip_last_seen",
		"idx_stats_ip_total_hits",
		"idx_stats_ua_last_seen",
		"idx_stats_ua_total_hits",
	}

	missing := 0
	for _, idx := range requiredIndexes {
		exists, err := sqliteObjectExists(db, "index", idx)
		if err != nil {
			return err
		}
		if !exists {
			missing++
		}
	}

	if missing > 0 {
		if err := setupStatsSchema(db); err != nil {
			return fmt.Errorf("create stats indexes: %w", err)
		}
		logger.Info("Stats DB migration v0->v1: added missing indexes", "indexes_added", missing)
	}

	return nil
}

// migrateMarkovDBV0ToV1 stamps the baseline schema version on an existing markov database.
func migrateMarkovDBV0ToV1(_ *sql.DB, logger *slog.Logger) error {
	logger.Info("Markov DB migration v0->v1: stamped baseline schema version")
	return nil
}
