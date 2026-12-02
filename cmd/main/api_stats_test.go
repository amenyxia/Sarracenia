package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestMetricsCache opens a fresh stats DB and builds a MetricsCache with the given config.
func newTestMetricsCache(t *testing.T, cfg *StatsConfig) (*sql.DB, *MetricsCache) {
	t.Helper()
	db, err := initDB(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatalf("initDB failed: %v", err)
	}
	if err := setupStatsSchema(db); err != nil {
		t.Fatalf("setupStatsSchema failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cache := newMetricsCache(db, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	return db, cache
}

// newAuthedStatsRequest builds an HTTP request carrying the requested API scope.
func newAuthedStatsRequest(method, target, scope string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	perms := &Permissions{ScopeSet: map[string]struct{}{scope: {}}}
	return req.WithContext(context.WithValue(req.Context(), contextKeyPermissions, perms))
}

// TestUALengthCap verifies that long user agents are truncated to the configured byte cap.
func TestUALengthCap(t *testing.T) {
	cfg := &StatsConfig{MaxUserAgentBytes: 16, MaxUniqueUserAgents: 1000}
	_, cache := newTestMetricsCache(t, cfg)

	now := time.Now()
	longUA := strings.Repeat("a", 32) // 32 bytes, exceeds the 16-byte cap

	metrics := cache.GetOrIncrementMetrics("1.2.3.4", longUA, now)

	if _, ok := cache.uaStats[longUA[:16]]; !ok {
		t.Errorf("truncated UA %q missing from cache", longUA[:16])
	}
	if len(cache.uaStats) != 1 {
		t.Errorf("uaStats count = %d, want 1", len(cache.uaStats))
	}
	if metrics.UATotalHits != 1 {
		t.Errorf("UATotalHits = %d, want 1", metrics.UATotalHits)
	}
}

// TestUACardinalityCap verifies LRU eviction when the unique UA cap is reached.
func TestUACardinalityCap(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueUserAgents: 2, MaxUserAgentBytes: 512}
	_, cache := newTestMetricsCache(t, cfg)

	now := time.Now()
	cache.GetOrIncrementMetrics("1.1.1.1", "ua-one", now)
	cache.GetOrIncrementMetrics("1.1.1.1", "ua-two", now.Add(time.Second))
	metrics := cache.GetOrIncrementMetrics("1.1.1.1", "ua-three", now.Add(2*time.Second))

	if _, ok := cache.uaStats["ua-one"]; ok {
		t.Error("ua-one should have been evicted when the cap was reached")
	}
	if _, ok := cache.uaStats["ua-two"]; !ok {
		t.Error("ua-two missing from cache")
	}
	if _, ok := cache.uaStats["ua-three"]; !ok {
		t.Error("ua-three missing from cache")
	}
	if len(cache.uaStats) != 2 {
		t.Errorf("uaStats count = %d, want 2", len(cache.uaStats))
	}
	if metrics.UATotalHits != 1 {
		t.Errorf("UATotalHits = %d, want 1 (new UAs must still be tracked)", metrics.UATotalHits)
	}
}

// TestIPCardinalityCap verifies O(1) LRU eviction when the unique IP cap is reached.
func TestIPCardinalityCap(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueIPs: 2, MaxUniqueUserAgents: 1000, MaxUserAgentBytes: 512}
	_, cache := newTestMetricsCache(t, cfg)

	now := time.Now()
	cache.GetOrIncrementMetrics("10.0.0.1", "ua", now)
	cache.GetOrIncrementMetrics("10.0.0.2", "ua", now.Add(time.Second))
	// Refresh 10.0.0.1 so 10.0.0.2 becomes the least recently seen.
	cache.GetOrIncrementMetrics("10.0.0.1", "ua", now.Add(2*time.Second))
	metrics := cache.GetOrIncrementMetrics("10.0.0.3", "ua", now.Add(3*time.Second))

	if _, ok := cache.ipStats["10.0.0.2"]; ok {
		t.Error("10.0.0.2 should have been evicted as least recently seen")
	}
	if _, ok := cache.ipStats["10.0.0.1"]; !ok {
		t.Error("10.0.0.1 missing from cache")
	}
	if _, ok := cache.ipStats["10.0.0.3"]; !ok {
		t.Error("10.0.0.3 missing from cache")
	}
	if len(cache.ipStats) != 2 {
		t.Errorf("ipStats count = %d, want 2", len(cache.ipStats))
	}
	if metrics.IPTotalHits != 1 {
		t.Errorf("IPTotalHits = %d, want 1", metrics.IPTotalHits)
	}
}

// TestSyncPrunesToCap verifies the SQL LRU trim keeps only the N most recently seen UAs in the DB.
func TestSyncPrunesToCap(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueUserAgents: 2, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)

	base := time.Now().Add(-time.Hour)
	rows := []struct {
		ua       string
		lastSeen time.Time
	}{
		{"ua-oldest", base},
		{"0123456789abcdef-1", base.Add(time.Minute)},
		{"0123456789abcdef-2", base.Add(2 * time.Minute)},
		{"ua-newer", base.Add(3 * time.Minute)},
		{"ua-newest", base.Add(4 * time.Minute)},
	}
	for _, row := range rows {
		if _, err := db.Exec(
			`INSERT INTO stats_user_agent (user_agent, total_hits, first_seen, last_seen) VALUES (?, 1, ?, ?)`,
			row.ua, row.lastSeen, row.lastSeen); err != nil {
			t.Fatalf("seed row failed: %v", err)
		}
	}

	cache.syncDB()

	var names []string
	rows2, err := db.Query("SELECT user_agent FROM stats_user_agent ORDER BY last_seen")
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	defer func() { _ = rows2.Close() }()
	for rows2.Next() {
		var name string
		if err := rows2.Scan(&name); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		names = append(names, name)
	}
	if len(names) != 2 {
		t.Fatalf("rows remaining = %d, want 2 (the two most recently seen)", len(names))
	}
	want := []string{"ua-newer", "ua-newest"}
	for i, name := range names {
		if name != want[i] {
			t.Errorf("row %d = %q, want %q", i+1, name, want[i])
		}
	}
}

// TestSyncPrunesIPsToCap verifies the SQL LRU trim keeps only the N most recently seen IPs in the DB.
func TestSyncPrunesIPsToCap(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueIPs: 2, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)

	base := time.Now().Add(-time.Hour)
	rows := []struct {
		ip       string
		hits     int
		lastSeen time.Time
	}{
		{"10.0.0.1", 500, base},
		{"10.0.0.2", 400, base.Add(time.Minute)},
		{"10.0.0.3", 5, base.Add(2 * time.Minute)},
		{"10.0.0.4", 1, base.Add(3 * time.Minute)},
	}
	for _, row := range rows {
		if _, err := db.Exec(
			`INSERT INTO stats_ip (ip_address, total_hits, first_seen, last_seen) VALUES (?, ?, ?, ?)`,
			row.ip, row.hits, row.lastSeen, row.lastSeen); err != nil {
			t.Fatalf("seed row failed: %v", err)
		}
	}

	cache.syncDB()

	var ips []string
	res, err := db.Query("SELECT ip_address FROM stats_ip ORDER BY last_seen")
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	defer func() { _ = res.Close() }()
	for res.Next() {
		var ip string
		if err := res.Scan(&ip); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		ips = append(ips, ip)
	}
	want := []string{"10.0.0.3", "10.0.0.4"}
	if len(ips) != len(want) {
		t.Fatalf("rows remaining = %v, want %v", ips, want)
	}
	for i, ip := range ips {
		if ip != want[i] {
			t.Errorf("row %d = %q, want %q", i+1, ip, want[i])
		}
	}
}

// TestSyncDirtyTrackingAndStop verifies dirty entries flush to the DB and Stop flushes pending changes.
func TestSyncDirtyTrackingAndStop(t *testing.T) {
	cfg := &StatsConfig{SyncIntervalSec: 0, MaxUniqueIPs: 100, MaxUniqueUserAgents: 100, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)

	now := time.Now()
	cache.GetOrIncrementMetrics("192.0.2.1", "bot/1.0", now)
	cache.GetOrIncrementMetrics("192.0.2.1", "bot/1.0", now.Add(time.Second))

	cache.Stop()

	if len(cache.dirtyIPs) != 0 || len(cache.dirtyUAs) != 0 {
		t.Errorf("dirty maps not cleared after Stop: ips=%d uas=%d", len(cache.dirtyIPs), len(cache.dirtyUAs))
	}

	var hits int
	if err := db.QueryRow("SELECT total_hits FROM stats_ip WHERE ip_address = ?", "192.0.2.1").Scan(&hits); err != nil {
		t.Fatalf("failed to read synced IP: %v", err)
	}
	if hits != 2 {
		t.Errorf("synced hits = %d, want 2", hits)
	}
}

// TestHandleSummaryActiveCounts verifies summary reports active IPs and user agents within the active window.
func TestHandleSummaryActiveCounts(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueIPs: 1000, MaxUniqueUserAgents: 1000, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)
	api := &StatsAPI{cache: cache, db: db, logger: cache.logger}

	now := time.Now()
	old := now.Add(-2 * time.Hour)
	cache.GetOrIncrementMetrics("10.0.0.1", "old-ua", old)
	cache.GetOrIncrementMetrics("10.0.0.2", "active-ua", now.Add(-2*time.Minute))
	cache.GetOrIncrementMetrics("10.0.0.3", "active-ua", now.Add(-1*time.Minute))
	cache.syncDB()

	// Check cached path
	rec := httptest.NewRecorder()
	api.handleSummary(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/summary", "stats:read"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var summary GlobalStatsSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if summary.UniqueIPs != 3 || summary.ActiveIPs != 2 {
		t.Errorf("summary IPs = (unique:%d, active:%d), want (3, 2)", summary.UniqueIPs, summary.ActiveIPs)
	}
	if summary.UniqueUserAgents != 2 || summary.ActiveUserAgents != 1 {
		t.Errorf("summary UAs = (unique:%d, active:%d), want (2, 1)", summary.UniqueUserAgents, summary.ActiveUserAgents)
	}

	// Check DB fallback path
	apiNoCache := &StatsAPI{db: db, logger: cache.logger}
	rec = httptest.NewRecorder()
	apiNoCache.handleSummary(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/summary?active_within=600", "stats:read"))
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback status = %d, want 200", rec.Code)
	}
	var fallback GlobalStatsSummary
	if err := json.NewDecoder(rec.Body).Decode(&fallback); err != nil {
		t.Fatalf("fallback decode failed: %v", err)
	}
	if fallback.UniqueIPs != 3 || fallback.ActiveIPs != 2 {
		t.Errorf("fallback IPs = (unique:%d, active:%d), want (3, 2)", fallback.UniqueIPs, fallback.ActiveIPs)
	}
	if fallback.UniqueUserAgents != 2 || fallback.ActiveUserAgents != 1 {
		t.Errorf("fallback UAs = (unique:%d, active:%d), want (2, 1)", fallback.UniqueUserAgents, fallback.ActiveUserAgents)
	}
}

// TestHandleTopIPsSortingAndFiltering ensures recently active low-hit IPs are not hidden behind >100 old high-hit IPs.
func TestHandleTopIPsSortingAndFiltering(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueIPs: 1000, MaxUniqueUserAgents: 1000, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)
	api := &StatsAPI{cache: cache, db: db, logger: cache.logger}

	now := time.Now()
	old := now.Add(-60 * 24 * time.Hour)

	// Seed 120 old high-hit IPs (simulating months-old scrapers).
	for i := range 120 {
		ip := fmt.Sprintf("198.51.100.%d", i)
		cache.ipStats[ip] = &IPStats{
			TotalHits: 500 + i,
			FirstSeen: old,
			LastSeen:  old.Add(time.Duration(i) * time.Second),
			lruElem:   cache.ipLRU.PushBack(ip),
		}
		cache.dirtyIPs[ip] = struct{}{}
	}

	// Add 2 newly active IPs with only 1 hit each.
	cache.GetOrIncrementMetrics("203.0.113.1", "recent-bot", now.Add(-30*time.Second))
	cache.GetOrIncrementMetrics("203.0.113.2", "recent-bot", now)
	cache.syncDB()

	check := func(name string, targetAPI *StatsAPI) {
		t.Run(name, func(t *testing.T) {
			// Sorting by last_seen desc must surface the newly active 1-hit IPs first.
			rec := httptest.NewRecorder()
			targetAPI.handleTopIPs(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/top_ips?sort=last_seen&dir=desc&limit=5", "stats:read"))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("X-Total-Count"); got != "122" {
				t.Errorf("X-Total-Count = %q, want %q", got, "122")
			}

			var entries []IPStatEntry
			if err := json.NewDecoder(rec.Body).Decode(&entries); err != nil {
				t.Fatalf("decode failed: %v", err)
			}
			if len(entries) != 5 {
				t.Fatalf("len(entries) = %d, want 5", len(entries))
			}
			if entries[0].IPAddress != "203.0.113.2" || entries[1].IPAddress != "203.0.113.1" {
				t.Errorf("top 2 by last_seen = [%s, %s], want [203.0.113.2, 203.0.113.1]", entries[0].IPAddress, entries[1].IPAddress)
			}

			// Filtering by active_within must return only the 2 active IPs.
			rec = httptest.NewRecorder()
			targetAPI.handleTopIPs(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/top_ips?active_within=600", "stats:read"))
			if got := rec.Header().Get("X-Total-Count"); got != "2" {
				t.Errorf("active X-Total-Count = %q, want %q", got, "2")
			}

			// Substring filter + pagination.
			rec = httptest.NewRecorder()
			targetAPI.handleTopIPs(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/top_ips?q=203.0.113&sort=ip_address&dir=asc&limit=1&offset=1", "stats:read"))
			if got := rec.Header().Get("X-Total-Count"); got != "2" {
				t.Errorf("filtered X-Total-Count = %q, want %q", got, "2")
			}
			entries = nil
			if err := json.NewDecoder(rec.Body).Decode(&entries); err != nil {
				t.Fatalf("decode failed: %v", err)
			}
			if len(entries) != 1 || entries[0].IPAddress != "203.0.113.2" {
				t.Errorf("paginated entries = %+v, want [203.0.113.2]", entries)
			}
		})
	}

	check("cache", api)
	check("db_fallback", &StatsAPI{db: db, logger: cache.logger})
}

// TestHandleTopUserAgentsSortingAndFiltering verifies sorting, filtering, and hit_rate ordering on UAs.
func TestHandleTopUserAgentsSortingAndFiltering(t *testing.T) {
	cfg := &StatsConfig{MaxUniqueIPs: 1000, MaxUniqueUserAgents: 1000, MaxUserAgentBytes: 512}
	db, cache := newTestMetricsCache(t, cfg)
	api := &StatsAPI{cache: cache, db: db, logger: cache.logger}

	now := time.Now()
	// slow-bot: 11 hits over 10 minutes -> 1 hit/min
	cache.uaStats["slow-bot"] = &UAStats{
		TotalHits: 11,
		FirstSeen: now.Add(-10 * time.Minute),
		LastSeen:  now,
		lruElem:   cache.uaLRU.PushFront("slow-bot"),
	}
	cache.dirtyUAs["slow-bot"] = struct{}{}
	// fast-bot: 11 hits over 1 minute -> 10 hits/min
	cache.uaStats["fast-bot"] = &UAStats{
		TotalHits: 11,
		FirstSeen: now.Add(-1 * time.Minute),
		LastSeen:  now,
		lruElem:   cache.uaLRU.PushFront("fast-bot"),
	}
	cache.dirtyUAs["fast-bot"] = struct{}{}
	cache.syncDB()

	for _, tc := range []struct {
		name string
		api  *StatsAPI
	}{
		{"cache", api},
		{"db_fallback", &StatsAPI{db: db, logger: cache.logger}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.api.handleTopUserAgents(rec, newAuthedStatsRequest(http.MethodGet, "/api/stats/top_user_agents?sort=hit_rate&dir=desc", "stats:read"))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var entries []UAStatEntry
			if err := json.NewDecoder(rec.Body).Decode(&entries); err != nil {
				t.Fatalf("decode failed: %v", err)
			}
			if len(entries) != 2 || entries[0].UserAgent != "fast-bot" {
				t.Errorf("hit_rate order = %+v, want fast-bot first", entries)
			}
		})
	}
}
