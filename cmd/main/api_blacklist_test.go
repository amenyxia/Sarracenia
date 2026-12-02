package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func newTestBlacklist(t *testing.T) (*BlacklistAPI, *BlacklistCache) {
	t.Helper()
	db, err := initDB(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("initDB failed: %v", err)
	}
	if err := setupBlacklistSchema(db); err != nil {
		t.Fatalf("setupBlacklistSchema failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cache := NewBlacklistCache()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewBlacklistAPI(db, logger, cache), cache
}

func newAuthedJSONRequest(method, target, scope string, body any) *http.Request {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, target, &buf)
	perms := &Permissions{ScopeSet: map[string]struct{}{scope: {}}}
	return req.WithContext(context.WithValue(req.Context(), contextKeyPermissions, perms))
}

func TestBlacklistCRUDAndCache(t *testing.T) {
	api, cache := newTestBlacklist(t)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	// Add IP
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, newAuthedJSONRequest(http.MethodPost, "/api/blacklist/ip", "access:write", map[string]string{"value": "203.0.113.5"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST ip status = %d, want 201", rec.Code)
	}
	if !cache.IsBlacklisted("203.0.113.5", "") {
		t.Error("expected IP to be present in BlacklistCache")
	}

	// Duplicate IP returns 409
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newAuthedJSONRequest(http.MethodPost, "/api/blacklist/ip", "access:write", map[string]string{"value": "203.0.113.5"}))
	if rec.Code != http.StatusConflict {
		t.Errorf("duplicate POST ip status = %d, want 409", rec.Code)
	}

	// Add UA
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newAuthedJSONRequest(http.MethodPost, "/api/blacklist/useragent", "access:write", map[string]string{"value": "SpamBot/9.0"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST useragent status = %d, want 201", rec.Code)
	}
	if !cache.IsBlacklisted("1.1.1.1", "SpamBot/9.0") {
		t.Error("expected User Agent to be present in BlacklistCache")
	}

	// List IPs
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newAuthedJSONRequest(http.MethodGet, "/api/blacklist/ip", "access:read", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ip status = %d, want 200", rec.Code)
	}
	var ips []string
	if err := json.NewDecoder(rec.Body).Decode(&ips); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.5" {
		t.Errorf("GET ip = %v, want [203.0.113.5]", ips)
	}

	// Reload into a fresh cache from DB
	reloaded := NewBlacklistCache()
	if err := reloaded.LoadFromDB(api.db); err != nil {
		t.Fatalf("LoadFromDB failed: %v", err)
	}
	if !reloaded.IsBlacklisted("203.0.113.5", "") || !reloaded.IsBlacklisted("", "SpamBot/9.0") {
		t.Error("reloaded cache missing persisted entries")
	}

	// Delete IP
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newAuthedJSONRequest(http.MethodDelete, "/api/blacklist/ip", "access:write", map[string]string{"value": "203.0.113.5"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE ip status = %d, want 200", rec.Code)
	}
	if cache.IsBlacklisted("203.0.113.5", "") {
		t.Error("IP should have been removed from BlacklistCache")
	}
}

func TestThreatStagesVariableLength(t *testing.T) {
	cfg := &ThreatConfig{
		FallbackLevel: 0,
		Stages: []StageConfig{
			{Enabled: true, Threshold: 0},
			{Enabled: false, Threshold: 20},
			{Enabled: true, Threshold: 50, AutoBlacklistIP: true},
		},
	}
	tc := NewThreatCalculator(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if got := tc.GetStage(10); got != 0 {
		t.Errorf("GetStage(10) = %d, want 0", got)
	}
	if got := tc.GetStage(30); got != 0 {
		t.Errorf("GetStage(30) = %d, want 0 (stage 1 disabled)", got)
	}
	if got := tc.GetStage(50); got != 2 {
		t.Errorf("GetStage(50) = %d, want 2", got)
	}
	stageCfg, ok := tc.GetStageConfig(2)
	if !ok || !stageCfg.AutoBlacklistIP {
		t.Errorf("GetStageConfig(2) = (%+v, %v), want AutoBlacklistIP=true", stageCfg, ok)
	}
}

func TestTarpitBlacklistAndAutoBlacklist(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	blAPI, blCache := newTestBlacklist(t)
	wlCache := NewWhitelistCache()

	statsDB, statsCache := newTestMetricsCache(t, DefaultServerConfig().StatsConfig)
	statsAPI := &StatsAPI{cache: statsCache, db: statsDB, logger: logger}

	cm := newTestConfigManager(nil)
	cm.config.Server.BlacklistStatusCode = http.StatusForbidden
	cm.config.Threat = &ThreatConfig{
		BaseThreat:    100,
		MaxThreat:     1000,
		FallbackLevel: 0,
		Stages: []StageConfig{
			{Enabled: true, Threshold: 0},
			{Enabled: true, Threshold: 100, AutoBlacklistIP: true},
		},
	}

	s := &Server{
		cm:           cm,
		logger:       logger,
		wlc:          wlCache,
		blc:          blCache,
		blacklistAPI: blAPI,
		statsAPI:     statsAPI,
		tc:           NewThreatCalculator(cm.config.Threat, logger),
	}

	// First hit triggers stage 1 (AutoBlacklistIP=true) and short-circuits with 403.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.77:5555"
	req.Header.Set("User-Agent", "AggressiveBot/1.0")
	rec := httptest.NewRecorder()
	s.handleTarpit(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("auto-blacklisted status = %d, want 403", rec.Code)
	}
	if !blCache.IsBlacklisted("198.51.100.77", "") {
		t.Fatal("expected IP to be added to BlacklistCache")
	}

	// Second hit short-circuits before stats increment (hits remain 1).
	rec = httptest.NewRecorder()
	s.handleTarpit(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("subsequent blacklisted status = %d, want 403", rec.Code)
	}
	if got := statsCache.ipStats["198.51.100.77"].TotalHits; got != 1 {
		t.Errorf("stats hits after blacklist = %d, want 1", got)
	}

	// Whitelist takes precedence over blacklist (returns 404).
	wlCache.Add("ip", "198.51.100.77")
	rec = httptest.NewRecorder()
	s.handleTarpit(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("whitelisted status = %d, want 404", rec.Code)
	}
}
