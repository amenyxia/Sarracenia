package main

import (
	"container/list"
	"database/sql"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const statsSchema = `
CREATE TABLE IF NOT EXISTS stats_ip (
    ip_address    TEXT PRIMARY KEY,
    total_hits    INTEGER NOT NULL DEFAULT 1,
    first_seen    DATETIME NOT NULL,
    last_seen     DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stats_ip_last_seen ON stats_ip (last_seen);
CREATE INDEX IF NOT EXISTS idx_stats_ip_total_hits ON stats_ip (total_hits);
CREATE TABLE IF NOT EXISTS stats_user_agent (
    user_agent    TEXT PRIMARY KEY,
    total_hits    INTEGER NOT NULL DEFAULT 1,
    first_seen    DATETIME NOT NULL,
    last_seen     DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stats_ua_last_seen ON stats_user_agent (last_seen);
CREATE INDEX IF NOT EXISTS idx_stats_ua_total_hits ON stats_user_agent (total_hits);
`

const (
	defaultActiveWindowSec = 600
	defaultStatsLimit      = 100
	maxStatsLimit          = 1000
)

// RequestMetrics is the data structure returned for a single request.
type RequestMetrics struct {
	IPAddress        string        `json:"ip_address"`
	UserAgent        string        `json:"user_agent"`
	IPTotalHits      int           `json:"ip_total_hits"`
	UATotalHits      int           `json:"ua_total_hits"`
	TimeSinceIPFirst time.Duration `json:"time_since_ip_first_seen"`
	TimeSinceUAFirst time.Duration `json:"time_since_ua_first_seen"`
}

// GlobalStatsSummary provides a high-level overview of all collected stats.
type GlobalStatsSummary struct {
	TotalRequests    int64 `json:"total_requests"`
	UniqueIPs        int64 `json:"unique_ips"`
	UniqueUserAgents int64 `json:"unique_user_agents"`
	ActiveIPs        int64 `json:"active_ips"`
	ActiveUserAgents int64 `json:"active_user_agents"`
}

// IPStatEntry represents a single IP statistics record returned by the API.
type IPStatEntry struct {
	IPAddress string    `json:"ip_address"`
	TotalHits int       `json:"total_hits"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// UAStatEntry represents a single user agent statistics record returned by the API.
type UAStatEntry struct {
	UserAgent string    `json:"user_agent"`
	TotalHits int       `json:"total_hits"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// IPStats holds statistics for a single IP address.
type IPStats struct {
	TotalHits int
	FirstSeen time.Time
	LastSeen  time.Time
	lruElem   *list.Element
}

// UAStats holds statistics for a single user agent.
type UAStats struct {
	TotalHits int
	FirstSeen time.Time
	LastSeen  time.Time
	lruElem   *list.Element
}

// MetricsCache holds statistics in-memory for faster access and no db locking.
type MetricsCache struct {
	mu               sync.RWMutex
	ipStats          map[string]*IPStats
	uaStats          map[string]*UAStats
	ipLRU            *list.List // front = most recently seen, back = least recently seen
	uaLRU            *list.List
	dirtyIPs         map[string]struct{}
	dirtyUAs         map[string]struct{}
	db               *sql.DB
	logger           *slog.Logger
	config           *StatsConfig
	syncMutex        sync.Mutex // Separate mutex for sync operations to avoid blocking cache operations
	initialPruneDone bool
	stopChan         chan struct{}
	stopOnce         sync.Once
	wg               sync.WaitGroup
}

// StatsAPI holds the dependencies for the statistics handlers.
type StatsAPI struct {
	cache  *MetricsCache
	db     *sql.DB
	logger *slog.Logger
}

type statsQueryParams struct {
	sortField    string
	sortAsc      bool
	filter       string
	activeWithin time.Duration
	limit        int
	offset       int
}

func setupStatsSchema(db *sql.DB) error {
	_, err := db.Exec(statsSchema)
	return err
}

func NewStatsAPI(db *sql.DB, logger *slog.Logger) *StatsAPI {
	return &StatsAPI{
		db:     db,
		logger: logger,
	}
}

func newMetricsCache(db *sql.DB, logger *slog.Logger, config *StatsConfig) *MetricsCache {
	return &MetricsCache{
		ipStats:  make(map[string]*IPStats),
		uaStats:  make(map[string]*UAStats),
		ipLRU:    list.New(),
		uaLRU:    list.New(),
		dirtyIPs: make(map[string]struct{}),
		dirtyUAs: make(map[string]struct{}),
		db:       db,
		logger:   logger,
		config:   config,
		stopChan: make(chan struct{}),
	}
}

// InitializeCache initializes the in-memory cache, loads existing data from the DB,
// and starts the periodic background sync loop.
func (s *StatsAPI) InitializeCache(config *StatsConfig) error {
	cache := newMetricsCache(s.db, s.logger, config)

	// Load existing data from database
	if err := cache.loadFromDB(); err != nil {
		return fmt.Errorf("failed to load stats from database: %w", err)
	}

	cache.startBackgroundSync()
	s.cache = cache
	return nil
}

// Close halts background syncing and flushes any pending stats to the database.
func (s *StatsAPI) Close() {
	if s.cache != nil {
		s.cache.Stop()
	}
}

func (s *StatsAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/stats/summary", s.handleSummary)
	mux.HandleFunc("/api/stats/top_ips", s.handleTopIPs)
	mux.HandleFunc("/api/stats/top_user_agents", s.handleTopUserAgents)
	mux.HandleFunc("/api/stats/all", s.handleResetAll)
}

// LogAndGetMetrics is the core function called by the tarpit handler.
// It logs the request and returns up-to-date metrics using the in-memory cache.
func (s *StatsAPI) LogAndGetMetrics(r *http.Request, ip string) (*RequestMetrics, error) {
	ua := r.UserAgent()
	now := time.Now()

	metrics := s.cache.GetOrIncrementMetrics(ip, ua, now)
	return metrics, nil
}

// GetOrIncrementMetrics gets the current stats for an IP and UA, and increments their hit counts in memory.
func (c *MetricsCache) GetOrIncrementMetrics(ip, ua string, accessTime time.Time) *RequestMetrics {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Get or create IP stats
	ipStats, exists := c.ipStats[ip]
	if !exists {
		// IP cap reached, so evict the least recently seen IP to make room.
		if c.config.MaxUniqueIPs > 0 && len(c.ipStats) >= c.config.MaxUniqueIPs {
			if oldest := c.ipLRU.Back(); oldest != nil {
				oldestIP := oldest.Value.(string)
				c.ipLRU.Remove(oldest)
				delete(c.ipStats, oldestIP)
				delete(c.dirtyIPs, oldestIP)
			}
		}
		ipStats = &IPStats{
			TotalHits: 1,
			FirstSeen: accessTime,
			LastSeen:  accessTime,
			lruElem:   c.ipLRU.PushFront(ip),
		}
		c.ipStats[ip] = ipStats
	} else {
		// Increment hit count and update last seen
		ipStats.TotalHits++
		ipStats.LastSeen = accessTime
		c.ipLRU.MoveToFront(ipStats.lruElem)
	}
	c.dirtyIPs[ip] = struct{}{}

	// Get or create UA stats
	ua = c.normalizeUA(ua)
	uaStats, exists := c.uaStats[ua]
	if !exists {
		// UA cap reached, so evict the least recently seen UA to make room.
		if c.config.MaxUniqueUserAgents > 0 && len(c.uaStats) >= c.config.MaxUniqueUserAgents {
			if oldest := c.uaLRU.Back(); oldest != nil {
				oldestUA := oldest.Value.(string)
				c.uaLRU.Remove(oldest)
				delete(c.uaStats, oldestUA)
				delete(c.dirtyUAs, oldestUA)
			}
		}
		uaStats = &UAStats{
			TotalHits: 1,
			FirstSeen: accessTime,
			LastSeen:  accessTime,
			lruElem:   c.uaLRU.PushFront(ua),
		}
		c.uaStats[ua] = uaStats
	} else {
		// Increment hit count and update last seen
		uaStats.TotalHits++
		uaStats.LastSeen = accessTime
		c.uaLRU.MoveToFront(uaStats.lruElem)
	}
	c.dirtyUAs[ua] = struct{}{}

	return &RequestMetrics{
		IPAddress:        ip,
		UserAgent:        ua,
		IPTotalHits:      ipStats.TotalHits,
		UATotalHits:      uaStats.TotalHits,
		TimeSinceIPFirst: accessTime.Sub(ipStats.FirstSeen),
		TimeSinceUAFirst: accessTime.Sub(uaStats.FirstSeen),
	}
}

// loadFromDB loads existing stats from the database into memory in LRU order.
func (c *MetricsCache) loadFromDB() error {
	// Load IP stats ordered most-recent first so PushBack builds LRU order.
	rows, err := c.db.Query("SELECT ip_address, total_hits, first_seen, last_seen FROM stats_ip ORDER BY last_seen DESC")
	if err != nil {
		return fmt.Errorf("failed to query IP stats: %w", err)
	}
	defer func(rows *sql.Rows) {
		_ = rows.Close()
	}(rows)

	for rows.Next() {
		if c.config.MaxUniqueIPs > 0 && len(c.ipStats) >= c.config.MaxUniqueIPs {
			break
		}
		var ip string
		var hits int
		var firstSeen, lastSeen time.Time
		if err = rows.Scan(&ip, &hits, &firstSeen, &lastSeen); err != nil {
			return fmt.Errorf("failed to scan IP stats: %w", err)
		}
		c.ipStats[ip] = &IPStats{
			TotalHits: hits,
			FirstSeen: firstSeen,
			LastSeen:  lastSeen,
			lruElem:   c.ipLRU.PushBack(ip),
		}
	}

	// Load User Agent stats ordered most-recent first so PushBack builds LRU order.
	rows, err = c.db.Query("SELECT user_agent, total_hits, first_seen, last_seen FROM stats_user_agent ORDER BY last_seen DESC")
	if err != nil {
		return fmt.Errorf("failed to query User Agent stats: %w", err)
	}
	defer func(rows *sql.Rows) {
		_ = rows.Close()
	}(rows)

	for rows.Next() {
		if c.config.MaxUniqueUserAgents > 0 && len(c.uaStats) >= c.config.MaxUniqueUserAgents {
			break
		}
		var ua string
		var hits int
		var firstSeen, lastSeen time.Time
		if err = rows.Scan(&ua, &hits, &firstSeen, &lastSeen); err != nil {
			return fmt.Errorf("failed to scan User Agent stats: %w", err)
		}
		c.uaStats[ua] = &UAStats{
			TotalHits: hits,
			FirstSeen: firstSeen,
			LastSeen:  lastSeen,
			lruElem:   c.uaLRU.PushBack(ua),
		}
	}

	return nil
}

// startBackgroundSync runs periodic database flushes on a single background goroutine.
func (c *MetricsCache) startBackgroundSync() {
	if c.config.SyncIntervalSec <= 0 {
		return
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(time.Duration(c.config.SyncIntervalSec) * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				c.syncDB()
			case <-c.stopChan:
				return
			}
		}
	}()
}

// Stop stops the background sync ticker and performs a final flush to the database.
func (c *MetricsCache) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopChan)
		c.wg.Wait()
		c.syncDB()
	})
}

// syncDB flushes modified statistics to the database, enforces cardinality caps, and cleans up old entries.
func (c *MetricsCache) syncDB() {
	c.syncMutex.Lock()
	defer c.syncMutex.Unlock()

	c.mu.Lock()
	// Snapshot only entries modified since the last sync to avoid rewriting the entire table.
	ipCopy := make(map[string]IPStats, len(c.dirtyIPs))
	for ip := range c.dirtyIPs {
		if stats, ok := c.ipStats[ip]; ok {
			ipCopy[ip] = IPStats{
				TotalHits: stats.TotalHits,
				FirstSeen: stats.FirstSeen,
				LastSeen:  stats.LastSeen,
			}
		}
	}
	uaCopy := make(map[string]UAStats, len(c.dirtyUAs))
	for ua := range c.dirtyUAs {
		if stats, ok := c.uaStats[ua]; ok {
			uaCopy[ua] = UAStats{
				TotalHits: stats.TotalHits,
				FirstSeen: stats.FirstSeen,
				LastSeen:  stats.LastSeen,
			}
		}
	}
	clear(c.dirtyIPs)
	clear(c.dirtyUAs)
	c.mu.Unlock()

	restoreDirty := func() {
		c.mu.Lock()
		for ip := range ipCopy {
			if _, ok := c.ipStats[ip]; ok {
				c.dirtyIPs[ip] = struct{}{}
			}
		}
		for ua := range uaCopy {
			if _, ok := c.uaStats[ua]; ok {
				c.dirtyUAs[ua] = struct{}{}
			}
		}
		c.mu.Unlock()
	}

	needIPPrune := c.config.MaxUniqueIPs > 0 && (len(ipCopy) > 0 || !c.initialPruneDone)
	needUAPrune := c.config.MaxUniqueUserAgents > 0 && (len(uaCopy) > 0 || !c.initialPruneDone)

	if len(ipCopy) > 0 || len(uaCopy) > 0 || needIPPrune || needUAPrune {
		tx, err := c.db.Begin()
		if err != nil {
			c.logger.Error("Failed to begin sync transaction", "error", err)
			restoreDirty()
			return
		}
		defer func() {
			_ = tx.Rollback()
		}()

		// Batch upsert dirty IP stats
		if len(ipCopy) > 0 {
			stmt, err := tx.Prepare(`
				INSERT INTO stats_ip (ip_address, total_hits, first_seen, last_seen) VALUES (?, ?, ?, ?)
				ON CONFLICT(ip_address) DO UPDATE SET total_hits = ?, last_seen = ?
			`)
			if err != nil {
				c.logger.Error("Failed to prepare IP stats upsert", "error", err)
				restoreDirty()
				return
			}
			for ip, stats := range ipCopy {
				if _, err = stmt.Exec(ip, stats.TotalHits, stats.FirstSeen, stats.LastSeen, stats.TotalHits, stats.LastSeen); err != nil {
					c.logger.Error("Failed to sync IP stats to DB", "ip", ip, "error", err)
				}
			}
			_ = stmt.Close()
		}

		// Batch upsert dirty User Agent stats
		if len(uaCopy) > 0 {
			stmt, err := tx.Prepare(`
				INSERT INTO stats_user_agent (user_agent, total_hits, first_seen, last_seen) VALUES (?, ?, ?, ?)
				ON CONFLICT(user_agent) DO UPDATE SET total_hits = ?, last_seen = ?
			`)
			if err != nil {
				c.logger.Error("Failed to prepare User Agent stats upsert", "error", err)
				restoreDirty()
				return
			}
			for ua, stats := range uaCopy {
				if _, err = stmt.Exec(ua, stats.TotalHits, stats.FirstSeen, stats.LastSeen, stats.TotalHits, stats.LastSeen); err != nil {
					c.logger.Error("Failed to sync User Agent stats to DB", "user_agent", ua, "error", err)
				}
			}
			_ = stmt.Close()
		}

		// Keep the IP table at the configured cardinality cap (LRU by last_seen).
		if needIPPrune {
			_, err = tx.Exec(`
				DELETE FROM stats_ip
				WHERE rowid NOT IN (SELECT rowid FROM stats_ip ORDER BY last_seen DESC LIMIT ?)
			`, c.config.MaxUniqueIPs)
			if err != nil {
				c.logger.Error("Failed to prune IP stats", "error", err)
			}
		}

		// Keep the user agent table at the configured cardinality cap (LRU by last_seen).
		if needUAPrune {
			_, err = tx.Exec(`
				DELETE FROM stats_user_agent
				WHERE rowid NOT IN (SELECT rowid FROM stats_user_agent ORDER BY last_seen DESC LIMIT ?)
			`, c.config.MaxUniqueUserAgents)
			if err != nil {
				c.logger.Error("Failed to prune user agent stats", "error", err)
			}
		}

		if err = tx.Commit(); err != nil {
			c.logger.Error("Failed to commit sync transaction", "error", err)
			restoreDirty()
			return
		}

		c.initialPruneDone = true
		c.logger.Debug("Stats sync completed", "entries_synced", len(ipCopy)+len(uaCopy))
	}

	// Also run cleanup after successful sync
	c.cleanupOldEntries()
}

// cleanupOldEntries removes entries that meet the forget criteria from both memory and DB.
func (c *MetricsCache) cleanupOldEntries() {
	// If the threshold is 0 or less, cleanup is disabled.
	if c.config.ForgetThreshold <= 0 {
		return
	}

	now := time.Now()
	maxAge := time.Duration(c.config.ForgetDelayHours) * time.Hour

	var expiredIPs []string
	var expiredUAs []string

	c.mu.Lock()
	for ip, stats := range c.ipStats {
		if stats.TotalHits < c.config.ForgetThreshold && now.Sub(stats.LastSeen) > maxAge {
			c.ipLRU.Remove(stats.lruElem)
			delete(c.ipStats, ip)
			delete(c.dirtyIPs, ip)
			expiredIPs = append(expiredIPs, ip)
		}
	}

	for ua, stats := range c.uaStats {
		if stats.TotalHits < c.config.ForgetThreshold && now.Sub(stats.LastSeen) > maxAge {
			c.uaLRU.Remove(stats.lruElem)
			delete(c.uaStats, ua)
			delete(c.dirtyUAs, ua)
			expiredUAs = append(expiredUAs, ua)
		}
	}
	c.mu.Unlock()

	if len(expiredIPs) == 0 && len(expiredUAs) == 0 {
		return
	}

	tx, err := c.db.Begin()
	if err != nil {
		c.logger.Error("Failed to begin cleanup transaction", "error", err)
		return
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if len(expiredIPs) > 0 {
		stmt, err := tx.Prepare("DELETE FROM stats_ip WHERE ip_address = ?")
		if err != nil {
			c.logger.Error("Failed to prepare IP cleanup delete", "error", err)
			return
		}
		for _, ip := range expiredIPs {
			if _, err = stmt.Exec(ip); err != nil {
				c.logger.Error("Failed to delete old IP entry from DB", "ip", ip, "error", err)
			}
		}
		_ = stmt.Close()
	}

	if len(expiredUAs) > 0 {
		stmt, err := tx.Prepare("DELETE FROM stats_user_agent WHERE user_agent = ?")
		if err != nil {
			c.logger.Error("Failed to prepare User Agent cleanup delete", "error", err)
			return
		}
		for _, ua := range expiredUAs {
			if _, err = stmt.Exec(ua); err != nil {
				c.logger.Error("Failed to delete old User Agent entry from DB", "user_agent", ua, "error", err)
			}
		}
		_ = stmt.Close()
	}

	if err = tx.Commit(); err != nil {
		c.logger.Error("Failed to commit cleanup transaction", "error", err)
	}
}

func (s *StatsAPI) handleSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respondWithError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !hasScope(r, "stats:read") {
		respondWithError(w, http.StatusForbidden, "Forbidden")
		return
	}

	activeWindow := time.Duration(defaultActiveWindowSec) * time.Second
	if raw := r.URL.Query().Get("active_within"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			activeWindow = time.Duration(sec) * time.Second
		}
	}
	cutoff := time.Now().Add(-activeWindow)

	// Use the cache if available, otherwise fall back to database
	if s.cache != nil {
		s.cache.mu.RLock()
		var totalRequests, activeIPs, activeUAs int64
		for _, stats := range s.cache.ipStats {
			totalRequests += int64(stats.TotalHits)
			if !stats.LastSeen.Before(cutoff) {
				activeIPs++
			}
		}
		for _, stats := range s.cache.uaStats {
			if !stats.LastSeen.Before(cutoff) {
				activeUAs++
			}
		}
		uniqueIPs := int64(len(s.cache.ipStats))
		uniqueUserAgents := int64(len(s.cache.uaStats))
		s.cache.mu.RUnlock()

		summary := GlobalStatsSummary{
			TotalRequests:    totalRequests,
			UniqueIPs:        uniqueIPs,
			UniqueUserAgents: uniqueUserAgents,
			ActiveIPs:        activeIPs,
			ActiveUserAgents: activeUAs,
		}
		respondWithJSON(w, http.StatusOK, summary)
	} else {
		// Fallback to database query if cache is not available
		var summary GlobalStatsSummary
		_ = s.db.QueryRowContext(r.Context(), "SELECT COALESCE(SUM(total_hits), 0) FROM stats_ip").Scan(&summary.TotalRequests)
		_ = s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_ip").Scan(&summary.UniqueIPs)
		_ = s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_user_agent").Scan(&summary.UniqueUserAgents)
		_ = s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_ip WHERE last_seen >= ?", cutoff).Scan(&summary.ActiveIPs)
		_ = s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_user_agent WHERE last_seen >= ?", cutoff).Scan(&summary.ActiveUserAgents)
		respondWithJSON(w, http.StatusOK, summary)
	}
}

func (s *StatsAPI) handleTopIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respondWithError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !hasScope(r, "stats:read") {
		respondWithError(w, http.StatusForbidden, "Forbidden")
		return
	}

	params := parseStatsQuery(r, "ip_address")
	var cutoff time.Time
	if params.activeWithin > 0 {
		cutoff = time.Now().Add(-params.activeWithin)
	}

	// Use the cache if available, otherwise fall back to database
	if s.cache != nil {
		filterLower := strings.ToLower(params.filter)

		s.cache.mu.RLock()
		results := make([]IPStatEntry, 0, len(s.cache.ipStats))
		for ip, stats := range s.cache.ipStats {
			if filterLower != "" && !strings.Contains(strings.ToLower(ip), filterLower) {
				continue
			}
			if !cutoff.IsZero() && stats.LastSeen.Before(cutoff) {
				continue
			}
			results = append(results, IPStatEntry{
				IPAddress: ip,
				TotalHits: stats.TotalHits,
				FirstSeen: stats.FirstSeen,
				LastSeen:  stats.LastSeen,
			})
		}
		s.cache.mu.RUnlock()

		sort.Slice(results, func(i, j int) bool {
			return compareStatsEntries(
				params.sortField, params.sortAsc,
				results[i].IPAddress, results[i].TotalHits, results[i].FirstSeen, results[i].LastSeen,
				results[j].IPAddress, results[j].TotalHits, results[j].FirstSeen, results[j].LastSeen,
			)
		})

		totalCount := len(results)
		results = paginateSlice(results, params.offset, params.limit)

		w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
		respondWithJSON(w, http.StatusOK, results)
	} else {
		whereClause, args := buildStatsWhereClause("ip_address", params.filter, cutoff)

		var totalCount int
		if err := s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_ip"+whereClause, args...).Scan(&totalCount); err != nil {
			s.logger.Error("Failed to count top IPs", "error", err)
			respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
			return
		}

		if params.sortField == "hit_rate" {
			rows, err := s.db.QueryContext(r.Context(),
				"SELECT ip_address, total_hits, first_seen, last_seen FROM stats_ip"+whereClause,
				args...,
			)
			if err != nil {
				s.logger.Error("Failed to query top IPs", "error", err)
				respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
				return
			}
			defer func(rows *sql.Rows) {
				_ = rows.Close()
			}(rows)

			results := make([]IPStatEntry, 0)
			for rows.Next() {
				var entry IPStatEntry
				if err = rows.Scan(&entry.IPAddress, &entry.TotalHits, &entry.FirstSeen, &entry.LastSeen); err != nil {
					s.logger.Error("Failed to scan top IPs", "error", err)
					continue
				}
				results = append(results, entry)
			}

			sort.Slice(results, func(i, j int) bool {
				return compareStatsEntries(
					params.sortField, params.sortAsc,
					results[i].IPAddress, results[i].TotalHits, results[i].FirstSeen, results[i].LastSeen,
					results[j].IPAddress, results[j].TotalHits, results[j].FirstSeen, results[j].LastSeen,
				)
			})
			results = paginateSlice(results, params.offset, params.limit)
			w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
			respondWithJSON(w, http.StatusOK, results)
			return
		}

		orderClause := buildStatsOrderClause(params.sortField, params.sortAsc, "ip_address")
		queryArgs := append(append([]any{}, args...), params.limit, params.offset)
		rows, err := s.db.QueryContext(r.Context(),
			"SELECT ip_address, total_hits, first_seen, last_seen FROM stats_ip"+whereClause+orderClause+" LIMIT ? OFFSET ?",
			queryArgs...,
		)
		if err != nil {
			s.logger.Error("Failed to query top IPs", "error", err)
			respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
			return
		}
		defer func(rows *sql.Rows) {
			_ = rows.Close()
		}(rows)

		results := make([]IPStatEntry, 0)
		for rows.Next() {
			var entry IPStatEntry
			if err = rows.Scan(&entry.IPAddress, &entry.TotalHits, &entry.FirstSeen, &entry.LastSeen); err != nil {
				s.logger.Error("Failed to scan top IPs", "error", err)
				continue
			}
			results = append(results, entry)
		}

		w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
		respondWithJSON(w, http.StatusOK, results)
	}
}

func (s *StatsAPI) handleTopUserAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respondWithError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !hasScope(r, "stats:read") {
		respondWithError(w, http.StatusForbidden, "Forbidden")
		return
	}

	params := parseStatsQuery(r, "user_agent")
	var cutoff time.Time
	if params.activeWithin > 0 {
		cutoff = time.Now().Add(-params.activeWithin)
	}

	// Use the cache if available, otherwise fall back to database
	if s.cache != nil {
		filterLower := strings.ToLower(params.filter)

		s.cache.mu.RLock()
		results := make([]UAStatEntry, 0, len(s.cache.uaStats))
		for ua, stats := range s.cache.uaStats {
			if filterLower != "" && !strings.Contains(strings.ToLower(ua), filterLower) {
				continue
			}
			if !cutoff.IsZero() && stats.LastSeen.Before(cutoff) {
				continue
			}
			results = append(results, UAStatEntry{
				UserAgent: ua,
				TotalHits: stats.TotalHits,
				FirstSeen: stats.FirstSeen,
				LastSeen:  stats.LastSeen,
			})
		}
		s.cache.mu.RUnlock()

		sort.Slice(results, func(i, j int) bool {
			return compareStatsEntries(
				params.sortField, params.sortAsc,
				results[i].UserAgent, results[i].TotalHits, results[i].FirstSeen, results[i].LastSeen,
				results[j].UserAgent, results[j].TotalHits, results[j].FirstSeen, results[j].LastSeen,
			)
		})

		totalCount := len(results)
		results = paginateSlice(results, params.offset, params.limit)

		w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
		respondWithJSON(w, http.StatusOK, results)
	} else {
		whereClause, args := buildStatsWhereClause("user_agent", params.filter, cutoff)

		var totalCount int
		if err := s.db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM stats_user_agent"+whereClause, args...).Scan(&totalCount); err != nil {
			s.logger.Error("Failed to count top UAs", "error", err)
			respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
			return
		}

		if params.sortField == "hit_rate" {
			rows, err := s.db.QueryContext(r.Context(),
				"SELECT user_agent, total_hits, first_seen, last_seen FROM stats_user_agent"+whereClause,
				args...,
			)
			if err != nil {
				s.logger.Error("Failed to query top UAs", "error", err)
				respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
				return
			}
			defer func(rows *sql.Rows) {
				_ = rows.Close()
			}(rows)

			results := make([]UAStatEntry, 0)
			for rows.Next() {
				var entry UAStatEntry
				if err = rows.Scan(&entry.UserAgent, &entry.TotalHits, &entry.FirstSeen, &entry.LastSeen); err != nil {
					s.logger.Error("Failed to scan top UAs", "error", err)
					continue
				}
				results = append(results, entry)
			}

			sort.Slice(results, func(i, j int) bool {
				return compareStatsEntries(
					params.sortField, params.sortAsc,
					results[i].UserAgent, results[i].TotalHits, results[i].FirstSeen, results[i].LastSeen,
					results[j].UserAgent, results[j].TotalHits, results[j].FirstSeen, results[j].LastSeen,
				)
			})
			results = paginateSlice(results, params.offset, params.limit)
			w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
			respondWithJSON(w, http.StatusOK, results)
			return
		}

		orderClause := buildStatsOrderClause(params.sortField, params.sortAsc, "user_agent")
		queryArgs := append(append([]any{}, args...), params.limit, params.offset)
		rows, err := s.db.QueryContext(r.Context(),
			"SELECT user_agent, total_hits, first_seen, last_seen FROM stats_user_agent"+whereClause+orderClause+" LIMIT ? OFFSET ?",
			queryArgs...,
		)
		if err != nil {
			s.logger.Error("Failed to query top UAs", "error", err)
			respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Database error: %v", err))
			return
		}
		defer func(rows *sql.Rows) {
			_ = rows.Close()
		}(rows)

		results := make([]UAStatEntry, 0)
		for rows.Next() {
			var entry UAStatEntry
			if err = rows.Scan(&entry.UserAgent, &entry.TotalHits, &entry.FirstSeen, &entry.LastSeen); err != nil {
				s.logger.Error("Failed to scan top UAs", "error", err)
				continue
			}
			results = append(results, entry)
		}

		w.Header().Set("X-Total-Count", strconv.Itoa(totalCount))
		respondWithJSON(w, http.StatusOK, results)
	}
}

// handleResetAll clears all statistics from the database and cache.
func (s *StatsAPI) handleResetAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		respondWithError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !hasScope(r, "server:control") {
		respondWithError(w, http.StatusForbidden, "Forbidden: requires 'server:control' scope")
		return
	}

	// Prevent a background sync from running concurrently with the reset.
	if s.cache != nil {
		s.cache.syncMutex.Lock()
		defer s.cache.syncMutex.Unlock()
	}

	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		s.logger.Error("Failed to begin transaction for stats reset", "error", err)
		respondWithError(w, http.StatusInternalServerError, "Could not start database transaction")
		return
	}
	defer func(tx *sql.Tx) {
		_ = tx.Rollback()
	}(tx)

	if _, err = tx.ExecContext(r.Context(), "DELETE FROM stats_ip"); err != nil {
		s.logger.Error("Failed to delete from stats_ip", "error", err)
		respondWithError(w, http.StatusInternalServerError, "Failed to reset IP statistics")
		return
	}
	if _, err = tx.ExecContext(r.Context(), "DELETE FROM stats_user_agent"); err != nil {
		s.logger.Error("Failed to delete from stats_user_agent", "error", err)
		respondWithError(w, http.StatusInternalServerError, "Failed to reset User Agent statistics")
		return
	}

	if err = tx.Commit(); err != nil {
		s.logger.Error("Failed to commit transaction for stats reset", "error", err)
		respondWithError(w, http.StatusInternalServerError, "Failed to commit changes to database")
		return
	}

	// Clear the in-memory cache as well
	if s.cache != nil {
		s.cache.mu.Lock()
		s.cache.ipStats = make(map[string]*IPStats)
		s.cache.uaStats = make(map[string]*UAStats)
		s.cache.ipLRU = list.New()
		s.cache.uaLRU = list.New()
		s.cache.dirtyIPs = make(map[string]struct{})
		s.cache.dirtyUAs = make(map[string]struct{})
		s.cache.mu.Unlock()
	}

	s.logger.Warn("All statistics have been reset via API.")
	w.WriteHeader(http.StatusNoContent)
}

// normalizeUA truncates a user agent string to the configured max length in bytes.
func (c *MetricsCache) normalizeUA(ua string) string {
	if c.config.MaxUserAgentBytes > 0 && len(ua) > c.config.MaxUserAgentBytes {
		return ua[:c.config.MaxUserAgentBytes]
	}
	return ua
}

func parseStatsQuery(r *http.Request, keyField string) statsQueryParams {
	q := r.URL.Query()

	params := statsQueryParams{
		sortField: "total_hits",
		sortAsc:   strings.EqualFold(q.Get("dir"), "asc"),
		filter:    strings.TrimSpace(q.Get("q")),
		limit:     defaultStatsLimit,
		offset:    0,
	}

	switch q.Get("sort") {
	case "total_hits", "last_seen", "first_seen", "hit_rate", keyField:
		params.sortField = q.Get("sort")
	}

	if raw := q.Get("active_within"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			params.activeWithin = time.Duration(sec) * time.Second
		}
	}

	if raw := q.Get("limit"); raw != "" {
		if limit, err := strconv.Atoi(raw); err == nil {
			if limit < 1 {
				limit = 1
			} else if limit > maxStatsLimit {
				limit = maxStatsLimit
			}
			params.limit = limit
		}
	}

	if raw := q.Get("offset"); raw != "" {
		if offset, err := strconv.Atoi(raw); err == nil && offset > 0 {
			params.offset = offset
		}
	}

	return params
}

func calculateHitRate(totalHits int, firstSeen, lastSeen time.Time) float64 {
	if totalHits <= 1 {
		return 0
	}
	duration := lastSeen.Sub(firstSeen)
	if duration < time.Second {
		return math.Inf(1)
	}
	return float64(totalHits-1) / duration.Minutes()
}

func compareStatsEntries(
	sortField string, sortAsc bool,
	keyA string, hitsA int, firstA, lastA time.Time,
	keyB string, hitsB int, firstB, lastB time.Time,
) bool {
	var cmp int
	switch sortField {
	case "last_seen":
		cmp = lastA.Compare(lastB)
	case "first_seen":
		cmp = firstA.Compare(firstB)
	case "hit_rate":
		rateA := calculateHitRate(hitsA, firstA, lastA)
		rateB := calculateHitRate(hitsB, firstB, lastB)
		if rateA < rateB {
			cmp = -1
		} else if rateA > rateB {
			cmp = 1
		}
	case "ip_address", "user_agent":
		cmp = strings.Compare(keyA, keyB)
	default:
		if hitsA < hitsB {
			cmp = -1
		} else if hitsA > hitsB {
			cmp = 1
		}
	}

	if cmp != 0 {
		if sortAsc {
			return cmp < 0
		}
		return cmp > 0
	}

	// Deterministic tie-breakers: most recently seen, highest hits, then key.
	if c := lastA.Compare(lastB); c != 0 {
		return c > 0
	}
	if hitsA != hitsB {
		return hitsA > hitsB
	}
	return keyA < keyB
}

func paginateSlice[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return make([]T, 0)
	}
	end := min(offset+limit, len(items))
	return items[offset:end]
}

func buildStatsWhereClause(keyCol, filter string, cutoff time.Time) (string, []any) {
	var conditions []string
	var args []any

	if filter != "" {
		conditions = append(conditions, fmt.Sprintf("INSTR(LOWER(%s), ?) > 0", keyCol))
		args = append(args, strings.ToLower(filter))
	}
	if !cutoff.IsZero() {
		conditions = append(conditions, "last_seen >= ?")
		args = append(args, cutoff)
	}
	if len(conditions) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func buildStatsOrderClause(sortField string, sortAsc bool, keyCol string) string {
	dir := "DESC"
	if sortAsc {
		dir = "ASC"
	}

	var expr string
	switch sortField {
	case "last_seen":
		expr = "last_seen"
	case "first_seen":
		expr = "first_seen"
	case keyCol:
		expr = keyCol
	default:
		expr = "total_hits"
	}

	return fmt.Sprintf(" ORDER BY %s %s, last_seen DESC, total_hits DESC, %s ASC", expr, dir, keyCol)
}
