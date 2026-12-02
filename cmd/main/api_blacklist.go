package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
)

// BlacklistAPI manages the blacklists for IPs and User Agents.
type BlacklistAPI struct {
	db     *sql.DB
	logger *slog.Logger
	cache  *BlacklistCache // A pointer to the in-memory cache
}

// setupBlacklistSchema creates the table for storing blacklisted IPs and User Agents.
func setupBlacklistSchema(db *sql.DB) error {
	const schema = `
	CREATE TABLE IF NOT EXISTS blacklist (
		id INTEGER PRIMARY KEY,
		type TEXT NOT NULL CHECK(type IN ('ip', 'user_agent')),
		value TEXT NOT NULL UNIQUE
	);
	`
	_, err := db.Exec(schema)
	return err
}

type BlacklistCache struct {
	mu                 sync.RWMutex
	ipBlacklist        map[string]struct{}
	userAgentBlacklist map[string]struct{}
}

func NewBlacklistCache() *BlacklistCache {
	return &BlacklistCache{
		ipBlacklist:        make(map[string]struct{}),
		userAgentBlacklist: make(map[string]struct{}),
	}
}

// LoadFromDB reads all blacklist entries from the database into the cache.
func (c *BlacklistCache) LoadFromDB(db *sql.DB) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.ipBlacklist = make(map[string]struct{})
	c.userAgentBlacklist = make(map[string]struct{})

	rows, err := db.Query("SELECT type, value FROM blacklist")
	if err != nil {
		return err
	}
	defer func(rows *sql.Rows) {
		_ = rows.Close()
	}(rows)

	for rows.Next() {
		var listType, value string
		if err = rows.Scan(&listType, &value); err != nil {
			return err
		}
		if listType == "ip" {
			c.ipBlacklist[value] = struct{}{}
		} else if listType == "user_agent" {
			c.userAgentBlacklist[value] = struct{}{}
		}
	}
	return rows.Err()
}

// Add safely adds a single entry to the cache.
func (c *BlacklistCache) Add(listType, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if listType == "ip" {
		c.ipBlacklist[value] = struct{}{}
	} else if listType == "user_agent" {
		c.userAgentBlacklist[value] = struct{}{}
	}
}

// Remove safely removes a single entry from the cache.
func (c *BlacklistCache) Remove(listType, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if listType == "ip" {
		delete(c.ipBlacklist, value)
	} else if listType == "user_agent" {
		delete(c.userAgentBlacklist, value)
	}
}

// IsBlacklisted safely checks if an IP or User Agent is in the cache.
func (c *BlacklistCache) IsBlacklisted(ip, userAgent string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if _, found := c.ipBlacklist[ip]; found {
		return true
	}
	if _, found := c.userAgentBlacklist[userAgent]; found {
		return true
	}
	return false
}

// NewBlacklistAPI creates a new instance of the BlacklistAPI.
func NewBlacklistAPI(db *sql.DB, logger *slog.Logger, cache *BlacklistCache) *BlacklistAPI {
	return &BlacklistAPI{
		db:     db,
		logger: logger,
		cache:  cache,
	}
}

// RegisterRoutes sets up the routing for all /api/blacklist endpoints.
func (a *BlacklistAPI) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/blacklist/ip", a.handleBlacklist("ip"))
	mux.HandleFunc("/api/blacklist/useragent", a.handleBlacklist("user_agent"))
}

// AddEntry persists a value to the blacklist if not already present and updates the in-memory cache.
// Used by automatic threat-stage blacklisting.
func (a *BlacklistAPI) AddEntry(listType, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if _, err := a.db.Exec("INSERT OR IGNORE INTO blacklist (type, value) VALUES (?, ?)", listType, value); err != nil {
		return err
	}
	a.cache.Add(listType, value)
	return nil
}

// handleBlacklist is a generic handler for both IP and User Agent blacklists.
func (a *BlacklistAPI) handleBlacklist(listType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.getList(w, r, listType)
		case http.MethodPost:
			a.addToList(w, r, listType)
		case http.MethodDelete:
			a.removeFromList(w, r, listType)
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			respondWithError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	}
}

// getList retrieves all entries for a given blacklist type.
func (a *BlacklistAPI) getList(w http.ResponseWriter, r *http.Request, listType string) {
	if !hasScope(r, "access:read") {
		respondWithError(w, http.StatusForbidden, "Forbidden: requires 'access:read' scope")
		return
	}

	rows, err := a.db.Query("SELECT value FROM blacklist WHERE type = ?", listType)
	if err != nil {
		a.logger.Error("Failed to query blacklist", "type", listType, "error", err)
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to retrieve blacklist: %v", err))
		return
	}
	defer func(rows *sql.Rows) {
		_ = rows.Close()
	}(rows)

	values := make([]string, 0)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			a.logger.Error("Failed to scan blacklist value", "error", err)
			continue
		}
		values = append(values, value)
	}

	respondWithJSON(w, http.StatusOK, values)
}

// addToList adds a new value to the specified blacklist.
func (a *BlacklistAPI) addToList(w http.ResponseWriter, r *http.Request, listType string) {
	if !hasScope(r, "access:write") {
		respondWithError(w, http.StatusForbidden, "Forbidden: requires 'access:write' scope")
		return
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	value := strings.TrimSpace(payload.Value)
	if value == "" {
		respondWithError(w, http.StatusBadRequest, "Blacklist value cannot be empty")
		return
	}

	_, err := a.db.Exec("INSERT INTO blacklist (type, value) VALUES (?, ?)", listType, value)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			respondWithError(w, http.StatusConflict, "Value already exists in the blacklist")
		} else {
			a.logger.Error("Failed to insert into blacklist", "type", listType, "value", value, "error", err)
			respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to add value to blacklist: %v", err))
		}
		return
	}

	a.cache.Add(listType, value)
	a.logger.Info("Added value to blacklist", "type", listType, "value", value)
	respondWithJSON(w, http.StatusCreated, map[string]string{"message": "Value added to blacklist"})
}

// removeFromList removes a value from the specified blacklist.
func (a *BlacklistAPI) removeFromList(w http.ResponseWriter, r *http.Request, listType string) {
	if !hasScope(r, "access:write") {
		respondWithError(w, http.StatusForbidden, "Forbidden: requires 'access:write' scope")
		return
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	value := strings.TrimSpace(payload.Value)
	if value == "" {
		respondWithError(w, http.StatusBadRequest, "Blacklist value cannot be empty")
		return
	}

	res, err := a.db.Exec("DELETE FROM blacklist WHERE type = ? AND value = ?", listType, value)
	if err != nil {
		a.logger.Error("Failed to delete from blacklist", "type", listType, "value", value, "error", err)
		respondWithError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to remove value from blacklist: %v", err))
		return
	}

	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		respondWithError(w, http.StatusNotFound, "Value not found in the blacklist")
		return
	}

	a.cache.Remove(listType, value)
	a.logger.Info("Removed value from blacklist", "type", listType, "value", value)
	respondWithJSON(w, http.StatusOK, map[string]string{"message": "Value removed from blacklist"})
}
