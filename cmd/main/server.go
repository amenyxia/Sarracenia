package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"html/template"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/amenyxia/Sarracenia/pkg/markov"
	"github.com/amenyxia/Sarracenia/pkg/templating"
)

type TemplateInput struct {
	ThreatLevel int
	ThreatStage int
}

type Server struct {
	cm                *ConfigManager
	markovDB          *sql.DB
	authDB            *sql.DB
	statsDB           *sql.DB
	logger            *slog.Logger
	mg                *markov.Generator
	tm                *templating.TemplateManager
	tc                *ThreatCalculator
	wlc               *WhitelistCache
	blc               *BlacklistCache
	authAPI           *AuthAPI
	templateAPI       *TemplateAPI
	markovAPI         *MarkovAPI
	statsAPI          *StatsAPI
	serverAPI         *ServerAPI
	whitelistAPI      *WhitelistAPI
	blacklistAPI      *BlacklistAPI
	tarpitMux         *http.ServeMux
	apiMux            *http.ServeMux
	dashboardTemplate *template.Template
}

func NewServer(cm *ConfigManager, logger *slog.Logger, markovDB *sql.DB, authDB *sql.DB, statsDB *sql.DB, actionChan chan string) (*Server, error) {

	config := cm.Get()

	// markov initialization
	mg, err := markov.NewGenerator(markovDB, markov.NewDefaultTokenizer())
	if err != nil {
		return nil, fmt.Errorf("error creating markov generator: %v", err)
	}

	tc := NewThreatCalculator(config.Threat, logger)

	tm, err := templating.NewTemplateManager(logger, mg, config.Templates, "./data")
	if err != nil {
		return nil, fmt.Errorf("failed to create template manager: %w", err)
	}

	// Link the template manager to the config manager for updates
	cm.SetTemplateManager(tm)

	wlc := NewWhitelistCache()
	err = wlc.LoadFromDB(authDB)
	if err != nil {
		return nil, fmt.Errorf("failed to load whitelist from db: %w", err)
	}

	blc := NewBlacklistCache()
	err = blc.LoadFromDB(authDB)
	if err != nil {
		return nil, fmt.Errorf("failed to load blacklist from db: %w", err)
	}

	// api initialization
	authAPI := NewAuthAPI(authDB, logger)
	templateAPI := NewTemplateAPI(tm, tc, logger)
	markovAPI := NewMarkovAPI(mg, tm, logger)
	statsAPI := NewStatsAPI(statsDB, logger)
	serverAPI := NewServerAPI(cm, actionChan, tm, logger)
	whitelistAPI := NewWhitelistAPI(authDB, logger, wlc)
	blacklistAPI := NewBlacklistAPI(authDB, logger, blc)

	// initialize the stats cache with configuration
	if err = statsAPI.InitializeCache(config.Server.StatsConfig); err != nil {
		return nil, fmt.Errorf("failed to initialize stats cache: %w", err)
	}

	// create object, register routes to the mux, and return it
	server := &Server{
		cm:           cm,
		markovDB:     markovDB,
		authDB:       authDB,
		statsDB:      statsDB,
		logger:       logger,
		tm:           tm,
		tc:           tc,
		mg:           mg,
		wlc:          wlc,
		blc:          blc,
		authAPI:      authAPI,
		templateAPI:  templateAPI,
		markovAPI:    markovAPI,
		statsAPI:     statsAPI,
		serverAPI:    serverAPI,
		whitelistAPI: whitelistAPI,
		blacklistAPI: blacklistAPI,
		tarpitMux:    http.NewServeMux(),
		apiMux:       http.NewServeMux(),
	}

	apiMux := http.NewServeMux()

	server.authAPI.RegisterRoutes(apiMux)
	server.templateAPI.RegisterRoutes(apiMux)
	server.markovAPI.RegisterRoutes(apiMux)
	server.statsAPI.RegisterRoutes(apiMux)
	server.serverAPI.RegisterRoutes(apiMux)
	server.whitelistAPI.RegisterRoutes(apiMux)
	server.blacklistAPI.RegisterRoutes(apiMux)

	// Make sure api functions must pass through authentication first
	authedAPI := server.authAPI.Authenticate(apiMux)
	// ... except for the health check, which is unauthed so something like docker can use it
	server.apiMux.HandleFunc("/api/health", server.serverAPI.handleHealthCheck)

	server.apiMux.Handle("/api/", authedAPI)

	if err = server.setupDashboard(config.Server.DashboardPath); err != nil {
		return nil, err
	}

	server.tarpitMux.HandleFunc("/favicon.ico", handleFavicon)
	server.tarpitMux.HandleFunc("/", server.handleTarpit)

	return server, nil
}

// setupDashboard mounts the dashboard UI from dashboardPath.
// If index.html is present, the directory is served statically; otherwise it falls back to parsing *.gohtml templates.
func (s *Server) setupDashboard(dashboardPath string) error {
	indexPath := filepath.Join(dashboardPath, "index.html")
	if info, err := os.Stat(indexPath); err == nil && !info.IsDir() {
		s.apiMux.Handle("/", http.FileServer(http.Dir(dashboardPath)))
		return nil
	}

	tmplGlob := filepath.Join(dashboardPath, "*.gohtml")
	matches, _ := filepath.Glob(tmplGlob)
	if len(matches) == 0 {
		tmplGlob = filepath.Join(dashboardPath, "templates", "*.gohtml")
		matches, _ = filepath.Glob(tmplGlob)
	}
	if len(matches) == 0 {
		return fmt.Errorf("failed to find index.html or *.gohtml templates in %s", dashboardPath)
	}

	tmpl, err := template.ParseGlob(tmplGlob)
	if err != nil {
		return fmt.Errorf("failed to parse dashboard template: %w", err)
	}
	s.dashboardTemplate = tmpl

	staticDir := filepath.Join(dashboardPath, "static")
	if info, err := os.Stat(staticDir); err != nil || !info.IsDir() {
		staticDir = dashboardPath
	}
	staticFs := http.FileServer(http.Dir(staticDir))
	s.apiMux.Handle("/static/", http.StripPrefix("/static/", staticFs))
	s.apiMux.HandleFunc("/", s.handleDashboard)
	return nil
}

// handleDashboard is the dedicated handler for rendering the main dashboard page.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	// Simple check to avoid serving the template for non-root paths like /favicon.ico
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if err := s.dashboardTemplate.ExecuteTemplate(w, "index.gohtml", nil); err != nil {
		s.logger.Error("Failed to render dashboard template", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

func (s *Server) handleTarpit(w http.ResponseWriter, r *http.Request) {
	ipAddr := s.getClientIP(r)
	ua := r.UserAgent()
	if s.wlc.IsWhitelisted(ipAddr, ua) {
		s.logger.Debug("Request from whitelisted client, serving 404.", "remote_addr", ipAddr, "user_agent", ua)
		http.NotFound(w, r)
		return
	}

	config := s.cm.Get()
	if s.blc != nil && s.blc.IsBlacklisted(ipAddr, ua) {
		code := config.Server.BlacklistStatusCode
		if code < 100 || code > 599 {
			code = http.StatusNotFound
		}
		s.logger.Warn("Blocked blacklisted client", "remote_addr", ipAddr, "user_agent", ua, "status", code)
		http.Error(w, http.StatusText(code), code)
		return
	}

	metrics, err := s.statsAPI.LogAndGetMetrics(r, ipAddr)
	if err != nil {
		s.logger.Warn("Failed to log and get metrics, proceeding with default threat assessment", "error", err)
		metrics = &RequestMetrics{
			IPAddress: ipAddr,
			UserAgent: ua,
			// Everything else default (0)
		}
	}
	threatLevel := s.tc.GetThreatLevel(metrics)
	threatState := s.tc.GetStage(threatLevel)

	if stageCfg, ok := s.tc.GetStageConfig(threatState); ok && s.blacklistAPI != nil {
		autoBlacklisted := false
		if stageCfg.AutoBlacklistIP && ipAddr != "" {
			if err := s.blacklistAPI.AddEntry("ip", ipAddr); err != nil {
				s.logger.Error("Failed to auto-blacklist IP", "remote_addr", ipAddr, "error", err)
			} else {
				s.logger.Warn("Auto-blacklisted client IP", "remote_addr", ipAddr, "Threat_level", threatLevel, "Threat_state", threatState)
				autoBlacklisted = true
			}
		}
		if stageCfg.AutoBlacklistUA && ua != "" {
			if err := s.blacklistAPI.AddEntry("user_agent", ua); err != nil {
				s.logger.Error("Failed to auto-blacklist User Agent", "remote_addr", ipAddr, "user_agent", ua, "error", err)
			} else {
				s.logger.Warn("Auto-blacklisted client User Agent", "remote_addr", ipAddr, "user_agent", ua, "Threat_level", threatLevel, "Threat_state", threatState)
				autoBlacklisted = true
			}
		}
		if autoBlacklisted {
			code := config.Server.BlacklistStatusCode
			if code < 100 || code > 599 {
				code = http.StatusNotFound
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
	}

	enabledTemplates := config.Server.EnabledTemplates
	tarpitConfig := *config.Server.TarpitConfig

	var templateName string
	if len(enabledTemplates) > 0 {
		templateName = enabledTemplates[rand.Intn(len(enabledTemplates))]
	} else {
		templateName = s.tm.GetRandomTemplate()
	}
	s.logger.Info(
		"Serving tarpit page",
		"template", templateName,
		"remote_addr", ipAddr,
		"Threat_level", threatLevel,
		"Threat_state", threatState)

	var buf bytes.Buffer
	err = s.tm.Execute(&buf, templateName, TemplateInput{ThreatLevel: threatLevel, ThreatStage: threatState})
	if err != nil {
		s.logger.Error("Failed to execute template", "template", templateName, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	s.setTarpitHeaders(w, tarpitConfig.Headers)

	// If drip feeding is disabled in the config, or any of the config is invalid, send the response normally.
	if !tarpitConfig.EnableDripFeed || tarpitConfig.DripFeedChunksMax <= 0 || tarpitConfig.DripFeedDelayMax < 0 || tarpitConfig.DripFeedChunksMax < 0 {
		_, _ = buf.WriteTo(w)
		return
	}

	// Enforce an initial delay before any data is sent.
	if tarpitConfig.InitialDelayMax > 0 {
		time.Sleep(time.Duration(randRangeMinZero(tarpitConfig.InitialDelayMin, tarpitConfig.InitialDelayMax)) * time.Millisecond)
	}

	// Assert that the ResponseWriter supports flushing.
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.logger.Warn("ResponseWriter does not support flushing, sending response at once.")
		_, _ = buf.WriteTo(w)
		return
	}

	responseBytes := buf.Bytes()
	totalSize := len(responseBytes)
	chunks := randRangeMinZero(tarpitConfig.DripFeedChunksMin, tarpitConfig.DripFeedChunksMax)
	chunkSize := totalSize / chunks

	// Ensure chunk size is at least 1 to avoid an infinite loop on small responses.
	if chunkSize <= 0 {
		chunkSize = 1
	}

	// Loop through the response and write it chunk by chunk.
	for i := 0; i < totalSize; i += chunkSize {
		end := i + chunkSize
		if end > totalSize {
			end = totalSize
		}

		// Write the chunk to the client.
		if _, err = w.Write(responseBytes[i:end]); err != nil {
			s.logger.Error("Failed to write tarpit chunk to client", "error", err, "remote_addr", ipAddr)
			return // Stop if the client closes the connection.
		}

		// Flush the writer to ensure the chunk is sent over the network immediately.
		flusher.Flush()

		// Wait before sending the next chunk, but not after the last one.
		if end < totalSize {
			time.Sleep(time.Duration(randRangeMinZero(tarpitConfig.DripFeedDelayMin, tarpitConfig.DripFeedDelayMax)) * time.Millisecond)
		}
	}
}

// I don't want to write all this out twice, I'm sorry.
func randRangeMinZero(min, max int) int {
	if min < 0 {
		min = 0
	}
	return rand.Intn(max-min) + min
}

func (s *Server) setTarpitHeaders(w http.ResponseWriter, headers map[string]string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
}

func (s *Server) getClientIP(r *http.Request) string {
	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteIP = r.RemoteAddr
	}

	// If the immediate peer is not trusted, ignore headers.
	if !s.cm.IsTrusted(remoteIP) {
		return remoteIP
	}

	// If we are here, we trust the proxy.
	// Cloudflare Header
	if cfIP := r.Header.Get("CF-Connecting-IP"); cfIP != "" {
		return cfIP
	}

	// X-Real-IP
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}

	// X-Forwarded-For
	if forwardedFor := r.Header.Get("X-Forwarded-For"); forwardedFor != "" {
		ips := strings.Split(forwardedFor, ",")
		// Walk backwards to find the first non-trusted IP
		for i := len(ips) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(ips[i])
			if ip == "" {
				continue
			}
			if !s.cm.IsTrusted(ip) {
				return ip
			}
		}
		// If all IPs in the chain are trusted (unlikely but possible), return the first one (original client)
		if len(ips) > 0 {
			return strings.TrimSpace(ips[0])
		}
	}

	return remoteIP
}

// handleFavicon is a small function to make sure that favicon requests aren't tarpitted, and instead return no
// content. This prevents double-counting of requests if a favicon is requested.
func handleFavicon(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}
