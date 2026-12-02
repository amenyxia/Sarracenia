package main

import (
	"log/slog"
	"math"
)

// StageConfig defines the parameters for a single Threat stage.
type StageConfig struct {
	Enabled         bool `json:"enabled"`
	Threshold       int  `json:"threshold"`
	AutoBlacklistIP bool `json:"auto_blacklist_ip"`
	AutoBlacklistUA bool `json:"auto_blacklist_ua"`
}

// ThreatConfig holds all parameters for calculating the Threat score.
// This allows an administrator to fine-tune how aggressively the tarpit should
// respond to different patterns of client behavior.
type ThreatConfig struct {
	// BaseThreat is the starting score for any request.
	BaseThreat int `json:"base_threat"`

	// IPHitFactor is the value added to the score for each total hit from a given IP.
	IPHitFactor float64 `json:"ip_hit_factor"`

	// UAHitFactor is the value added to the score for each total hit from a given User Agent.
	UAHitFactor float64 `json:"ua_hit_factor"`

	// IPHitRateFactor determines how much weight is given to the frequency of requests
	// from an IP (hits per minute). A high value strongly penalizes rapid requests.
	IPHitRateFactor float64 `json:"ip_hit_rate_factor"`

	// UAHitRateFactor determines how much weight is given to the frequency of requests
	// from a User Agent. This can help identify distributed botnets using the same UA.
	UAHitRateFactor float64 `json:"ua_hit_rate_factor"`

	// MaxThreat is the absolute ceiling for the Threat score to prevent runaway values.
	MaxThreat int `json:"max_threat"`

	// FallbackLevel is the default Threat stage index to use if an incoming
	// request's score does not meet any enabled stage thresholds.
	FallbackLevel int `json:"fallback_level"`

	// Stages defines the ordered list of Threat stages (stage index 0, 1, 2, ...).
	Stages []StageConfig `json:"stages"`
}

// DefaultThreatConfig returns a new ThreatConfig with the Threat system disabled by default.
func DefaultThreatConfig() *ThreatConfig {
	return &ThreatConfig{
		BaseThreat:      0,
		IPHitFactor:     1.0,
		UAHitFactor:     0.5,
		IPHitRateFactor: 10.0,
		UAHitRateFactor: 5.0,
		MaxThreat:       1000,
		FallbackLevel:   0, // Default to the least aggressive level.
		Stages: []StageConfig{
			// Stage 0 is always enabled with a threshold of 0.
			{Enabled: true, Threshold: 0},
			// Subsequent stages are disabled by default, effectively disabling escalation.
			{Enabled: false, Threshold: 25},
			{Enabled: false, Threshold: 50},
			{Enabled: false, Threshold: 75},
			{Enabled: false, Threshold: 100},
		},
	}
}

// ThreatCalculator is responsible for turning request metrics into a quantifiable
// Threat score and stage.
type ThreatCalculator struct {
	config *ThreatConfig
	logger *slog.Logger
}

// NewThreatCalculator creates a new calculator with the given configuration.
func NewThreatCalculator(config *ThreatConfig, logger *slog.Logger) *ThreatCalculator {
	return &ThreatCalculator{
		config: config,
		logger: logger,
	}
}

// GetThreatLevel calculates a raw threat score based on the provided request metrics
// and the configured weights and factors.
func (c *ThreatCalculator) GetThreatLevel(metrics *RequestMetrics) int {
	score := float64(c.config.BaseThreat)

	score += float64(metrics.IPTotalHits) * c.config.IPHitFactor
	score += float64(metrics.UATotalHits) * c.config.UAHitFactor

	if metrics.IPTotalHits > 1 {
		ipMinutes := math.Max(metrics.TimeSinceIPFirst.Minutes(), 1.0/60.0)
		ipRate := float64(metrics.IPTotalHits) / ipMinutes
		score += ipRate * c.config.IPHitRateFactor
	}

	if metrics.UATotalHits > 1 {
		uaMinutes := math.Max(metrics.TimeSinceUAFirst.Minutes(), 1.0/60.0)
		uaRate := float64(metrics.UATotalHits) / uaMinutes
		score += uaRate * c.config.UAHitRateFactor
	}

	finalScore := int(score)
	if finalScore > c.config.MaxThreat {
		finalScore = c.config.MaxThreat
	} else if finalScore < 0 {
		finalScore = 0
	}

	c.logger.Debug("Calculated threat",
		"ip", metrics.IPAddress,
		"user_agent", metrics.UserAgent,
		"raw_score", score,
		"final_score", finalScore,
	)

	return finalScore
}

// GetStage maps a raw threat level to a discrete stage index (0 .. len(Stages)-1).
// It iterates from the highest configured stage downwards, respecting each stage's Enabled flag.
// If no enabled stage threshold is met, it returns the clamped FallbackLevel.
func (c *ThreatCalculator) GetStage(threatLevel int) int {
	stages := c.config.Stages
	if len(stages) == 0 {
		return max(0, c.config.FallbackLevel)
	}

	for i := len(stages) - 1; i >= 0; i-- {
		if stages[i].Enabled && threatLevel >= stages[i].Threshold {
			return i
		}
	}

	return max(0, min(c.config.FallbackLevel, len(stages)-1))
}

// GetStageConfig returns the StageConfig for a given stage index, if it exists.
func (c *ThreatCalculator) GetStageConfig(stage int) (StageConfig, bool) {
	if stage < 0 || stage >= len(c.config.Stages) {
		return StageConfig{}, false
	}
	return c.config.Stages[stage], true
}
