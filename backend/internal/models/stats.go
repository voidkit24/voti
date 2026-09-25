package models

import "time"

// FeedHealth is the sync state of a single feed.
type FeedHealth string

const (
	// FeedHealthy means the last sync fetched and indexed live data.
	FeedHealthy FeedHealth = "healthy"
	// FeedDegraded means the last sync failed; stale or embedded data is served.
	FeedDegraded FeedHealth = "degraded"
	// FeedPending means the first sync has not finished yet.
	FeedPending FeedHealth = "pending"
	// FeedOffline means the engine runs in offline mode on embedded data.
	FeedOffline FeedHealth = "offline"
)

// Overall engine status values reported by EngineStats.Status.
const (
	EngineOperational  = "operational"
	EngineDegraded     = "degraded"
	EngineInitializing = "initializing"
	EngineOffline      = "offline"
)

// FeedStatus reports ingestion telemetry for one upstream feed.
type FeedStatus struct {
	Name   Source     `json:"name"`
	Status FeedHealth `json:"status"`
	// LastSync is null until the feed's first sync attempt completes.
	LastSync       *time.Time `json:"last_sync"`
	Count          int        `json:"count"`
	SyncDurationMS int64      `json:"sync_duration_ms"`
}

// EngineStats is the payload of GET /api/v1/stats.
type EngineStats struct {
	Status                 string       `json:"status"`
	UptimeSeconds          int64        `json:"uptime_seconds"`
	MemoryAllocatedMB      float64      `json:"memory_allocated_mb"`
	GoroutinesActive       int          `json:"goroutines_active"`
	TotalIndicatorsIndexed int          `json:"total_indicators_indexed"`
	TotalCVEsIndexed       int          `json:"total_cves_indexed"`
	Feeds                  []FeedStatus `json:"feeds"`
}
