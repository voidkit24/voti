// Package store holds the indexed threat intelligence served by the API.
package store

import (
	"time"

	"voti-engine/internal/models"
)

// Pagination limits for indicator listings.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// IndicatorFilter selects one page of indicators. Zero-valued fields do not filter.
type IndicatorFilter struct {
	// Search is a case-insensitive substring of the value or malware family,
	// or an exact (case-insensitive) tag.
	Search     string
	Type       models.IndicatorType
	Severity   models.Severity
	Source     models.Source
	ThreatType string
	Page       int // 1-based
	Limit      int
}

// FamilyCount is the number of indexed indicators attributed to a malware family.
type FamilyCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// CVEFilter selects KEV entries. Zero-valued fields do not filter.
type CVEFilter struct {
	// Search is a case-insensitive substring of the CVE ID, vendor, product or name.
	Search string
	// Vendor is a case-insensitive exact vendor match.
	Vendor string
	Limit  int
}

// BatchResult summarizes an ingestion batch.
type BatchResult struct {
	Added   int
	Updated int
	Removed int
}

// Store is a thread-safe index of indicators, KEV entries and feed telemetry.
//
// The store takes ownership of inserted indicators: callers must not modify
// them afterwards. Returned indicators are shared and must be treated as
// read-only.
type Store interface {
	// InsertBatch upserts indicators. An indicator whose ID already exists is
	// merged: last_seen advances, first_seen keeps the earliest value and tags
	// are unioned.
	InsertBatch(inds []*models.Indicator) BatchResult
	// ReplaceSource upserts a complete feed snapshot and evicts that source's
	// indicators absent from it, bounding memory to the feed's current window.
	ReplaceSource(src models.Source, inds []*models.Indicator) BatchResult
	// ReplaceCVEs swaps in a complete KEV catalog.
	ReplaceCVEs(cves []*models.CVEItem)

	// Search returns every indicator (across sources) whose value equals the
	// query, ignoring case.
	Search(value string) []*models.Indicator
	// ListIndicators returns the requested page, newest last_seen first, and
	// the total number of matches.
	ListIndicators(f IndicatorFilter) ([]*models.Indicator, int)
	// ListCVEs returns up to f.Limit entries, newest date_added first, and the
	// total number of matches.
	ListCVEs(f CVEFilter) ([]*models.CVEItem, int)
	// TopMalware returns the most common malware families (case-insensitive,
	// largest first) and the number of indicators that name any family.
	TopMalware(limit int) ([]FamilyCount, int)
	// GetCVE returns the KEV entry for a CVE ID (case-insensitive), or nil.
	GetCVE(id string) *models.CVEItem
	// SourceCount is the number of indicators currently indexed from src.
	SourceCount(src models.Source) int

	// RegisterFeeds declares, in display order, the feeds reported by GetStats.
	RegisterFeeds(srcs ...models.Source)
	// RecordSync stores the outcome of a feed sync attempt.
	RecordSync(src models.Source, health models.FeedHealth, at time.Time, took time.Duration)
	// GetStats reports index sizes, uptime and feed telemetry. Runtime
	// metrics (memory, goroutines) are left for the caller to fill in.
	GetStats() models.EngineStats
}
