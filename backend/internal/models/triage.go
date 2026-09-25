package models

import "time"

// Verdict values for TriageVerdict.Verdict.
const (
	VerdictMalicious  = "MALICIOUS"
	VerdictSuspicious = "SUSPICIOUS"
	VerdictSafe       = "SAFE"
	VerdictUnknown    = "UNKNOWN"
)

// TriageVerdict is the payload of GET /api/v1/lookup (CONTRACTS.md §2.4).
type TriageVerdict struct {
	Query          string        `json:"query"`
	DetectedType   IndicatorType `json:"detected_type"`
	Verdict        string        `json:"verdict"`
	CompositeScore int           `json:"composite_score"`
	Defanged       string        `json:"defanged"`
	// FirstDetected and LastDetected are null when no feed lists the IOC.
	FirstDetected      *time.Time         `json:"first_detected"`
	LastDetected       *time.Time         `json:"last_detected"`
	ThreatCategories   []string           `json:"threat_categories"`
	AssociatedMalware  []string           `json:"associated_malware"`
	MatchedFeeds       []MatchedFeed      `json:"matched_feeds"`
	Enrichment         Enrichment         `json:"enrichment"`
	DefensiveArtifacts DefensiveArtifacts `json:"defensive_artifacts"`
}

// MatchedFeed is one feed that lists the queried IOC.
type MatchedFeed struct {
	Feed       Source `json:"feed"`
	Confidence int    `json:"confidence"`
	Details    string `json:"details"`
}

// Enrichment holds optional third-party context. Sections that do not apply
// to the IOC type (e.g. geo for a hash) are omitted.
type Enrichment struct {
	Geo       *GeoInfo       `json:"geo,omitempty"`
	AbuseIPDB *AbuseIPDBInfo `json:"abuseipdb,omitempty"`
	OTX       *OTXInfo       `json:"otx,omitempty"`
}

// GeoInfo is IP geolocation and network ownership.
type GeoInfo struct {
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	ASN         string `json:"asn,omitempty"`
	Org         string `json:"org,omitempty"`
}

// AbuseIPDBInfo is an AbuseIPDB v2 /check summary.
type AbuseIPDBInfo struct {
	AbuseConfidenceScore int        `json:"abuse_confidence_score"`
	TotalReports         int        `json:"total_reports"`
	LastReportedAt       *time.Time `json:"last_reported_at,omitempty"`
	// Note marks synthetic demo data returned when no API key is configured.
	Note string `json:"note,omitempty"`
	// Live is true only for data fetched from AbuseIPDB; demo data never
	// influences the composite score.
	Live bool `json:"-"`
	// CountryCode and ISP feed the geo section when no better source exists.
	CountryCode string `json:"-"`
	ISP         string `json:"-"`
}

// OTXInfo summarizes AlienVault OTX pulses referencing the IOC.
type OTXInfo struct {
	PulseCount int      `json:"pulse_count"`
	Pulses     []string `json:"pulses,omitempty"`
}

// DefensiveArtifacts are ready-to-paste detections and a ticket summary.
type DefensiveArtifacts struct {
	SuricataRule      string `json:"suricata_rule"`
	IptablesCommand   string `json:"iptables_command"`
	IncidentSummaryMD string `json:"incident_summary_md"`
}
