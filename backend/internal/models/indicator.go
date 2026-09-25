// Package models defines the JSON data contracts shared with the frontend
// (see milestones/CONTRACTS.md).
package models

import (
	"fmt"
	"hash/fnv"
	"strings"
	"time"
)

// IndicatorType is the normalized kind of an indicator value.
type IndicatorType string

const (
	TypeIPv4   IndicatorType = "ipv4"
	TypeIPv6   IndicatorType = "ipv6"
	TypeDomain IndicatorType = "domain"
	TypeURL    IndicatorType = "url"
	TypeSHA256 IndicatorType = "sha256"
	TypeMD5    IndicatorType = "md5"
	TypeCVE    IndicatorType = "cve"
)

// typeAliases accepts the contract enum plus common upstream spellings.
var typeAliases = map[string]IndicatorType{
	"ipv4": TypeIPv4, "ipv6": TypeIPv6, "domain": TypeDomain, "url": TypeURL,
	"sha256": TypeSHA256, "md5": TypeMD5, "cve": TypeCVE,
	"hash_sha256": TypeSHA256, "sha256_hash": TypeSHA256,
	"hash_md5": TypeMD5, "md5_hash": TypeMD5,
}

// ParseIndicatorType resolves a (case-insensitive) type name or alias.
func ParseIndicatorType(s string) (IndicatorType, bool) {
	t, ok := typeAliases[strings.ToLower(strings.TrimSpace(s))]
	return t, ok
}

// Severity is the analyst-facing priority of an indicator.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ParseSeverity resolves a case-insensitive severity name.
func ParseSeverity(s string) (Severity, bool) {
	switch v := Severity(strings.ToLower(strings.TrimSpace(s))); v {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return v, true
	}
	return "", false
}

// Source identifies the upstream feed an indicator came from.
type Source string

const (
	SourceCISAKEV   Source = "cisa_kev"
	SourceThreatFox Source = "threatfox"
	SourceURLhaus   Source = "urlhaus"
	SourceFeodo     Source = "feodo_tracker"
	SourceOTX       Source = "alienvault_otx"
	SourceAbuseIPDB Source = "abuseipdb"
)

// shortName is the compact label used inside indicator IDs.
func (s Source) shortName() string {
	switch s {
	case SourceCISAKEV:
		return "cisa"
	case SourceFeodo:
		return "feodo"
	case SourceOTX:
		return "otx"
	}
	return string(s)
}

// Normalized threat_type values.
const (
	ThreatBotnetC2              = "botnet_c2"
	ThreatPayloadDelivery       = "payload_delivery"
	ThreatMalwarePayload        = "malware_payload"
	ThreatActivelyExploitedVuln = "actively_exploited_vuln"
)

// Indicator is an atomic threat indicator normalized from any upstream feed.
//
// Indicators are immutable once handed to the store: updates replace the
// pointer rather than mutating fields, so readers never race with syncs.
type Indicator struct {
	ID            string           `json:"id"`
	Value         string           `json:"value"`
	Type          IndicatorType    `json:"type"`
	ThreatType    string           `json:"threat_type"`
	MalwareFamily string           `json:"malware_family"`
	Confidence    int              `json:"confidence"`
	Severity      Severity         `json:"severity"`
	Source        Source           `json:"source"`
	FirstSeen     time.Time        `json:"first_seen"`
	LastSeen      time.Time        `json:"last_seen"`
	Tags          []string         `json:"tags"`
	Context       IndicatorContext `json:"context"`
}

// IndicatorContext carries optional network metadata about an indicator.
type IndicatorContext struct {
	Port    int    `json:"port,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Country string `json:"country,omitempty"`
	// Org is the network owner (AS name) when the feed provides it.
	Org string `json:"org,omitempty"`
	// Status is the upstream liveness state ("online"/"offline") when known.
	Status string `json:"status,omitempty"`
}

// IndicatorID derives a stable ID from source, type and value, e.g.
// "ioc-feodo-192-0-2-15". Types with a fixed character set (IPv4, hashes,
// CVEs) keep a readable slug; free-form values (URLs, domains, IPv6) are
// hashed so distinct values can never collapse onto the same slug.
func IndicatorID(src Source, typ IndicatorType, value string) string {
	prefix := "ioc-" + src.shortName() + "-"
	v := strings.ToLower(value)
	switch typ {
	case TypeIPv4, TypeMD5, TypeSHA256, TypeCVE:
		return prefix + strings.ReplaceAll(v, ".", "-")
	}
	h := fnv.New64a()
	h.Write([]byte(v))
	return fmt.Sprintf("%sh%016x", prefix, h.Sum64())
}
