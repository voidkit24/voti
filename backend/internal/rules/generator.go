// Package rules generates ready-to-paste defensive artifacts for a triaged
// IOC: a Suricata signature, host firewall commands and a Markdown ticket.
package rules

import (
	"hash/fnv"
	"strings"
	"time"

	"voti-engine/internal/models"
)

// Input is everything the generators know about a triaged IOC.
type Input struct {
	Type       models.IndicatorType
	Value      string
	Defanged   string
	Verdict    string
	Score      int
	Families   []string
	Categories []string
	Feeds      []models.Source
	FirstSeen  *time.Time
	LastSeen   *time.Time
	Abuse      *models.AbuseIPDBInfo
	Geo        *models.GeoInfo
	OTX        *models.OTXInfo
	// KEV is the catalog entry when Type is cve and CISA lists it.
	KEV *models.CVEItem
	// HostIP is the IP host of a URL IOC, if its host is an IP literal.
	HostIP string
}

// Generator renders one artifact.
type Generator interface {
	Generate(in Input) string
}

// GeneratorFunc adapts a function to Generator.
type GeneratorFunc func(Input) string

// Generate implements Generator.
func (f GeneratorFunc) Generate(in Input) string { return f(in) }

// Default generators.
var (
	Suricata Generator = GeneratorFunc(suricataRule)
	Iptables Generator = GeneratorFunc(iptablesCommands)
	Markdown Generator = GeneratorFunc(markdownSummary)
)

// Build renders all defensive artifacts for in.
func Build(in Input) models.DefensiveArtifacts {
	return models.DefensiveArtifacts{
		SuricataRule:      Suricata.Generate(in),
		IptablesCommand:   Iptables.Generate(in),
		IncidentSummaryMD: Markdown.Generate(in),
	}
}

// FeedName is the display name of a feed source.
func FeedName(s models.Source) string {
	switch s {
	case models.SourceCISAKEV:
		return "CISA KEV"
	case models.SourceThreatFox:
		return "ThreatFox"
	case models.SourceURLhaus:
		return "URLhaus"
	case models.SourceFeodo:
		return "Feodo Tracker"
	case models.SourceOTX:
		return "AlienVault OTX"
	case models.SourceAbuseIPDB:
		return "AbuseIPDB"
	}
	return string(s)
}

// TypeLabel is the display label of an IOC type.
func TypeLabel(t models.IndicatorType) string {
	switch t {
	case models.TypeIPv4:
		return "IPv4"
	case models.TypeIPv6:
		return "IPv6"
	case models.TypeDomain:
		return "Domain"
	case models.TypeURL:
		return "URL"
	case models.TypeSHA256:
		return "SHA256"
	case models.TypeMD5:
		return "MD5"
	case models.TypeCVE:
		return "CVE"
	}
	return strings.ToUpper(string(t))
}

// signatureID maps an IOC to a stable Suricata sid in the local-use range
// 9,000,000–9,999,999 so regenerating a rule never changes its sid.
func signatureID(typ models.IndicatorType, value string) int {
	h := fnv.New32a()
	h.Write([]byte(string(typ) + "|" + strings.ToLower(value)))
	return 9_000_000 + int(h.Sum32()%1_000_000)
}

// threatLabel is the short threat description used in rule messages.
func threatLabel(in Input) string {
	family := ""
	if len(in.Families) > 0 {
		family = in.Families[0]
	}
	c2 := false
	for _, c := range in.Categories {
		if c == "Botnet C2" {
			c2 = true
		}
	}
	switch {
	case family != "" && c2:
		return family + " C2"
	case family != "":
		return family
	case c2:
		return "Botnet C2"
	case len(in.Categories) > 0:
		return in.Categories[0]
	}
	return "Suspicious Indicator"
}
