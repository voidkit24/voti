package rules

import (
	"fmt"
	"strings"
	"time"

	"voti-engine/internal/models"
)

// markdownSummary renders an analyst incident-triage ticket.
func markdownSummary(in Input) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("### VOTI Threat Triage Report")
	line("- **Indicator:** `%s` (%s)", in.Defanged, TypeLabel(in.Type))
	if in.Verdict == models.VerdictUnknown {
		line("- **Verdict:** UNKNOWN (not listed in any indexed feed)")
	} else {
		line("- **Verdict:** %s (Risk Score: %d/100)", in.Verdict, in.Score)
	}
	line("- **Threat Family:** %s", joinOr(in.Families, "None identified"))
	if len(in.Categories) > 0 {
		line("- **Categories:** %s", strings.Join(in.Categories, ", "))
	}
	feeds := make([]string, 0, len(in.Feeds))
	for _, f := range in.Feeds {
		feeds = append(feeds, FeedName(f))
	}
	line("- **Feeds:** %s", joinOr(feeds, "No feed matches"))
	if in.FirstSeen != nil {
		line("- **First Seen:** %s", in.FirstSeen.UTC().Format(time.RFC3339))
	}
	if in.LastSeen != nil {
		line("- **Last Seen:** %s", in.LastSeen.UTC().Format(time.RFC3339))
	}
	if g := in.Geo; g != nil {
		parts := []string{}
		if g.Country != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", g.Country, g.CountryCode))
		}
		if g.ASN != "" || g.Org != "" {
			parts = append(parts, strings.TrimSpace(g.ASN+" "+g.Org))
		}
		if len(parts) > 0 {
			line("- **Network:** %s", strings.Join(parts, " · "))
		}
	}
	if a := in.Abuse; a != nil {
		suffix := ""
		if !a.Live {
			suffix = " _(demo data)_"
		}
		line("- **AbuseIPDB:** %d/100 abuse confidence, %d reports%s", a.AbuseConfidenceScore, a.TotalReports, suffix)
	}
	if o := in.OTX; o != nil && o.PulseCount > 0 {
		line("- **AlienVault OTX:** referenced in %d pulses", o.PulseCount)
	}
	if k := in.KEV; k != nil {
		line("- **Affected Product:** %s %s — %s", k.Vendor, k.Product, k.VulnerabilityName)
		line("- **KEV Remediation Due:** %s (ransomware use: %s)", k.DueDate, k.KnownRansomwareCampaignUse)
	}

	line("")
	line("#### Recommended Actions")
	for i, a := range recommendedActions(in) {
		line("%d. %s", i+1, a)
	}
	return strings.TrimRight(b.String(), "\n")
}

func recommendedActions(in Input) []string {
	if in.Type == models.TypeCVE {
		if in.KEV != nil {
			return []string{
				"Inventory exposed " + in.KEV.Vendor + " " + in.KEV.Product + " assets.",
				"Apply the CISA required action: " + in.KEV.RequiredAction,
				"Hunt for exploitation indicators on affected hosts predating the patch.",
			}
		}
		return []string{"Not in the CISA KEV catalog; prioritize per vendor severity and exposure."}
	}
	switch in.Verdict {
	case models.VerdictMalicious:
		acts := []string{"Block the indicator at the perimeter using the generated Suricata/firewall rules."}
		switch in.Type {
		case models.TypeSHA256, models.TypeMD5:
			acts = append(acts, "Sweep endpoints (EDR) for the file hash and quarantine matches.")
		default:
			acts = append(acts, "Search proxy, DNS and EDR telemetry for historical contact since the first-seen date.")
		}
		return append(acts, "Isolate and investigate any host with confirmed communication.")
	case models.VerdictSuspicious:
		return []string{
			"Deploy the Suricata rule in alert-only mode and monitor for hits.",
			"Review recent telemetry for contact with the indicator before blocking.",
		}
	case models.VerdictSafe:
		return []string{"No blocking action required; reputation evidence is weak."}
	}
	return []string{"No threat intelligence matches; continue monitoring and re-check if new evidence appears."}
}

func joinOr(items []string, fallback string) string {
	if len(items) == 0 {
		return fallback
	}
	return strings.Join(items, ", ")
}
