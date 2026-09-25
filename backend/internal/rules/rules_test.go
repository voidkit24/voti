package rules

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"voti-engine/internal/models"
)

var sidPattern = regexp.MustCompile(`sid:(\d+);`)

func TestSuricataIPRuleMatchesSpec(t *testing.T) {
	in := Input{Type: models.TypeIPv4, Value: "192.0.2.15", Families: []string{"Qakbot"}, Categories: []string{"Botnet C2"}}
	rule := Suricata.Generate(in)
	want := `alert ip any any -> 192.0.2.15 any (msg:"VOTI IOC Detected - Qakbot C2"; reference:url,voti.local; classtype:trojan-activity; sid:`
	if !strings.HasPrefix(rule, want) || !strings.HasSuffix(rule, "rev:1;)") {
		t.Errorf("rule = %s", rule)
	}
	m := sidPattern.FindStringSubmatch(rule)
	if m == nil || len(m[1]) != 7 || m[1][0] != '9' {
		t.Errorf("sid %v not in local range 9000000-9999999", m)
	}
	if Suricata.Generate(in) != rule {
		t.Error("rule generation is not deterministic")
	}
	if other := Suricata.Generate(Input{Type: models.TypeIPv4, Value: "192.0.2.16"}); sidPattern.FindString(other) == sidPattern.FindString(rule) {
		t.Error("different IOCs share a sid")
	}
}

func TestSuricataEscapesUntrustedContent(t *testing.T) {
	rule := Suricata.Generate(Input{Type: models.TypeURL, Value: `http://evil.example/a";b|c`, Families: []string{`Evil"; drop`}})
	if strings.Contains(rule, `a";b`) || strings.Contains(rule, `Evil";`) {
		t.Errorf("unescaped rule content: %s", rule)
	}
	if !strings.Contains(rule, `content:"/a|22||3B|b|7C|c"`) {
		t.Errorf("uri content not hex-escaped: %s", rule)
	}
}

func TestSuricataPerType(t *testing.T) {
	for typ, want := range map[models.IndicatorType]string{
		models.TypeDomain: `dns.query; content:"evil.example"; nocase; endswith;`,
		models.TypeSHA256: "filesha256:voti-sha256.list",
		models.TypeMD5:    "filemd5:voti-md5.list",
		models.TypeCVE:    "no IOC signature generated",
		models.TypeIPv6:   "-> 2001:db8::1 any",
	} {
		value := map[models.IndicatorType]string{
			models.TypeDomain: "evil.example", models.TypeSHA256: strings.Repeat("a", 64),
			models.TypeMD5: strings.Repeat("b", 32), models.TypeCVE: "CVE-2021-44228", models.TypeIPv6: "2001:db8::1",
		}[typ]
		if got := Suricata.Generate(Input{Type: typ, Value: value, Defanged: value}); !strings.Contains(got, want) {
			t.Errorf("%s rule %q missing %q", typ, got, want)
		}
	}
}

func TestIptables(t *testing.T) {
	for _, tc := range []struct {
		in   Input
		want []string
	}{
		{Input{Type: models.TypeIPv4, Value: "192.0.2.15"}, []string{"iptables -A INPUT -s 192.0.2.15 -j DROP", "iptables -A OUTPUT -d 192.0.2.15 -j DROP"}},
		{Input{Type: models.TypeIPv6, Value: "2001:db8::1"}, []string{"ip6tables -A INPUT -s 2001:db8::1 -j DROP"}},
		{Input{Type: models.TypeURL, Value: "http://198.51.100.4:8080/i", HostIP: "198.51.100.4"}, []string{"iptables -A OUTPUT -d 198.51.100.4 -j DROP"}},
		{Input{Type: models.TypeURL, Value: "https://Evil.example/x"}, []string{`local-zone: "evil.example" always_nxdomain`}},
		{Input{Type: models.TypeDomain, Value: "evil.example"}, []string{"# iptables matches IP addresses"}},
		{Input{Type: models.TypeSHA256, Value: strings.Repeat("a", 64)}, []string{"# Not applicable"}},
	} {
		got := Iptables.Generate(tc.in)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s %s: %q missing %q", tc.in.Type, tc.in.Value, got, w)
			}
		}
	}
}

func TestMarkdownTicket(t *testing.T) {
	first := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	md := Markdown.Generate(Input{
		Type: models.TypeIPv4, Value: "192.0.2.15", Defanged: "192[.]0[.]2[.]15",
		Verdict: models.VerdictMalicious, Score: 92, Families: []string{"Qakbot"},
		Feeds: []models.Source{models.SourceFeodo, models.SourceThreatFox}, FirstSeen: &first,
		Abuse: &models.AbuseIPDBInfo{AbuseConfidenceScore: 88, TotalReports: 42, Note: "demo"},
	})
	for _, want := range []string{
		"### VOTI Threat Triage Report",
		"- **Indicator:** `192[.]0[.]2[.]15` (IPv4)",
		"- **Verdict:** MALICIOUS (Risk Score: 92/100)",
		"- **Threat Family:** Qakbot",
		"- **Feeds:** Feodo Tracker, ThreatFox",
		"- **First Seen:** 2026-09-24T12:00:00Z",
		"88/100 abuse confidence, 42 reports _(demo data)_",
		"#### Recommended Actions",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("ticket missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "192.0.2.15") {
		t.Error("ticket leaks the live (fanged) indicator")
	}
	unknown := Markdown.Generate(Input{Type: models.TypeDomain, Value: "x.example", Defanged: "x[.]example", Verdict: models.VerdictUnknown})
	if !strings.Contains(unknown, "UNKNOWN (not listed in any indexed feed)") || !strings.Contains(unknown, "No feed matches") {
		t.Errorf("unknown ticket:\n%s", unknown)
	}
}
