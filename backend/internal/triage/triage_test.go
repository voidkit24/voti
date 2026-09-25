package triage

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"voti-engine/internal/enrichment"
	"voti-engine/internal/models"
	"voti-engine/internal/store"
)

func TestDetect(t *testing.T) {
	for _, tc := range []struct {
		in       string
		wantType models.IndicatorType
		wantVal  string
	}{
		{"192.0.2.15", models.TypeIPv4, "192.0.2.15"},
		{" 192[.]0[.]2[.]15 ", models.TypeIPv4, "192.0.2.15"},
		{"255.255.255.255", models.TypeIPv4, "255.255.255.255"},
		{"2001:DB8::1", models.TypeIPv6, "2001:db8::1"},
		{"2001[:]db8[:][:]1", models.TypeIPv6, "2001:db8::1"},
		{strings.Repeat("A", 64), models.TypeSHA256, strings.Repeat("a", 64)},
		{strings.Repeat("f", 32), models.TypeMD5, strings.Repeat("f", 32)},
		{"cve-2024-21413", models.TypeCVE, "CVE-2024-21413"},
		{"CVE-2021-44228", models.TypeCVE, "CVE-2021-44228"},
		{"https://evil.example/a.exe", models.TypeURL, "https://evil.example/a.exe"},
		{"hxxps://evil[.]example/a.exe", models.TypeURL, "https://evil.example/a.exe"},
		{"HTTP://Evil.Example/Path", models.TypeURL, "HTTP://Evil.Example/Path"},
		{"Evil.Example", models.TypeDomain, "evil.example"},
		{"sub.evil[.]co.uk.", models.TypeDomain, "sub.evil.co.uk"},
		{"xn--80ak6aa92e.com", models.TypeDomain, "xn--80ak6aa92e.com"},
	} {
		typ, val, err := Detect(tc.in)
		if err != nil || typ != tc.wantType || val != tc.wantVal {
			t.Errorf("Detect(%q) = %q, %q, %v; want %q, %q", tc.in, typ, val, err, tc.wantType, tc.wantVal)
		}
	}
}

func TestDetectRejectsInvalid(t *testing.T) {
	for _, in := range []string{
		"", "   ", "256.1.1.1", "1.2.3", "not an ioc", "localhost", "evil", "-bad.com",
		strings.Repeat("a", 63), // neither MD5 nor SHA256 length
		"CVE-24-1", "ftp://files.example/x", "http://", "http://evil.example/a b",
		"a..b.com", strings.Repeat("a", 64) + ".com" + strings.Repeat("x", 2048),
	} {
		if typ, _, err := Detect(in); !errors.Is(err, ErrInvalidIOC) {
			t.Errorf("Detect(%q) = %q, want ErrInvalidIOC", in, typ)
		}
	}
}

func TestDefang(t *testing.T) {
	for _, tc := range []struct {
		typ      models.IndicatorType
		in, want string
	}{
		{models.TypeIPv4, "192.0.2.15", "192[.]0[.]2[.]15"},
		{models.TypeIPv6, "2001:db8::1", "2001[:]db8[:][:]1"},
		{models.TypeDomain, "bad.com", "bad[.]com"},
		{models.TypeURL, "http://bad.com", "hxxp://bad[.]com"},
		{models.TypeURL, "https://evil.com/dl/a.exe?x=1.2", "hxxps://evil[.]com/dl/a.exe?x=1.2"},
		{models.TypeURL, "http://198.51.100.4:8080/i", "hxxp://198[.]51[.]100[.]4:8080/i"},
		{models.TypeSHA256, strings.Repeat("a", 64), strings.Repeat("a", 64)},
		{models.TypeCVE, "CVE-2024-21413", "CVE-2024-21413"},
	} {
		if got := Defang(tc.typ, tc.in); got != tc.want {
			t.Errorf("Defang(%s, %q) = %q, want %q", tc.typ, tc.in, got, tc.want)
		}
	}
	// M3 §4 example, plus idempotence on already-defanged input.
	for in, want := range map[string]string{
		"https://evil.com":   "hxxps://evil[.]com",
		"1.1.1.1":            "1[.]1[.]1[.]1",
		"hxxps://evil[.]com": "hxxps://evil[.]com",
		"not an ioc.txt":     "not an ioc[.]txt",
	} {
		if got := DefangAny(in); got != want {
			t.Errorf("DefangAny(%q) = %q, want %q", in, got, want)
		}
	}
}

func match(src models.Source, confidence int) *models.Indicator {
	return &models.Indicator{Source: src, Confidence: confidence}
}

func TestScoreWeightsAndVerdicts(t *testing.T) {
	live := func(score, reports int) *models.AbuseIPDBInfo {
		return &models.AbuseIPDBInfo{AbuseConfidenceScore: score, TotalReports: reports, Live: true}
	}
	for _, tc := range []struct {
		name        string
		ev          Evidence
		wantScore   int
		wantVerdict string
	}{
		{"no evidence", Evidence{}, 0, models.VerdictUnknown},
		{"feodo active C2", Evidence{Matches: []*models.Indicator{match(models.SourceFeodo, 100)}}, 80, models.VerdictMalicious},
		{"feodo offline C2", Evidence{Matches: []*models.Indicator{match(models.SourceFeodo, 75)}}, 65, models.VerdictSuspicious},
		{"threatfox high confidence", Evidence{Matches: []*models.Indicator{match(models.SourceThreatFox, 75)}}, 75, models.VerdictMalicious},
		{"threatfox low confidence", Evidence{Matches: []*models.Indicator{match(models.SourceThreatFox, 50)}}, 55, models.VerdictSuspicious},
		{"urlhaus online", Evidence{Matches: []*models.Indicator{match(models.SourceURLhaus, 90)}}, 70, models.VerdictSuspicious},
		{"cisa kev", Evidence{Matches: []*models.Indicator{match(models.SourceCISAKEV, 100)}}, 90, models.VerdictMalicious},
		{"multi-feed bonus", Evidence{Matches: []*models.Indicator{match(models.SourceURLhaus, 90), match(models.SourceThreatFox, 75)}}, 90, models.VerdictMalicious},
		{"bonus capped at 100", Evidence{Matches: []*models.Indicator{match(models.SourceCISAKEV, 100), match(models.SourceOTX, 100)}}, 100, models.VerdictMalicious},
		{"same feed twice gets no bonus", Evidence{Matches: []*models.Indicator{match(models.SourceThreatFox, 75), match(models.SourceThreatFox, 75)}}, 75, models.VerdictMalicious},
		// CONTRACTS.md §2.4 example: Feodo + ThreatFox (95) averaged with AbuseIPDB 88 -> 92.
		{"contract example", Evidence{Matches: []*models.Indicator{match(models.SourceFeodo, 100), match(models.SourceThreatFox, 85)}, Abuse: live(88, 42)}, 92, models.VerdictMalicious},
		{"abuse only", Evidence{Abuse: live(30, 3)}, 30, models.VerdictSafe},
		{"abuse with zero reports is not evidence", Evidence{Abuse: live(0, 0)}, 0, models.VerdictUnknown},
		{"demo abuse never scores", Evidence{Abuse: &models.AbuseIPDBInfo{AbuseConfidenceScore: 95, TotalReports: 50}}, 0, models.VerdictUnknown},
		{"otx pulses", Evidence{OTXPulses: 3}, 60, models.VerdictSuspicious},
	} {
		score, verdict := Score(tc.ev)
		if score != tc.wantScore || verdict != tc.wantVerdict {
			t.Errorf("%s: got %d %s, want %d %s", tc.name, score, verdict, tc.wantScore, tc.wantVerdict)
		}
	}
	for score, want := range map[int]string{100: "MALICIOUS", 75: "MALICIOUS", 74: "SUSPICIOUS", 40: "SUSPICIOUS", 39: "SAFE", 1: "SAFE"} {
		if got := VerdictFor(score); got != want {
			t.Errorf("VerdictFor(%d) = %s, want %s", score, got, want)
		}
	}
}

func seededStore() *store.MemoryStore {
	st := store.NewMemoryStore()
	t0 := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	st.InsertBatch([]*models.Indicator{
		{Value: "192.0.2.15", Type: models.TypeIPv4, Source: models.SourceFeodo, ThreatType: models.ThreatBotnetC2,
			MalwareFamily: "QakBot", Confidence: 100, Severity: models.SeverityCritical, FirstSeen: t0.Add(-96 * time.Hour), LastSeen: t0,
			Tags: []string{"c2", "banking_trojan"}, Context: models.IndicatorContext{Port: 443, ASN: "AS13335", Country: "US", Org: "CLOUDFLARENET", Status: "online"}},
		{Value: "192.0.2.15", Type: models.TypeIPv4, Source: models.SourceThreatFox, ThreatType: models.ThreatBotnetC2,
			MalwareFamily: "BlackBasta", Confidence: 85, Severity: models.SeverityCritical, FirstSeen: t0.Add(-24 * time.Hour), LastSeen: t0.Add(time.Hour),
			Context: models.IndicatorContext{Port: 443}},
		{Value: "evil.example", Type: models.TypeDomain, Source: models.SourceThreatFox, ThreatType: models.ThreatPayloadDelivery,
			MalwareFamily: "ClearFake", Confidence: 100, Severity: models.SeverityHigh, FirstSeen: t0, LastSeen: t0},
		{Value: "CVE-2021-44228", Type: models.TypeCVE, Source: models.SourceCISAKEV, ThreatType: models.ThreatActivelyExploitedVuln,
			Confidence: 100, Severity: models.SeverityCritical, FirstSeen: t0, LastSeen: t0, Tags: []string{"kev", "ransomware"}},
	})
	st.ReplaceCVEs([]*models.CVEItem{{CVEID: "CVE-2021-44228", Vendor: "Apache", Product: "Log4j2",
		VulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability", DueDate: "2021-12-24",
		KnownRansomwareCampaignUse: "Known", RequiredAction: "Apply updates per vendor instructions."}})
	return st
}

func TestLookupCorrelatesFeeds(t *testing.T) {
	svc := NewService(seededStore(), Options{Enrichers: []enrichment.Enricher{
		enrichment.NewAbuseIPDB(http.DefaultClient, "", ""), // demo mode: display only
		enrichment.NewGeoIP(http.DefaultClient, false, ""),
	}})
	v, err := svc.Lookup(context.Background(), "192[.]0[.]2[.]15")
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != models.VerdictMalicious || v.CompositeScore != 95 || v.Defanged != "192[.]0[.]2[.]15" || v.DetectedType != models.TypeIPv4 {
		t.Errorf("verdict = %s score %d defanged %s type %s", v.Verdict, v.CompositeScore, v.Defanged, v.DetectedType)
	}
	if len(v.MatchedFeeds) != 2 || v.MatchedFeeds[0].Feed != models.SourceFeodo || !strings.Contains(v.MatchedFeeds[0].Details, "Active C2 node on port 443") {
		t.Errorf("matched feeds = %+v", v.MatchedFeeds)
	}
	if strings.Join(v.AssociatedMalware, ",") != "QakBot,BlackBasta" || strings.Join(v.ThreatCategories, ",") != "Botnet C2,Banking Trojan" {
		t.Errorf("malware %v categories %v", v.AssociatedMalware, v.ThreatCategories)
	}
	if !v.FirstDetected.Equal(time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC)) || !v.LastDetected.Equal(time.Date(2026, 9, 24, 13, 0, 0, 0, time.UTC)) {
		t.Errorf("detected range %v..%v", v.FirstDetected, v.LastDetected)
	}
	if g := v.Enrichment.Geo; g == nil || g.Country != "United States" || g.CountryCode != "US" || g.ASN != "AS13335" || g.Org != "CLOUDFLARENET" {
		t.Errorf("geo = %+v", g)
	}
	if a := v.Enrichment.AbuseIPDB; a == nil || a.Note == "" || a.TotalReports == 0 {
		t.Errorf("demo abuse = %+v", a)
	}
	art := v.DefensiveArtifacts
	if !strings.Contains(art.SuricataRule, "-> 192.0.2.15 any") || !strings.Contains(art.SuricataRule, "QakBot C2") ||
		!strings.Contains(art.IptablesCommand, "iptables -A INPUT -s 192.0.2.15 -j DROP") ||
		!strings.Contains(art.IncidentSummaryMD, "MALICIOUS (Risk Score: 95/100)") ||
		!strings.Contains(art.IncidentSummaryMD, "Feodo Tracker, ThreatFox") {
		t.Errorf("artifacts = %+v", art)
	}
}

func TestLookupURLCorrelatesHost(t *testing.T) {
	svc := NewService(seededStore(), Options{})
	v, err := svc.Lookup(context.Background(), "hxxps://evil[.]example/payload.js")
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != models.VerdictMalicious || len(v.MatchedFeeds) != 1 || !strings.HasPrefix(v.MatchedFeeds[0].Details, "Host evil[.]example:") {
		t.Errorf("URL host correlation: %s %+v", v.Verdict, v.MatchedFeeds)
	}
	if !strings.Contains(v.DefensiveArtifacts.SuricataRule, `http.host; content:"evil.example"`) ||
		!strings.Contains(v.DefensiveArtifacts.SuricataRule, `http.uri; content:"/payload.js"`) {
		t.Errorf("suricata = %s", v.DefensiveArtifacts.SuricataRule)
	}
}

func TestLookupUnknownAndCVE(t *testing.T) {
	svc := NewService(seededStore(), Options{})
	v, err := svc.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != models.VerdictUnknown || v.CompositeScore != 0 || v.FirstDetected != nil || len(v.MatchedFeeds) != 0 {
		t.Errorf("unknown IOC = %+v", v)
	}
	v, err = svc.Lookup(context.Background(), "cve-2021-44228")
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != models.VerdictMalicious || v.CompositeScore != 90 || !strings.Contains(v.MatchedFeeds[0].Details, "known ransomware use") ||
		!strings.Contains(v.DefensiveArtifacts.IncidentSummaryMD, "Apply updates per vendor instructions.") {
		t.Errorf("CVE lookup = %+v", v)
	}
	if _, err := svc.Lookup(context.Background(), "definitely not an ioc"); !errors.Is(err, ErrInvalidIOC) {
		t.Errorf("err = %v, want ErrInvalidIOC", err)
	}
}

func TestLookupUsesLiveAbuseIPDBAndCaches(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Key") != "k" || r.URL.Query().Get("ipAddress") != "8.8.4.4" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":88,"totalReports":42,"lastReportedAt":"2026-09-24T22:15:00+00:00","countryCode":"US","isp":"Example ISP"}}`))
	}))
	defer srv.Close()
	svc := NewService(store.NewMemoryStore(), Options{Enrichers: []enrichment.Enricher{enrichment.NewAbuseIPDB(srv.Client(), "k", srv.URL)}})
	for range 3 {
		v, err := svc.Lookup(context.Background(), "8.8.4.4")
		if err != nil {
			t.Fatal(err)
		}
		if v.CompositeScore != 88 || v.Verdict != models.VerdictMalicious || v.Enrichment.AbuseIPDB.Note != "" ||
			v.Enrichment.Geo == nil || v.Enrichment.Geo.Org != "Example ISP" {
			t.Fatalf("live abuse lookup = %+v / %+v", v, v.Enrichment)
		}
	}
	if calls != 1 {
		t.Errorf("AbuseIPDB called %d times, want 1 (cached)", calls)
	}
}

func TestLookupSurvivesEnrichmentFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	svc := NewService(seededStore(), Options{
		Timeout:   50 * time.Millisecond,
		Enrichers: []enrichment.Enricher{enrichment.NewOTX(srv.Client(), "k", srv.URL)},
	})
	start := time.Now()
	v, err := svc.Lookup(context.Background(), "evil.example")
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Errorf("lookup waited %v despite 50ms enrichment timeout", time.Since(start))
	}
	if v.Verdict != models.VerdictMalicious || v.Enrichment.OTX != nil {
		t.Errorf("lookup = %s, otx %+v", v.Verdict, v.Enrichment.OTX)
	}
}

func BenchmarkLookupLocal(b *testing.B) {
	svc := NewService(seededStore(), Options{Enrichers: []enrichment.Enricher{
		enrichment.NewAbuseIPDB(http.DefaultClient, "", ""), enrichment.NewGeoIP(http.DefaultClient, false, ""),
	}})
	ctx := context.Background()
	for b.Loop() {
		if _, err := svc.Lookup(ctx, "192.0.2.15"); err != nil {
			b.Fatal(err)
		}
	}
}
