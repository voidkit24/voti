package tests

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"voti-engine/internal/collector"
	"voti-engine/internal/models"
	"voti-engine/internal/store"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../internal/collector/fixtures/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func find(inds []*models.Indicator, value string) *models.Indicator {
	for _, ind := range inds {
		if ind.Value == value {
			return ind
		}
	}
	return nil
}

func TestParseFeodo(t *testing.T) {
	inds, err := collector.ParseFeodo(strings.NewReader(`[
		{"ip_address":"192.0.2.15","port":443,"status":"online","hostname":null,"as_number":13335,
		 "as_name":"CLOUDFLARENET","country":"us","first_seen":"2026-09-20 10:15:00","last_online":"2026-09-25","malware":"QakBot"},
		{"ip_address":"2001:db8::1","port":8080,"status":"offline","as_number":0,"country":"DE",
		 "first_seen":"2026-09-24 12:00:00","last_online":"2026-09-24","malware":"Pikabot"},
		{"ip_address":"not-an-ip","port":1,"status":"online","malware":"X"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 2 {
		t.Fatalf("got %d indicators, want 2 (invalid IP skipped)", len(inds))
	}
	q := inds[0]
	if q.ID != "ioc-feodo-192-0-2-15" || q.Type != models.TypeIPv4 || q.Severity != models.SeverityCritical ||
		q.ThreatType != models.ThreatBotnetC2 || q.Source != models.SourceFeodo || q.Confidence != 100 {
		t.Errorf("unexpected QakBot indicator: %+v", q)
	}
	if q.Context != (models.IndicatorContext{Port: 443, ASN: "AS13335", Country: "US", Org: "CLOUDFLARENET", Status: "online"}) {
		t.Errorf("context = %+v", q.Context)
	}
	if want := []string{"c2", "botnet", "banking_trojan"}; strings.Join(q.Tags, ",") != strings.Join(want, ",") {
		t.Errorf("tags = %v, want %v", q.Tags, want)
	}
	if !q.FirstSeen.Equal(time.Date(2026, 9, 20, 10, 15, 0, 0, time.UTC)) || !q.LastSeen.Equal(time.Date(2026, 9, 25, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("seen range = %v..%v", q.FirstSeen, q.LastSeen)
	}
	v6 := inds[1]
	if v6.Type != models.TypeIPv6 || v6.Confidence != 75 || v6.Context.ASN != "" {
		t.Errorf("unexpected IPv6 indicator: %+v", v6)
	}
	// last_online (a date) precedes first_seen's time of day: last_seen is clamped.
	if v6.LastSeen.Before(v6.FirstSeen) {
		t.Errorf("last_seen %v before first_seen %v", v6.LastSeen, v6.FirstSeen)
	}
}

func TestParseThreatFoxExport(t *testing.T) {
	inds, err := collector.ParseThreatFoxExport(strings.NewReader(`{
		"1": [{"ioc_value":"198.51.100.7:4444","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Cobalt Strike",
		       "first_seen_utc":"2026-09-24 10:00:00","last_seen_utc":null,"confidence_level":100,"tags":"CobaltStrike, c2"}],
		"2": [{"ioc_value":"Evil.Example.","ioc_type":"domain","threat_type":"payload_delivery","malware_printable":"Unknown malware",
		       "first_seen_utc":"2026-09-24 11:00:00","last_seen_utc":"2026-09-24 12:00:00","confidence_level":40,"tags":null}],
		"3": [{"ioc_value":"AABBCCDDEEFF00112233445566778899","ioc_type":"md5_hash","threat_type":"payload","malware_printable":"Remcos",
		       "first_seen_utc":"2026-09-24 09:00:00","confidence_level":75,"tags":"exe"}],
		"4": [{"ioc_value":"da39a3ee5e6b4b0d3255bfef95601890afd80709","ioc_type":"sha1_hash","threat_type":"payload","confidence_level":75}],
		"5": [{"ioc_value":"zz","ioc_type":"sha256_hash","threat_type":"payload","confidence_level":75}],
		"6": "not an array",
		"7": [{"ioc_value":"https://x.test/a b","ioc_type":"url","threat_type":"payload_delivery","confidence_level":75}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 3 {
		t.Fatalf("got %d indicators, want 3 (sha1, bad sha256, non-array and whitespace URL skipped): %+v", len(inds), inds)
	}
	ip := find(inds, "198.51.100.7")
	if ip == nil || ip.Type != models.TypeIPv4 || ip.Context.Port != 4444 || ip.Severity != models.SeverityCritical ||
		ip.ThreatType != models.ThreatBotnetC2 || ip.MalwareFamily != "Cobalt Strike" {
		t.Fatalf("ip:port not split/classified: %+v", ip)
	}
	if strings.Join(ip.Tags, ",") != "c2,cobaltstrike" {
		t.Errorf("tags = %v, want lower-cased and deduped [c2 cobaltstrike]", ip.Tags)
	}
	dom := find(inds, "evil.example")
	if dom == nil || dom.Type != models.TypeDomain || dom.MalwareFamily != "" || dom.Severity != models.SeverityLow {
		t.Errorf("domain not normalized (lower-case, no trailing dot, low severity at 40%% confidence): %+v", dom)
	}
	md5 := find(inds, "aabbccddeeff00112233445566778899")
	if md5 == nil || md5.Type != models.TypeMD5 || md5.ThreatType != models.ThreatMalwarePayload || md5.Severity != models.SeverityHigh {
		t.Errorf("md5 not normalized: %+v", md5)
	}
}

func TestParseThreatFoxExportErrorEnvelope(t *testing.T) {
	_, err := collector.ParseThreatFoxExport(strings.NewReader(`{"query_status":"illegal_auth_key"}`))
	if err == nil {
		t.Fatal("expected error for non-ok query_status")
	}
	if _, err := collector.ParseThreatFoxExport(strings.NewReader(`<html>blocked</html>`)); err == nil {
		t.Fatal("expected error for non-JSON body")
	}
}

func TestParseThreatFoxAPI(t *testing.T) {
	inds, err := collector.ParseThreatFoxAPI(strings.NewReader(`{"query_status":"ok","data":[
		{"ioc":"203.0.113.9:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"QakBot",
		 "confidence_level":90,"first_seen":"2026-09-24 08:00:00 UTC","last_seen":null,"tags":["QakBot","c2"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 1 || inds[0].Value != "203.0.113.9" || !inds[0].FirstSeen.Equal(time.Date(2026, 9, 24, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected API parse: %+v", inds)
	}
	if _, err := collector.ParseThreatFoxAPI(strings.NewReader(`{"query_status":"no_result"}`)); err == nil {
		t.Fatal("expected error for no_result")
	}
}

func TestParseURLhaus(t *testing.T) {
	inds, err := collector.ParseURLhausExport(strings.NewReader(`{
		"10": [{"dateadded":"2026-09-24 22:33:24 UTC","url":"http://203.0.113.5:4000/i","url_status":"online",
		        "last_online":"2026-09-24 23:00:00 UTC","threat":"malware_download","tags":["Mozi","elf"]}],
		"11": [{"dateadded":"2026-09-23 01:00:00 UTC","url":"https://bad.example/x.exe","url_status":"offline",
		        "last_online":null,"threat":"malware_download","tags":null}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 2 {
		t.Fatalf("got %d, want 2", len(inds))
	}
	on := find(inds, "http://203.0.113.5:4000/i")
	if on.Type != models.TypeURL || on.Severity != models.SeverityHigh || on.ThreatType != models.ThreatPayloadDelivery ||
		on.Confidence != 90 || on.Context.Status != "online" || strings.Join(on.Tags, ",") != "mozi,elf" {
		t.Errorf("unexpected online URL: %+v", on)
	}
	off := find(inds, "https://bad.example/x.exe")
	if off.Confidence != 70 || off.Tags != nil || !off.LastSeen.Equal(off.FirstSeen) {
		t.Errorf("unexpected offline URL: %+v", off)
	}

	api, err := collector.ParseURLhausAPI(strings.NewReader(`{"query_status":"ok","urls":[
		{"url":"http://198.51.100.3/bin.sh","url_status":"online","date_added":"2026-09-24 10:00:00 UTC","tags":["mirai"]}]}`))
	if err != nil || len(api) != 1 || api[0].FirstSeen.IsZero() {
		t.Fatalf("API parse: %v %+v", err, api)
	}
}

func TestParseCISAKEV(t *testing.T) {
	cves, inds, err := collector.ParseCISAKEV(strings.NewReader(`{"vulnerabilities":[
		{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Apache Log4j2 RCE ",
		 "dateAdded":"2021-12-10","shortDescription":"JNDI injection.","requiredAction":"Apply updates.","dueDate":"2021-12-24",
		 "knownRansomwareCampaignUse":"Known","notes":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228","cwes":["CWE-917"]},
		{"cveID":"CVE-2024-21413","vendorProject":"Microsoft","product":"Outlook","vulnerabilityName":"Outlook RCE",
		 "dateAdded":"2025-02-06","knownRansomwareCampaignUse":"Unknown"},
		{"cveID":"bogus","vendorProject":"X"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cves) != 2 || len(inds) != 2 {
		t.Fatalf("got %d cves / %d indicators, want 2/2", len(cves), len(inds))
	}
	if cves[0].VulnerabilityName != "Apache Log4j2 RCE" || cves[0].Vendor != "Apache" || cves[0].DueDate != "2021-12-24" {
		t.Errorf("unexpected CVE: %+v", cves[0])
	}
	log4j := inds[0]
	if log4j.ID != "ioc-cisa-cve-2021-44228" || log4j.Type != models.TypeCVE || log4j.Severity != models.SeverityCritical ||
		log4j.ThreatType != models.ThreatActivelyExploitedVuln || strings.Join(log4j.Tags, ",") != "kev,ransomware" {
		t.Errorf("unexpected KEV indicator: %+v", log4j)
	}
	if inds[1].Severity != models.SeverityHigh {
		t.Errorf("non-ransomware KEV severity = %s, want high", inds[1].Severity)
	}
	if _, _, err := collector.ParseCISAKEV(strings.NewReader(`{"vulnerabilities":[]}`)); err == nil {
		t.Error("expected error for empty catalog")
	}
}

// TestEmbeddedFallbackDatasets checks the offline dataset promised by the
// spec: ~100 IOCs and 20 CVEs, all valid against the contract enums.
func TestEmbeddedFallbackDatasets(t *testing.T) {
	collectors := collector.Defaults(http.DefaultClient, collector.Endpoints{}, "")
	iocs, cves := 0, 0
	for _, c := range collectors {
		res, err := c.Fallback()
		if err != nil {
			t.Fatalf("%s fallback: %v", c.Source(), err)
		}
		if len(res.Indicators) == 0 {
			t.Errorf("%s fallback is empty", c.Source())
		}
		for _, ind := range res.Indicators {
			if ind.Source != c.Source() {
				t.Errorf("%s: indicator %s has source %s", c.Source(), ind.ID, ind.Source)
			}
			if _, ok := models.ParseIndicatorType(string(ind.Type)); !ok {
				t.Errorf("%s: invalid type %q", ind.ID, ind.Type)
			}
			if _, ok := models.ParseSeverity(string(ind.Severity)); !ok {
				t.Errorf("%s: invalid severity %q", ind.ID, ind.Severity)
			}
			if ind.FirstSeen.IsZero() || ind.LastSeen.Before(ind.FirstSeen) {
				t.Errorf("%s: bad seen range %v..%v", ind.ID, ind.FirstSeen, ind.LastSeen)
			}
		}
		if c.Source() == models.SourceCISAKEV {
			cves += len(res.CVEs)
		} else {
			iocs += len(res.Indicators)
		}
	}
	if iocs < 90 || cves != 20 {
		t.Errorf("fallback has %d IOCs and %d CVEs, want ~100 and 20", iocs, cves)
	}
}

// feedServer serves fixture payloads the way the upstream feeds do.
func feedServer(t *testing.T, fail *atomic.Bool) *httptest.Server {
	t.Helper()
	files := map[string][]byte{
		"/kev.json":       fixture(t, "cisa_kev.json"),
		"/feodo.json":     fixture(t, "feodo.json"),
		"/urlhaus.json":   fixture(t, "urlhaus.json"),
		"/threatfox.json": fixture(t, "threatfox.json"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("User-Agent") == "" {
			http.Error(w, "missing user agent", http.StatusForbidden)
			return
		}
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func endpoints(base string) collector.Endpoints {
	return collector.Endpoints{
		CISAKEV:         base + "/kev.json",
		Feodo:           base + "/feodo.json",
		URLhausExport:   base + "/urlhaus.json",
		ThreatFoxExport: base + "/threatfox.json",
	}
}

func feedStatus(st store.Store, src models.Source) models.FeedStatus {
	for _, f := range st.GetStats().Feeds {
		if f.Name == src {
			return f
		}
	}
	return models.FeedStatus{}
}

func TestRunnerSyncsLiveFeeds(t *testing.T) {
	var fail atomic.Bool
	srv := feedServer(t, &fail)
	st := store.NewMemoryStore()
	r := collector.NewRunner(st, collector.Defaults(srv.Client(), endpoints(srv.URL), ""), collector.RunnerOptions{Logger: quietLogger()})

	if got := st.GetStats().Status; got != models.EngineInitializing {
		t.Errorf("status before first sync = %s, want initializing", got)
	}
	r.SyncAll(context.Background())

	stats := st.GetStats()
	if stats.Status != models.EngineOperational {
		t.Errorf("status = %s, want operational", stats.Status)
	}
	if stats.TotalCVEsIndexed != 20 || stats.TotalIndicatorsIndexed < 100 {
		t.Errorf("indexed %d CVEs / %d indicators", stats.TotalCVEsIndexed, stats.TotalIndicatorsIndexed)
	}
	wantOrder := []models.Source{models.SourceCISAKEV, models.SourceThreatFox, models.SourceURLhaus, models.SourceFeodo}
	for i, f := range stats.Feeds {
		if f.Name != wantOrder[i] || f.Status != models.FeedHealthy || f.LastSync == nil || f.Count == 0 {
			t.Errorf("feed %d = %+v", i, f)
		}
	}
	// Feodo and ThreatFox both report the CONTRACTS.md example IP.
	if got := st.Search("192.0.2.15"); len(got) != 2 {
		t.Errorf("Search(192.0.2.15) matched %d sources, want 2", len(got))
	}
}

func TestRunnerFallsBackToEmbeddedDataWhenOffline(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	srv := feedServer(t, &fail)
	st := store.NewMemoryStore()
	r := collector.NewRunner(st, collector.Defaults(srv.Client(), endpoints(srv.URL), ""), collector.RunnerOptions{Logger: quietLogger()})
	r.SyncAll(context.Background())

	stats := st.GetStats()
	if stats.Status != models.EngineDegraded {
		t.Errorf("status = %s, want degraded", stats.Status)
	}
	if stats.TotalCVEsIndexed != 20 || stats.TotalIndicatorsIndexed < 100 {
		t.Errorf("fallback indexed %d CVEs / %d indicators", stats.TotalCVEsIndexed, stats.TotalIndicatorsIndexed)
	}
	for _, f := range stats.Feeds {
		if f.Status != models.FeedDegraded || f.Count == 0 {
			t.Errorf("feed %+v, want degraded with embedded data", f)
		}
	}
}

func TestRunnerKeepsStaleDataWhenFeedFails(t *testing.T) {
	var fail atomic.Bool
	srv := feedServer(t, &fail)
	st := store.NewMemoryStore()
	r := collector.NewRunner(st, collector.Defaults(srv.Client(), endpoints(srv.URL), ""), collector.RunnerOptions{Logger: quietLogger()})
	r.SyncAll(context.Background())
	before := st.SourceCount(models.SourceURLhaus)

	fail.Store(true)
	r.SyncAll(context.Background())
	if got := st.SourceCount(models.SourceURLhaus); got != before {
		t.Errorf("URLhaus count changed %d -> %d after failed sync", before, got)
	}
	if f := feedStatus(st, models.SourceURLhaus); f.Status != models.FeedDegraded {
		t.Errorf("URLhaus status = %s, want degraded", f.Status)
	}

	fail.Store(false)
	r.SyncAll(context.Background())
	if f := feedStatus(st, models.SourceURLhaus); f.Status != models.FeedHealthy {
		t.Errorf("URLhaus status after recovery = %s, want healthy", f.Status)
	}
}

func TestRunnerOfflineMode(t *testing.T) {
	st := store.NewMemoryStore()
	// An unroutable client proves offline mode never touches the network.
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("network disabled")
	})}
	r := collector.NewRunner(st, collector.Defaults(client, collector.Endpoints{}, ""), collector.RunnerOptions{Offline: true, Logger: quietLogger()})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.Run(ctx) // returns after the single offline seed
	stats := st.GetStats()
	if stats.Status != models.EngineOffline || stats.TotalIndicatorsIndexed == 0 {
		t.Errorf("offline stats = %+v", stats)
	}
}

func TestThreatFoxUsesAPIWithAuthKey(t *testing.T) {
	var sawKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawKey.Store(r.Header.Get("Auth-Key"))
		if r.Method != http.MethodPost {
			http.Error(w, "want POST", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"query_status":"ok","data":[{"ioc":"evil.example","ioc_type":"domain","threat_type":"botnet_cc","confidence_level":80}]}`))
	}))
	defer srv.Close()
	tf := collector.NewThreatFox(srv.Client(), srv.URL, srv.URL+"/unused", "test-key")
	res, err := tf.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sawKey.Load() != "test-key" || res.Origin != srv.URL || len(res.Indicators) != 1 {
		t.Errorf("auth key %v, origin %s, %d indicators", sawKey.Load(), res.Origin, len(res.Indicators))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFutureTimestampsAreClamped(t *testing.T) {
	inds, err := collector.ParseURLhausExport(strings.NewReader(`{"1": [{"dateadded":"2099-01-01 00:00:00 UTC",
		"url":"http://future.example/x","url_status":"online","last_online":"2099-01-02 00:00:00 UTC"}]}`))
	if err != nil || len(inds) != 1 {
		t.Fatalf("parse: %v %d", err, len(inds))
	}
	if now := time.Now(); inds[0].LastSeen.After(now) || inds[0].FirstSeen.After(now) {
		t.Errorf("future timestamps not clamped: %v..%v", inds[0].FirstSeen, inds[0].LastSeen)
	}
}
