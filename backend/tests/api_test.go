package tests

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"voti-engine/internal/api"
	"voti-engine/internal/collector"
	"voti-engine/internal/enrichment"
	"voti-engine/internal/store"
	"voti-engine/internal/triage"
)

// newAPI serves the router over a store seeded with the embedded datasets.
func newAPI(t *testing.T) *httptest.Server {
	t.Helper()
	st := store.NewMemoryStore()
	r := collector.NewRunner(st, collector.Defaults(http.DefaultClient, collector.Endpoints{}, ""),
		collector.RunnerOptions{Offline: true, Logger: quietLogger()})
	r.SyncAll(context.Background())
	srv := httptest.NewServer(api.NewRouter(st, api.Options{
		AllowedOrigins: []string{"http://localhost:3000", "http://127.0.0.1:3000"},
		Logger:         quietLogger(),
		// Same enrichers as cmd/server, in keyless mode (no network).
		Triage: triage.NewService(st, triage.Options{Logger: quietLogger(), Enrichers: []enrichment.Enricher{
			enrichment.NewAbuseIPDB(http.DefaultClient, "", ""),
			enrichment.NewOTX(http.DefaultClient, "", ""),
			enrichment.NewGeoIP(http.DefaultClient, false, ""),
		}}),
	}))
	t.Cleanup(srv.Close)
	return srv
}

func getJSON(t *testing.T, srv *httptest.Server, path string, wantStatus int) map[string]any {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("GET %s = %d, want %d: %s", path, resp.StatusCode, wantStatus, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("GET %s Content-Type = %q", path, ct)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("GET %s: invalid JSON: %v", path, err)
	}
	return out
}

// assertKeys checks that obj has exactly the contract's field set.
func assertKeys(t *testing.T, what string, obj any, want ...string) {
	t.Helper()
	m, ok := obj.(map[string]any)
	if !ok {
		t.Fatalf("%s is %T, want object", what, obj)
	}
	var got []string
	for k := range m {
		got = append(got, k)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s keys = %v, want %v", what, got, want)
	}
}

func TestHealth(t *testing.T) {
	body := getJSON(t, newAPI(t), "/api/v1/health", http.StatusOK)
	assertKeys(t, "health", body, "status", "timestamp")
	if body["status"] != "ok" {
		t.Errorf("status = %v", body["status"])
	}
}

func TestStatsMatchesContract(t *testing.T) {
	body := getJSON(t, newAPI(t), "/api/v1/stats", http.StatusOK)
	assertKeys(t, "EngineStats", body, "status", "uptime_seconds", "memory_allocated_mb", "goroutines_active",
		"total_indicators_indexed", "total_cves_indexed", "feeds")
	if body["status"] != "offline" {
		t.Errorf("status = %v, want offline (embedded data)", body["status"])
	}
	if mb := body["memory_allocated_mb"].(float64); mb <= 0 || mb >= 25 {
		t.Errorf("memory_allocated_mb = %v, want within (0, 25)", mb)
	}
	if body["total_indicators_indexed"].(float64) < 100 || body["total_cves_indexed"].(float64) != 20 {
		t.Errorf("counts = %v / %v", body["total_indicators_indexed"], body["total_cves_indexed"])
	}
	feeds := body["feeds"].([]any)
	var names []string
	for _, f := range feeds {
		assertKeys(t, "FeedStatus", f, "name", "status", "last_sync", "count", "sync_duration_ms")
		names = append(names, f.(map[string]any)["name"].(string))
	}
	if want := []string{"cisa_kev", "threatfox", "urlhaus", "feodo_tracker"}; !slices.Equal(names, want) {
		t.Errorf("feeds = %v, want %v", names, want)
	}
}

func TestIndicatorsMatchContract(t *testing.T) {
	srv := newAPI(t)
	body := getJSON(t, srv, "/api/v1/indicators?limit=5", http.StatusOK)
	assertKeys(t, "indicators page", body, "total", "page", "limit", "indicators")
	if body["page"].(float64) != 1 || body["limit"].(float64) != 5 {
		t.Errorf("page/limit = %v/%v", body["page"], body["limit"])
	}
	list := body["indicators"].([]any)
	if len(list) != 5 {
		t.Fatalf("got %d indicators, want 5", len(list))
	}
	for _, item := range list {
		assertKeys(t, "Indicator", item, "id", "value", "type", "threat_type", "malware_family", "confidence",
			"severity", "source", "first_seen", "last_seen", "tags", "context")
		if _, ok := item.(map[string]any)["tags"].([]any); !ok {
			t.Errorf("tags must be an array, got %T", item.(map[string]any)["tags"])
		}
	}

	// The CONTRACTS.md example indicator.
	body = getJSON(t, srv, "/api/v1/indicators?search=192.0.2.15&type=ipv4", http.StatusOK)
	var feodo map[string]any
	for _, item := range body["indicators"].([]any) {
		if m := item.(map[string]any); m["source"] == "feodo_tracker" {
			feodo = m
		}
	}
	if feodo == nil || feodo["id"] != "ioc-feodo-192-0-2-15" || feodo["malware_family"] != "QakBot" || feodo["severity"] != "critical" {
		t.Fatalf("contract example indicator = %v", feodo)
	}
	ctx := feodo["context"].(map[string]any)
	if ctx["port"] != 443.0 || ctx["asn"] != "AS13335" || ctx["country"] != "US" {
		t.Errorf("context = %v", ctx)
	}
}

func TestIndicatorsFiltering(t *testing.T) {
	srv := newAPI(t)
	for _, tc := range []struct {
		query, field, want string
	}{
		{"type=url", "type", "url"},
		{"type=hash_sha256", "type", "sha256"},
		{"severity=CRITICAL", "severity", "critical"},
	} {
		body := getJSON(t, srv, "/api/v1/indicators?limit=200&"+tc.query, http.StatusOK)
		list := body["indicators"].([]any)
		if len(list) == 0 {
			t.Errorf("%s returned nothing", tc.query)
		}
		for _, item := range list {
			if got := item.(map[string]any)[tc.field]; got != tc.want {
				t.Errorf("%s: %s = %v", tc.query, tc.field, got)
			}
		}
	}
	body := getJSON(t, srv, "/api/v1/indicators?limit=500", http.StatusOK)
	if body["limit"].(float64) != 200 {
		t.Errorf("limit not clamped to 200: %v", body["limit"])
	}
	body = getJSON(t, srv, "/api/v1/indicators?page=1000", http.StatusOK)
	if list := body["indicators"].([]any); len(list) != 0 {
		t.Errorf("out-of-range page returned %d items", len(list))
	}
}

func TestKEV(t *testing.T) {
	srv := newAPI(t)
	body := getJSON(t, srv, "/api/v1/cve/kev", http.StatusOK)
	assertKeys(t, "kev list", body, "total", "cves")
	cves := body["cves"].([]any)
	if body["total"].(float64) != 20 || len(cves) != 20 {
		t.Fatalf("total %v, len %d", body["total"], len(cves))
	}
	assertKeys(t, "CVEItem", cves[0], "cve_id", "vendor", "product", "vulnerability_name", "date_added",
		"short_description", "required_action", "due_date", "known_ransomware_campaign_use", "notes")

	body = getJSON(t, srv, "/api/v1/cve/kev?vendor=Microsoft&search=outlook&limit=1", http.StatusOK)
	cves = body["cves"].([]any)
	if len(cves) != 1 || cves[0].(map[string]any)["cve_id"] != "CVE-2024-21413" {
		t.Errorf("filtered KEV = %v", cves)
	}
}

func TestErrorResponses(t *testing.T) {
	srv := newAPI(t)
	for _, tc := range []struct {
		path   string
		status int
		code   string
	}{
		{"/api/v1/indicators?page=0", 400, "BAD_REQUEST"},
		{"/api/v1/indicators?page=abc", 400, "BAD_REQUEST"},
		{"/api/v1/indicators?limit=-1", 400, "BAD_REQUEST"},
		{"/api/v1/indicators?type=sha1", 400, "BAD_REQUEST"},
		{"/api/v1/indicators?severity=urgent", 400, "BAD_REQUEST"},
		{"/api/v1/indicators?search=" + strings.Repeat("a", 300), 400, "BAD_REQUEST"},
		{"/api/v1/cve/kev?limit=x", 400, "BAD_REQUEST"},
		{"/api/v1/unknown", 404, "NOT_FOUND"},
	} {
		body := getJSON(t, srv, tc.path, tc.status)
		assertKeys(t, "error "+tc.path, body, "error", "code", "message", "timestamp")
		if body["error"] != true || body["code"] != tc.code {
			t.Errorf("%s: %v", tc.path, body)
		}
	}

	resp, err := http.Post(srv.URL+"/api/v1/stats", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(resp.Header.Get("Allow"), "GET") {
		t.Errorf("POST /stats = %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

func TestCORS(t *testing.T) {
	srv := newAPI(t)
	req, _ := http.NewRequest(http.MethodOptions, srv.URL+"/api/v1/indicators", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "Content-Type")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := resp.Header
	if resp.StatusCode != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
		t.Errorf("preflight = %d, allow-origin %q", resp.StatusCode, h.Get("Access-Control-Allow-Origin"))
	}
	for _, want := range []string{"GET", "POST", "OPTIONS"} {
		if !strings.Contains(h.Get("Access-Control-Allow-Methods"), want) {
			t.Errorf("Allow-Methods %q missing %s", h.Get("Access-Control-Allow-Methods"), want)
		}
	}
	for _, want := range []string{"Content-Type", "Authorization", "X-Requested-With"} {
		if !strings.Contains(h.Get("Access-Control-Allow-Headers"), want) {
			t.Errorf("Allow-Headers %q missing %s", h.Get("Access-Control-Allow-Headers"), want)
		}
	}

	for origin, allowed := range map[string]bool{"http://127.0.0.1:3000": true, "http://evil.example": false} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/health", nil)
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("Access-Control-Allow-Origin") != ""; got != allowed {
			t.Errorf("origin %s allowed = %v, want %v", origin, got, allowed)
		}
	}
}

func TestLookupMatchesContract(t *testing.T) {
	srv := newAPI(t)
	body := getJSON(t, srv, "/api/v1/lookup?ioc=192.0.2.15", http.StatusOK)
	assertKeys(t, "TriageVerdict", body, "query", "detected_type", "verdict", "composite_score", "defanged",
		"first_detected", "last_detected", "threat_categories", "associated_malware", "matched_feeds",
		"enrichment", "defensive_artifacts")
	if body["verdict"] != "MALICIOUS" || body["defanged"] != "192[.]0[.]2[.]15" || body["detected_type"] != "ipv4" {
		t.Errorf("verdict %v defanged %v type %v", body["verdict"], body["defanged"], body["detected_type"])
	}
	feeds := body["matched_feeds"].([]any)
	if len(feeds) != 2 {
		t.Fatalf("matched_feeds = %v, want Feodo + ThreatFox", feeds)
	}
	assertKeys(t, "MatchedFeed", feeds[0], "feed", "confidence", "details")
	enr := body["enrichment"].(map[string]any)
	assertKeys(t, "geo", enr["geo"], "country", "country_code", "asn", "org")
	abuse := enr["abuseipdb"].(map[string]any)
	if _, ok := abuse["note"]; !ok {
		t.Errorf("demo AbuseIPDB data must carry a note: %v", abuse)
	}
	assertKeys(t, "defensive_artifacts", body["defensive_artifacts"], "suricata_rule", "iptables_command", "incident_summary_md")

	unknown := getJSON(t, srv, "/api/v1/lookup?ioc=hxxps://nothing-here[.]example/x", http.StatusOK)
	if unknown["verdict"] != "UNKNOWN" || unknown["first_detected"] != nil || len(unknown["matched_feeds"].([]any)) != 0 {
		t.Errorf("unknown lookup = %v", unknown)
	}
	for _, path := range []string{"/api/v1/lookup", "/api/v1/lookup?ioc=%20", "/api/v1/lookup?ioc=not-an-ioc"} {
		e := getJSON(t, srv, path, http.StatusBadRequest)
		if e["code"] != "BAD_REQUEST" {
			t.Errorf("%s: %v", path, e)
		}
	}
}

func TestDefangEndpoint(t *testing.T) {
	srv := newAPI(t)
	resp, err := http.Post(srv.URL+"/api/v1/defang", "application/json",
		strings.NewReader(`{"values": ["https://evil.com", "1.1.1.1", "hxxp://already[.]defanged", "CVE-2024-21413"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Defanged []string `json:"defanged"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d err %v", resp.StatusCode, err)
	}
	want := []string{"hxxps://evil[.]com", "1[.]1[.]1[.]1", "hxxp://already[.]defanged", "CVE-2024-21413"}
	if !slices.Equal(out.Defanged, want) {
		t.Errorf("defanged = %v, want %v", out.Defanged, want)
	}

	for body, status := range map[string]int{
		`{}`:                     400,
		`not json`:               400,
		`{"values": "x"}`:        400,
		`{"values": []} {"x":1}`: 400,
		`{"values": ["` + strings.Repeat("a", 2<<20) + `"]}`: 413,
	} {
		resp, err := http.Post(srv.URL+"/api/v1/defang", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("body %.30q: status %d, want %d", body, resp.StatusCode, status)
		}
	}
}

func TestIndicatorSourceAndThreatTypeFilters(t *testing.T) {
	srv := newAPI(t)
	body := getJSON(t, srv, "/api/v1/indicators?limit=200&source=threatfox&threat_type=botnet_c2", http.StatusOK)
	list := body["indicators"].([]any)
	if len(list) == 0 {
		t.Fatal("no ThreatFox C2 indicators")
	}
	for _, item := range list {
		m := item.(map[string]any)
		if m["source"] != "threatfox" || m["threat_type"] != "botnet_c2" {
			t.Errorf("filter leak: %v %v", m["source"], m["threat_type"])
		}
	}
	getJSON(t, srv, "/api/v1/indicators?source=pastebin", http.StatusBadRequest)
}

func TestTopMalware(t *testing.T) {
	body := getJSON(t, newAPI(t), "/api/v1/malware/top?limit=3", http.StatusOK)
	assertKeys(t, "malware top", body, "total", "families")
	fams := body["families"].([]any)
	if len(fams) != 3 || body["total"].(float64) < 50 {
		t.Fatalf("families = %v total %v", fams, body["total"])
	}
	prev := 1e9
	for _, f := range fams {
		assertKeys(t, "family", f, "name", "count")
		c := f.(map[string]any)["count"].(float64)
		if c > prev {
			t.Error("families not sorted by count desc")
		}
		prev = c
	}
}
