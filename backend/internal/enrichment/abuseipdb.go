package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"time"

	"voti-engine/internal/models"
)

// DefaultAbuseIPDBURL is the AbuseIPDB v2 API base.
const DefaultAbuseIPDBURL = "https://api.abuseipdb.com/api/v2"

// DemoAbuseNote marks synthetic AbuseIPDB data.
const DemoAbuseNote = "Demo enrichment (configure ABUSEIPDB_API_KEY for live data)"

// AbuseIPDB enriches IP addresses with AbuseIPDB v2 /check reputation.
// Without an API key it returns clearly labelled demo data that never
// affects scoring.
type AbuseIPDB struct {
	key     string
	baseURL string
	client  *http.Client
	cache   *Cache[*models.AbuseIPDBInfo]
	limiter *Limiter
}

// NewAbuseIPDB returns an AbuseIPDB enricher. The free tier allows 1,000
// checks per day, so live calls are limited to a burst of 10, then one
// every 90 seconds, on top of the 6-hour cache.
func NewAbuseIPDB(client *http.Client, apiKey, baseURL string) *AbuseIPDB {
	if baseURL == "" {
		baseURL = DefaultAbuseIPDBURL
	}
	return &AbuseIPDB{
		key: apiKey, baseURL: baseURL, client: client,
		cache:   NewCache[*models.AbuseIPDBInfo](2048, DefaultCacheTTL),
		limiter: NewLimiter(10, 90*time.Second),
	}
}

// Name implements Enricher.
func (a *AbuseIPDB) Name() string { return "abuseipdb" }

// Live reports whether an API key is configured.
func (a *AbuseIPDB) Live() bool { return a.key != "" }

// Enrich implements Enricher.
func (a *AbuseIPDB) Enrich(ctx context.Context, q Query, out *models.Enrichment) error {
	if q.Type != models.TypeIPv4 && q.Type != models.TypeIPv6 {
		return nil
	}
	if a.key == "" {
		out.AbuseIPDB = demoAbuse(q)
		return nil
	}
	if !isPublicIP(q.Value) {
		return nil
	}
	if v, ok := a.cache.Get(q.Value); ok {
		out.AbuseIPDB = v
		return nil
	}
	if !a.limiter.Allow() {
		return ErrRateLimited
	}
	info, err := a.check(ctx, q.Value)
	if err != nil {
		return err
	}
	a.cache.Put(q.Value, info)
	out.AbuseIPDB = info
	return nil
}

func (a *AbuseIPDB) check(ctx context.Context, ip string) (*models.AbuseIPDBInfo, error) {
	u := a.baseURL + "/check?" + url.Values{"ipAddress": {ip}, "maxAgeInDays": {"90"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Key", a.key)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("AbuseIPDB check: status %s", resp.Status)
	}
	var body struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			TotalReports         int    `json:"totalReports"`
			LastReportedAt       string `json:"lastReportedAt"`
			CountryCode          string `json:"countryCode"`
			ISP                  string `json:"isp"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode AbuseIPDB response: %w", err)
	}
	info := &models.AbuseIPDBInfo{
		AbuseConfidenceScore: body.Data.AbuseConfidenceScore,
		TotalReports:         body.Data.TotalReports,
		CountryCode:          body.Data.CountryCode,
		ISP:                  body.Data.ISP,
		Live:                 true,
	}
	if t, err := time.Parse(time.RFC3339, body.Data.LastReportedAt); err == nil {
		t = t.UTC()
		info.LastReportedAt = &t
	}
	return info, nil
}

// demoAbuse returns deterministic synthetic data: feed-listed IPs look
// reported, unlisted IPs look clean, so the demo never contradicts the
// local verdict.
func demoAbuse(q Query) *models.AbuseIPDBInfo {
	info := &models.AbuseIPDBInfo{Note: DemoAbuseNote}
	if len(q.Local) == 0 {
		return info
	}
	h := fnv.New32a()
	h.Write([]byte(q.Value))
	n := h.Sum32()
	info.AbuseConfidenceScore = 60 + int(n%36)
	info.TotalReports = 5 + int(n/36%60)
	last := q.Local[0].LastSeen.Add(-time.Duration(n%48) * time.Hour).UTC()
	info.LastReportedAt = &last
	return info
}
