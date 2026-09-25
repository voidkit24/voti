package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"voti-engine/internal/models"
)

// DefaultOTXURL is the AlienVault OTX DirectConnect API base.
const DefaultOTXURL = "https://otx.alienvault.com/api/v1"

// maxPulseNames bounds how many pulse titles are returned per IOC.
const maxPulseNames = 5

// OTX enriches any IOC type with AlienVault OTX pulse references. It is
// inactive (adds nothing) without an API key.
type OTX struct {
	key     string
	baseURL string
	client  *http.Client
	cache   *Cache[*models.OTXInfo]
	limiter *Limiter
}

// NewOTX returns an OTX enricher limited to a burst of 10, then one call
// every 2 seconds, with a 6-hour cache.
func NewOTX(client *http.Client, apiKey, baseURL string) *OTX {
	if baseURL == "" {
		baseURL = DefaultOTXURL
	}
	return &OTX{
		key: apiKey, baseURL: baseURL, client: client,
		cache:   NewCache[*models.OTXInfo](2048, DefaultCacheTTL),
		limiter: NewLimiter(10, 2*time.Second),
	}
}

// Name implements Enricher.
func (o *OTX) Name() string { return "alienvault_otx" }

// otxSection maps IOC types to OTX indicator sections.
var otxSection = map[models.IndicatorType]string{
	models.TypeIPv4: "IPv4", models.TypeIPv6: "IPv6", models.TypeDomain: "domain",
	models.TypeURL: "url", models.TypeSHA256: "file", models.TypeMD5: "file", models.TypeCVE: "cve",
}

// Enrich implements Enricher.
func (o *OTX) Enrich(ctx context.Context, q Query, out *models.Enrichment) error {
	section, ok := otxSection[q.Type]
	if o.key == "" || !ok {
		return nil
	}
	if (q.Type == models.TypeIPv4 || q.Type == models.TypeIPv6) && !isPublicIP(q.Value) {
		return nil
	}
	key := section + "|" + q.Value
	if v, ok := o.cache.Get(key); ok {
		out.OTX = v
		return nil
	}
	if !o.limiter.Allow() {
		return ErrRateLimited
	}
	info, err := o.general(ctx, section, q.Value)
	if err != nil {
		return err
	}
	o.cache.Put(key, info)
	out.OTX = info
	return nil
}

func (o *OTX) general(ctx context.Context, section, value string) (*models.OTXInfo, error) {
	u := o.baseURL + "/indicators/" + section + "/" + url.PathEscape(value) + "/general"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-OTX-API-KEY", o.key)
	req.Header.Set("Accept", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return &models.OTXInfo{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("OTX %s lookup: status %s", section, resp.Status)
	}
	var body struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name string `json:"name"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode OTX response: %w", err)
	}
	info := &models.OTXInfo{PulseCount: body.PulseInfo.Count}
	for _, p := range body.PulseInfo.Pulses {
		if len(info.Pulses) == maxPulseNames {
			break
		}
		if p.Name != "" {
			info.Pulses = append(info.Pulses, p.Name)
		}
	}
	return info, nil
}
