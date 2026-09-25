package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"voti-engine/internal/models"
)

const (
	// DefaultURLhausExportURL is the public, unauthenticated recent-URLs export.
	DefaultURLhausExportURL = "https://urlhaus.abuse.ch/downloads/json_recent/"
	// DefaultURLhausAPIURL requires an abuse.ch Auth-Key.
	DefaultURLhausAPIURL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
)

// URLhaus collects malware distribution URLs from abuse.ch URLhaus.
type URLhaus struct {
	client    *http.Client
	apiURL    string
	exportURL string
	authKey   string
}

// NewURLhaus returns a URLhaus collector. When authKey is set the API is
// tried first, falling back to the bulk export.
func NewURLhaus(client *http.Client, apiURL, exportURL, authKey string) *URLhaus {
	return &URLhaus{client: client, apiURL: apiURL, exportURL: exportURL, authKey: authKey}
}

// Source implements Collector.
func (u *URLhaus) Source() models.Source { return models.SourceURLhaus }

// Collect implements Collector.
func (u *URLhaus) Collect(ctx context.Context) (Result, error) {
	var apiErr error
	if u.authKey != "" {
		inds, err := u.collectAPI(ctx)
		if err == nil {
			return Result{Indicators: inds, Origin: u.apiURL}, nil
		}
		apiErr = fmt.Errorf("URLhaus API: %w", err)
	}
	body, err := get(ctx, u.client, u.exportURL)
	if err != nil {
		return Result{}, errors.Join(apiErr, err)
	}
	defer body.Close()
	inds, err := ParseURLhausExport(body)
	if err != nil {
		return Result{}, errors.Join(apiErr, err)
	}
	return Result{Indicators: inds, Origin: u.exportURL}, nil
}

func (u *URLhaus) collectAPI(ctx context.Context) ([]*models.Indicator, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-Key", u.authKey)
	body, err := fetch(u.client, req)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseURLhausAPI(body)
}

// Fallback implements Collector.
func (u *URLhaus) Fallback() (Result, error) {
	return parseFixture("urlhaus.json", ParseURLhausExport)
}

// urlhausEntry covers both the bulk export (dateadded) and the API (date_added).
type urlhausEntry struct {
	URL        string   `json:"url"`
	URLStatus  string   `json:"url_status"`
	DateAdded  string   `json:"dateadded"`
	DateAdded2 string   `json:"date_added"`
	LastOnline string   `json:"last_online"`
	Tags       flexTags `json:"tags"`
}

// ParseURLhausExport parses the json_recent bulk export ({"<id>": [entry]}).
func ParseURLhausExport(r io.Reader) ([]*models.Indicator, error) {
	p := newURLhausParser()
	if err := decodeKeyedExport(r, p.add); err != nil {
		return nil, fmt.Errorf("decode URLhaus export: %w", err)
	}
	return p.out, nil
}

// ParseURLhausAPI parses a /v1/urls/recent/ API response.
func ParseURLhausAPI(r io.Reader) ([]*models.Indicator, error) {
	var resp struct {
		QueryStatus string         `json:"query_status"`
		URLs        []urlhausEntry `json:"urls"`
	}
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode URLhaus API response: %w", err)
	}
	if resp.QueryStatus != "ok" {
		return nil, fmt.Errorf("%w: %q", errQueryStatus, resp.QueryStatus)
	}
	p := newURLhausParser()
	for i := range resp.URLs {
		p.add(&resp.URLs[i])
	}
	return p.out, nil
}

type urlhausParser struct {
	in  *interner
	now time.Time
	out []*models.Indicator
}

func newURLhausParser() *urlhausParser {
	return &urlhausParser{in: newInterner(), now: time.Now().UTC().Truncate(time.Second)}
}

func (p *urlhausParser) add(e *urlhausEntry) {
	u := strings.TrimSpace(e.URL)
	if u == "" || strings.ContainsAny(u, " \t\r\n") {
		return
	}
	status := strings.ToLower(strings.TrimSpace(e.URLStatus))
	confidence := 70
	if status == "online" {
		confidence = 90
	}
	added := parseTime(e.DateAdded)
	if added.IsZero() {
		added = parseTime(e.DateAdded2)
	}
	first, last := seenRange(added, parseTime(e.LastOnline), p.now)
	p.out = append(p.out, &models.Indicator{
		ID:         models.IndicatorID(models.SourceURLhaus, models.TypeURL, u),
		Value:      u,
		Type:       models.TypeURL,
		ThreatType: models.ThreatPayloadDelivery,
		Confidence: confidence,
		Severity:   models.SeverityHigh,
		Source:     models.SourceURLhaus,
		FirstSeen:  first,
		LastSeen:   last,
		Tags:       p.in.tags(nil, e.Tags),
		Context:    models.IndicatorContext{Status: p.in.str(status)},
	})
}
