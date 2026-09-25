package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"voti-engine/internal/models"
)

const (
	// DefaultThreatFoxExportURL is the public, unauthenticated recent-IOC export.
	DefaultThreatFoxExportURL = "https://threatfox.abuse.ch/export/json/recent/"
	// DefaultThreatFoxAPIURL requires an abuse.ch Auth-Key.
	DefaultThreatFoxAPIURL = "https://threatfox-api.abuse.ch/api/v1/"
)

// ThreatFox collects malware IOCs from abuse.ch ThreatFox.
type ThreatFox struct {
	client    *http.Client
	apiURL    string
	exportURL string
	authKey   string
}

// NewThreatFox returns a ThreatFox collector. When authKey is set the API
// (get_iocs, last day) is tried first, falling back to the bulk export.
func NewThreatFox(client *http.Client, apiURL, exportURL, authKey string) *ThreatFox {
	return &ThreatFox{client: client, apiURL: apiURL, exportURL: exportURL, authKey: authKey}
}

// Source implements Collector.
func (t *ThreatFox) Source() models.Source { return models.SourceThreatFox }

// Collect implements Collector.
func (t *ThreatFox) Collect(ctx context.Context) (Result, error) {
	var apiErr error
	if t.authKey != "" {
		inds, err := t.collectAPI(ctx)
		if err == nil {
			return Result{Indicators: inds, Origin: t.apiURL}, nil
		}
		apiErr = fmt.Errorf("ThreatFox API: %w", err)
	}
	body, err := get(ctx, t.client, t.exportURL)
	if err != nil {
		return Result{}, errors.Join(apiErr, err)
	}
	defer body.Close()
	inds, err := ParseThreatFoxExport(body)
	if err != nil {
		return Result{}, errors.Join(apiErr, err)
	}
	return Result{Indicators: inds, Origin: t.exportURL}, nil
}

func (t *ThreatFox) collectAPI(ctx context.Context) ([]*models.Indicator, error) {
	payload := []byte(`{"query":"get_iocs","days":1}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.apiURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Auth-Key", t.authKey)
	body, err := fetch(t.client, req)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseThreatFoxAPI(body)
}

// Fallback implements Collector.
func (t *ThreatFox) Fallback() (Result, error) {
	return parseFixture("threatfox.json", ParseThreatFoxExport)
}

// threatFoxEntry covers both the bulk export (ioc_value, *_utc) and the API
// (ioc, first_seen/last_seen) field names.
type threatFoxEntry struct {
	IOCValue         string   `json:"ioc_value"`
	IOC              string   `json:"ioc"`
	IOCType          string   `json:"ioc_type"`
	ThreatType       string   `json:"threat_type"`
	MalwarePrintable string   `json:"malware_printable"`
	ConfidenceLevel  int      `json:"confidence_level"`
	FirstSeenUTC     string   `json:"first_seen_utc"`
	LastSeenUTC      string   `json:"last_seen_utc"`
	FirstSeen        string   `json:"first_seen"`
	LastSeen         string   `json:"last_seen"`
	Tags             flexTags `json:"tags"`
}

// ParseThreatFoxExport parses the export/json/recent bulk export ({"<id>": [entry]}).
func ParseThreatFoxExport(r io.Reader) ([]*models.Indicator, error) {
	p := newThreatFoxParser()
	if err := decodeKeyedExport(r, p.add); err != nil {
		return nil, fmt.Errorf("decode ThreatFox export: %w", err)
	}
	return p.out, nil
}

// ParseThreatFoxAPI parses a get_iocs API response.
func ParseThreatFoxAPI(r io.Reader) ([]*models.Indicator, error) {
	var resp struct {
		QueryStatus string           `json:"query_status"`
		Data        []threatFoxEntry `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode ThreatFox API response: %w", err)
	}
	if resp.QueryStatus != "ok" {
		return nil, fmt.Errorf("%w: %q", errQueryStatus, resp.QueryStatus)
	}
	p := newThreatFoxParser()
	for i := range resp.Data {
		p.add(&resp.Data[i])
	}
	return p.out, nil
}

type threatFoxParser struct {
	in  *interner
	now time.Time
	out []*models.Indicator
}

func newThreatFoxParser() *threatFoxParser {
	return &threatFoxParser{in: newInterner(), now: time.Now().UTC().Truncate(time.Second)}
}

func (p *threatFoxParser) add(e *threatFoxEntry) {
	raw := strings.TrimSpace(e.IOCValue)
	if raw == "" {
		raw = strings.TrimSpace(e.IOC)
	}
	typ, value, port, ok := normalizeThreatFoxIOC(e.IOCType, raw)
	if !ok {
		return
	}
	confidence := clampConfidence(e.ConfidenceLevel)
	threatType, severity, extra := classifyThreatFox(e.ThreatType, confidence)
	family := strings.TrimSpace(e.MalwarePrintable)
	if strings.EqualFold(family, "Unknown malware") {
		family = ""
	}
	first := parseTime(e.FirstSeenUTC)
	if first.IsZero() {
		first = parseTime(e.FirstSeen)
	}
	last := parseTime(e.LastSeenUTC)
	if last.IsZero() {
		last = parseTime(e.LastSeen)
	}
	first, last = seenRange(first, last, p.now)
	p.out = append(p.out, &models.Indicator{
		ID:            models.IndicatorID(models.SourceThreatFox, typ, value),
		Value:         value,
		Type:          typ,
		ThreatType:    p.in.str(threatType),
		MalwareFamily: p.in.str(family),
		Confidence:    confidence,
		Severity:      severity,
		Source:        models.SourceThreatFox,
		FirstSeen:     first,
		LastSeen:      last,
		Tags:          p.in.tags(extra, e.Tags),
		Context:       models.IndicatorContext{Port: port},
	})
}

// normalizeThreatFoxIOC maps a ThreatFox IOC onto the contract type enum.
// ip:port values are split so the value is the bare IP. Types outside the
// contract (e.g. sha1_hash) are rejected.
func normalizeThreatFoxIOC(iocType, raw string) (models.IndicatorType, string, int, bool) {
	switch strings.ToLower(strings.TrimSpace(iocType)) {
	case "ip:port":
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			host, portStr = raw, ""
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", "", 0, false
		}
		addr = addr.Unmap()
		port, _ := strconv.Atoi(portStr)
		if addr.Is6() {
			return models.TypeIPv6, addr.String(), port, true
		}
		return models.TypeIPv4, addr.String(), port, true
	case "domain":
		d := strings.TrimSuffix(strings.ToLower(raw), ".")
		if d == "" || strings.ContainsAny(d, " /\t") {
			return "", "", 0, false
		}
		return models.TypeDomain, d, 0, true
	case "url":
		if strings.ContainsAny(raw, " \t\r\n") {
			return "", "", 0, false
		}
		return models.TypeURL, raw, 0, true
	case "md5_hash":
		h := strings.ToLower(raw)
		return models.TypeMD5, h, 0, len(h) == 32 && isHex(h)
	case "sha256_hash":
		h := strings.ToLower(raw)
		return models.TypeSHA256, h, 0, len(h) == 64 && isHex(h)
	}
	return "", "", 0, false
}

// classifyThreatFox maps a ThreatFox threat_type to the normalized threat
// type, a severity (downgraded one level below 50% confidence) and extra tags.
func classifyThreatFox(threatType string, confidence int) (string, models.Severity, []string) {
	var (
		normalized string
		severity   models.Severity
		extra      []string
	)
	switch tt := strings.ToLower(strings.TrimSpace(threatType)); tt {
	case "botnet_cc":
		normalized, extra = models.ThreatBotnetC2, []string{"c2"}
		severity = models.SeverityHigh
		if confidence >= 75 {
			severity = models.SeverityCritical
		}
	case "payload_delivery", "payload":
		normalized = models.ThreatPayloadDelivery
		if tt == "payload" {
			normalized = models.ThreatMalwarePayload
		}
		severity = models.SeverityMedium
		if confidence >= 75 {
			severity = models.SeverityHigh
		}
	default:
		normalized, severity = tt, models.SeverityMedium
	}
	if confidence < 50 {
		switch severity {
		case models.SeverityCritical:
			severity = models.SeverityHigh
		case models.SeverityHigh:
			severity = models.SeverityMedium
		case models.SeverityMedium:
			severity = models.SeverityLow
		}
	}
	return normalized, severity, extra
}
