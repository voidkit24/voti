package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"voti-engine/internal/models"
)

// DefaultFeodoURL is the public Feodo Tracker botnet C2 blocklist.
const DefaultFeodoURL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

// bankingTrojans are Feodo families additionally tagged "banking_trojan".
var bankingTrojans = map[string]bool{
	"qakbot": true, "dridex": true, "trickbot": true, "emotet": true, "icedid": true,
}

// Feodo collects the abuse.ch Feodo Tracker C2 IP blocklist.
type Feodo struct {
	client *http.Client
	url    string
}

// NewFeodo returns a Feodo Tracker collector fetching url.
func NewFeodo(client *http.Client, url string) *Feodo {
	return &Feodo{client: client, url: url}
}

// Source implements Collector.
func (f *Feodo) Source() models.Source { return models.SourceFeodo }

// Collect implements Collector.
func (f *Feodo) Collect(ctx context.Context) (Result, error) {
	body, err := get(ctx, f.client, f.url)
	if err != nil {
		return Result{}, err
	}
	defer body.Close()
	inds, err := ParseFeodo(body)
	return Result{Indicators: inds, Origin: f.url}, err
}

// Fallback implements Collector.
func (f *Feodo) Fallback() (Result, error) { return parseFixture("feodo.json", ParseFeodo) }

type feodoEntry struct {
	IPAddress  string `json:"ip_address"`
	Port       int    `json:"port"`
	Status     string `json:"status"`
	ASNumber   int    `json:"as_number"`
	ASName     string `json:"as_name"`
	Country    string `json:"country"`
	FirstSeen  string `json:"first_seen"`
	LastOnline string `json:"last_online"`
	Malware    string `json:"malware"`
}

// ParseFeodo parses the Feodo Tracker JSON blocklist. Every entry is a
// critical botnet C2; online nodes get full confidence.
func ParseFeodo(r io.Reader) ([]*models.Indicator, error) {
	var entries []feodoEntry
	if err := json.NewDecoder(r).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode Feodo Tracker feed: %w", err)
	}
	in := newInterner()
	now := time.Now().UTC().Truncate(time.Second)
	out := make([]*models.Indicator, 0, len(entries))
	for _, e := range entries {
		addr, err := netip.ParseAddr(strings.TrimSpace(e.IPAddress))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		typ := models.TypeIPv4
		if addr.Is6() {
			typ = models.TypeIPv6
		}
		status := strings.ToLower(strings.TrimSpace(e.Status))
		confidence := 75
		if status == "online" {
			confidence = 100
		}
		extra := []string{"c2", "botnet"}
		if bankingTrojans[strings.ToLower(e.Malware)] {
			extra = append(extra, "banking_trojan")
		}
		asn := ""
		if e.ASNumber > 0 {
			asn = fmt.Sprintf("AS%d", e.ASNumber)
		}
		first, last := seenRange(parseTime(e.FirstSeen), parseTime(e.LastOnline), now)
		value := addr.String()
		out = append(out, &models.Indicator{
			ID:            models.IndicatorID(models.SourceFeodo, typ, value),
			Value:         value,
			Type:          typ,
			ThreatType:    models.ThreatBotnetC2,
			MalwareFamily: in.str(strings.TrimSpace(e.Malware)),
			Confidence:    confidence,
			Severity:      models.SeverityCritical,
			Source:        models.SourceFeodo,
			FirstSeen:     first,
			LastSeen:      last,
			Tags:          in.tags(extra, nil),
			Context: models.IndicatorContext{
				Port:    e.Port,
				ASN:     in.str(asn),
				Country: in.str(strings.ToUpper(strings.TrimSpace(e.Country))),
				Org:     in.str(strings.TrimSpace(e.ASName)),
				Status:  in.str(status),
			},
		})
	}
	return out, nil
}
