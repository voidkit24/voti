package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"voti-engine/internal/models"
)

// DefaultCISAKEVURL is the public CISA Known Exploited Vulnerabilities catalog.
const DefaultCISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// CISAKEV collects the CISA KEV catalog.
type CISAKEV struct {
	client *http.Client
	url    string
}

// NewCISAKEV returns a KEV collector fetching url.
func NewCISAKEV(client *http.Client, url string) *CISAKEV {
	return &CISAKEV{client: client, url: url}
}

// Source implements Collector.
func (c *CISAKEV) Source() models.Source { return models.SourceCISAKEV }

// Collect implements Collector.
func (c *CISAKEV) Collect(ctx context.Context) (Result, error) {
	body, err := get(ctx, c.client, c.url)
	if err != nil {
		return Result{}, err
	}
	defer body.Close()
	cves, inds, err := ParseCISAKEV(body)
	return Result{Indicators: inds, CVEs: cves, Origin: c.url}, err
}

// Fallback implements Collector.
func (c *CISAKEV) Fallback() (Result, error) {
	f, err := fixtures.Open("fixtures/cisa_kev.json")
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	cves, inds, err := ParseCISAKEV(f)
	return Result{Indicators: inds, CVEs: cves, Origin: "embedded:cisa_kev.json"}, err
}

type kevCatalog struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	Notes                      string `json:"notes"`
}

// ParseCISAKEV parses the KEV catalog into CVE items plus one "cve"
// indicator per entry. An empty catalog is an error: KEV is never empty, so
// it signals a broken upstream response.
func ParseCISAKEV(r io.Reader) ([]*models.CVEItem, []*models.Indicator, error) {
	var cat kevCatalog
	if err := json.NewDecoder(r).Decode(&cat); err != nil {
		return nil, nil, fmt.Errorf("decode CISA KEV catalog: %w", err)
	}
	in := newInterner()
	cves := make([]*models.CVEItem, 0, len(cat.Vulnerabilities))
	inds := make([]*models.Indicator, 0, len(cat.Vulnerabilities))
	for _, e := range cat.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(e.CVEID))
		if !cveIDPattern.MatchString(id) {
			continue
		}
		ransomware := in.str(strings.TrimSpace(e.KnownRansomwareCampaignUse))
		cve := &models.CVEItem{
			CVEID:                      id,
			Vendor:                     in.str(strings.TrimSpace(e.VendorProject)),
			Product:                    in.str(strings.TrimSpace(e.Product)),
			VulnerabilityName:          strings.TrimSpace(e.VulnerabilityName),
			DateAdded:                  in.str(strings.TrimSpace(e.DateAdded)),
			ShortDescription:           strings.TrimSpace(e.ShortDescription),
			RequiredAction:             in.str(strings.TrimSpace(e.RequiredAction)),
			DueDate:                    in.str(strings.TrimSpace(e.DueDate)),
			KnownRansomwareCampaignUse: ransomware,
			Notes:                      strings.TrimSpace(e.Notes),
		}
		cves = append(cves, cve)

		severity, extra := models.SeverityHigh, []string{"kev"}
		if strings.EqualFold(ransomware, "Known") {
			severity, extra = models.SeverityCritical, []string{"kev", "ransomware"}
		}
		added := parseTime(cve.DateAdded)
		inds = append(inds, &models.Indicator{
			ID:         models.IndicatorID(models.SourceCISAKEV, models.TypeCVE, id),
			Value:      id,
			Type:       models.TypeCVE,
			ThreatType: models.ThreatActivelyExploitedVuln,
			Confidence: 100,
			Severity:   severity,
			Source:     models.SourceCISAKEV,
			FirstSeen:  added,
			LastSeen:   added,
			Tags:       in.tags(extra, nil),
		})
	}
	if len(cves) == 0 {
		return nil, nil, errors.New("CISA KEV catalog contained no vulnerabilities")
	}
	return cves, inds, nil
}
