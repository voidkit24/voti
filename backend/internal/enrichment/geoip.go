package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"voti-engine/internal/models"
)

// DefaultGeoIPURL is the free ip-api.com JSON endpoint (no key, HTTP only).
const DefaultGeoIPURL = "http://ip-api.com/json"

// GeoIP resolves country and network ownership for IPs. It answers from
// local feed context first (Feodo/ThreatFox records carry ASN and country)
// and only queries the external API when enabled, since that discloses the
// IOC to a third party.
type GeoIP struct {
	external bool
	baseURL  string
	client   *http.Client
	cache    *Cache[*models.GeoInfo]
	limiter  *Limiter
}

// NewGeoIP returns a resolver. external enables the ip-api.com fallback
// (free tier: 45 requests/minute, so calls are limited to one per 1.5s).
func NewGeoIP(client *http.Client, external bool, baseURL string) *GeoIP {
	if baseURL == "" {
		baseURL = DefaultGeoIPURL
	}
	return &GeoIP{
		external: external, baseURL: baseURL, client: client,
		cache:   NewCache[*models.GeoInfo](2048, DefaultCacheTTL),
		limiter: NewLimiter(5, 1500*time.Millisecond),
	}
}

// Name implements Enricher.
func (g *GeoIP) Name() string { return "geoip" }

// Enrich implements Enricher.
func (g *GeoIP) Enrich(ctx context.Context, q Query, out *models.Enrichment) error {
	if q.Type != models.TypeIPv4 && q.Type != models.TypeIPv6 {
		return nil
	}
	if geo := localGeo(q.Local); geo != nil {
		out.Geo = geo
		return nil
	}
	if !g.external || !isPublicIP(q.Value) {
		return nil
	}
	if v, ok := g.cache.Get(q.Value); ok {
		out.Geo = v
		return nil
	}
	if !g.limiter.Allow() {
		return ErrRateLimited
	}
	geo, err := g.lookup(ctx, q.Value)
	if err != nil {
		return err
	}
	g.cache.Put(q.Value, geo)
	out.Geo = geo
	return nil
}

func (g *GeoIP) lookup(ctx context.Context, ip string) (*models.GeoInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+"/"+ip+"?fields=status,message,country,countryCode,as,org", nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GeoIP lookup: status %s", resp.Status)
	}
	var body struct {
		Status      string `json:"status"`
		Message     string `json:"message"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		AS          string `json:"as"`
		Org         string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode GeoIP response: %w", err)
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("GeoIP lookup failed: %s", body.Message)
	}
	// "as" looks like "AS13335 Cloudflare, Inc.".
	asn, asOrg, _ := strings.Cut(body.AS, " ")
	org := body.Org
	if org == "" {
		org = asOrg
	}
	return &models.GeoInfo{Country: body.Country, CountryCode: body.CountryCode, ASN: asn, Org: org}, nil
}

// localGeo builds geo data from feed records, or returns nil if none carry any.
func localGeo(local []*models.Indicator) *models.GeoInfo {
	geo := &models.GeoInfo{}
	for _, ind := range local {
		c := ind.Context
		if geo.CountryCode == "" && c.Country != "" {
			geo.CountryCode = c.Country
			geo.Country = CountryName(c.Country)
		}
		if geo.ASN == "" {
			geo.ASN = c.ASN
		}
		if geo.Org == "" {
			geo.Org = c.Org
		}
	}
	if *geo == (models.GeoInfo{}) {
		return nil
	}
	return geo
}

// GeoFromAbuse derives geo data from an AbuseIPDB answer, or nil.
func GeoFromAbuse(a *models.AbuseIPDBInfo) *models.GeoInfo {
	if a == nil || (a.CountryCode == "" && a.ISP == "") {
		return nil
	}
	return &models.GeoInfo{Country: CountryName(a.CountryCode), CountryCode: a.CountryCode, Org: a.ISP}
}

// CountryName returns the English short name for an ISO 3166-1 alpha-2
// code, or the code itself when unknown.
func CountryName(code string) string {
	code = strings.ToUpper(code)
	if name, ok := countryNames[code]; ok {
		return name
	}
	return code
}

var countryNames = func() map[string]string {
	const table = "AD:Andorra|AE:United Arab Emirates|AF:Afghanistan|AG:Antigua and Barbuda|AL:Albania|AM:Armenia|AO:Angola|" +
		"AR:Argentina|AT:Austria|AU:Australia|AZ:Azerbaijan|BA:Bosnia and Herzegovina|BB:Barbados|BD:Bangladesh|BE:Belgium|" +
		"BF:Burkina Faso|BG:Bulgaria|BH:Bahrain|BI:Burundi|BJ:Benin|BN:Brunei|BO:Bolivia|BR:Brazil|BS:Bahamas|BT:Bhutan|" +
		"BW:Botswana|BY:Belarus|BZ:Belize|CA:Canada|CD:DR Congo|CF:Central African Republic|CG:Congo|CH:Switzerland|" +
		"CI:Côte d'Ivoire|CL:Chile|CM:Cameroon|CN:China|CO:Colombia|CR:Costa Rica|CU:Cuba|CV:Cabo Verde|CY:Cyprus|" +
		"CZ:Czechia|DE:Germany|DJ:Djibouti|DK:Denmark|DM:Dominica|DO:Dominican Republic|DZ:Algeria|EC:Ecuador|EE:Estonia|" +
		"EG:Egypt|ER:Eritrea|ES:Spain|ET:Ethiopia|FI:Finland|FJ:Fiji|FR:France|GA:Gabon|GB:United Kingdom|GD:Grenada|" +
		"GE:Georgia|GH:Ghana|GI:Gibraltar|GL:Greenland|GM:Gambia|GN:Guinea|GQ:Equatorial Guinea|GR:Greece|GT:Guatemala|" +
		"GU:Guam|GW:Guinea-Bissau|GY:Guyana|HK:Hong Kong|HN:Honduras|HR:Croatia|HT:Haiti|HU:Hungary|ID:Indonesia|" +
		"IE:Ireland|IL:Israel|IM:Isle of Man|IN:India|IQ:Iraq|IR:Iran|IS:Iceland|IT:Italy|JE:Jersey|JM:Jamaica|JO:Jordan|" +
		"JP:Japan|KE:Kenya|KG:Kyrgyzstan|KH:Cambodia|KP:North Korea|KR:South Korea|KW:Kuwait|KY:Cayman Islands|" +
		"KZ:Kazakhstan|LA:Laos|LB:Lebanon|LC:Saint Lucia|LI:Liechtenstein|LK:Sri Lanka|LR:Liberia|LS:Lesotho|LT:Lithuania|" +
		"LU:Luxembourg|LV:Latvia|LY:Libya|MA:Morocco|MC:Monaco|MD:Moldova|ME:Montenegro|MG:Madagascar|MK:North Macedonia|" +
		"ML:Mali|MM:Myanmar|MN:Mongolia|MO:Macao|MR:Mauritania|MT:Malta|MU:Mauritius|MV:Maldives|MW:Malawi|MX:Mexico|" +
		"MY:Malaysia|MZ:Mozambique|NA:Namibia|NE:Niger|NG:Nigeria|NI:Nicaragua|NL:Netherlands|NO:Norway|NP:Nepal|" +
		"NZ:New Zealand|OM:Oman|PA:Panama|PE:Peru|PG:Papua New Guinea|PH:Philippines|PK:Pakistan|PL:Poland|PR:Puerto Rico|" +
		"PS:Palestine|PT:Portugal|PY:Paraguay|QA:Qatar|RO:Romania|RS:Serbia|RU:Russia|RW:Rwanda|SA:Saudi Arabia|" +
		"SC:Seychelles|SD:Sudan|SE:Sweden|SG:Singapore|SI:Slovenia|SK:Slovakia|SL:Sierra Leone|SM:San Marino|SN:Senegal|" +
		"SO:Somalia|SR:Suriname|SS:South Sudan|SV:El Salvador|SY:Syria|SZ:Eswatini|TD:Chad|TG:Togo|TH:Thailand|" +
		"TJ:Tajikistan|TL:Timor-Leste|TM:Turkmenistan|TN:Tunisia|TR:Türkiye|TT:Trinidad and Tobago|TW:Taiwan|" +
		"TZ:Tanzania|UA:Ukraine|UG:Uganda|US:United States|UY:Uruguay|UZ:Uzbekistan|VC:Saint Vincent and the Grenadines|" +
		"VE:Venezuela|VG:British Virgin Islands|VN:Vietnam|YE:Yemen|ZA:South Africa|ZM:Zambia|ZW:Zimbabwe|EU:European Union"
	m := map[string]string{}
	for _, pair := range strings.Split(table, "|") {
		code, name, _ := strings.Cut(pair, ":")
		m[code] = name
	}
	return m
}()
