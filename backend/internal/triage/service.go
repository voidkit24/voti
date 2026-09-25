package triage

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"voti-engine/internal/enrichment"
	"voti-engine/internal/models"
	"voti-engine/internal/rules"
	"voti-engine/internal/store"
)

// DefaultEnrichmentTimeout bounds how long a lookup waits on third parties.
const DefaultEnrichmentTimeout = 2 * time.Second

// Service answers IOC lookups from the local index plus enrichment.
type Service struct {
	store     store.Store
	enrichers []enrichment.Enricher
	timeout   time.Duration
	log       *slog.Logger
}

// Options configures a Service.
type Options struct {
	Enrichers []enrichment.Enricher
	// Timeout caps total enrichment time per lookup (default 2s). Local
	// lookups never wait on it.
	Timeout time.Duration
	Logger  *slog.Logger
}

// NewService returns a triage service over st.
func NewService(st store.Store, opts Options) *Service {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultEnrichmentTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Service{store: st, enrichers: opts.Enrichers, timeout: opts.Timeout, log: opts.Logger}
}

// Lookup triages one raw IOC (defanged input is accepted). It returns
// ErrInvalidIOC when the input matches no supported type.
func (s *Service) Lookup(ctx context.Context, raw string) (*models.TriageVerdict, error) {
	typ, value, err := Detect(raw)
	if err != nil {
		return nil, err
	}
	matches := s.store.Search(value)
	hostMatches := s.hostMatches(typ, value, matches)

	all := append(slices.Clone(matches), hostMatches...)
	enr := s.enrich(ctx, enrichment.Query{Type: typ, Value: value, Local: all})
	if enr.Geo == nil && (typ == models.TypeIPv4 || typ == models.TypeIPv6) {
		enr.Geo = enrichment.GeoFromAbuse(enr.AbuseIPDB)
	}

	otxPulses := 0
	if enr.OTX != nil {
		otxPulses = enr.OTX.PulseCount
	}
	score, verdict := Score(Evidence{Matches: all, OTXPulses: otxPulses, Abuse: enr.AbuseIPDB})

	v := &models.TriageVerdict{
		Query:             strings.TrimSpace(raw),
		DetectedType:      typ,
		Verdict:           verdict,
		CompositeScore:    score,
		Defanged:          Defang(typ, value),
		ThreatCategories:  []string{},
		AssociatedMalware: []string{},
		MatchedFeeds:      []models.MatchedFeed{},
		Enrichment:        enr,
	}
	var feeds []models.Source
	for _, m := range matches {
		v.MatchedFeeds = append(v.MatchedFeeds, s.matchedFeed(m, ""))
	}
	for _, m := range hostMatches {
		v.MatchedFeeds = append(v.MatchedFeeds, s.matchedFeed(m, "Host "+Defang(m.Type, m.Value)+": "))
	}
	if otxPulses > 0 {
		v.MatchedFeeds = append(v.MatchedFeeds, models.MatchedFeed{
			Feed:       models.SourceOTX,
			Confidence: min(100, 50+10*otxPulses),
			Details:    fmt.Sprintf("Referenced in %d OTX pulses", otxPulses),
		})
	}
	// Strongest evidence first.
	slices.SortStableFunc(v.MatchedFeeds, func(a, b models.MatchedFeed) int { return cmp.Compare(b.Confidence, a.Confidence) })
	for _, mf := range v.MatchedFeeds {
		if !slices.Contains(feeds, mf.Feed) {
			feeds = append(feeds, mf.Feed)
		}
	}

	for _, m := range all {
		for _, c := range categories(m) {
			if !slices.Contains(v.ThreatCategories, c) {
				v.ThreatCategories = append(v.ThreatCategories, c)
			}
		}
		if f := m.MalwareFamily; f != "" && !slices.ContainsFunc(v.AssociatedMalware, func(x string) bool { return strings.EqualFold(x, f) }) {
			v.AssociatedMalware = append(v.AssociatedMalware, f)
		}
		if v.FirstDetected == nil || m.FirstSeen.Before(*v.FirstDetected) {
			t := m.FirstSeen
			v.FirstDetected = &t
		}
		if v.LastDetected == nil || m.LastSeen.After(*v.LastDetected) {
			t := m.LastSeen
			v.LastDetected = &t
		}
	}

	in := rules.Input{
		Type: typ, Value: value, Defanged: v.Defanged, Verdict: verdict, Score: score,
		Families: v.AssociatedMalware, Categories: v.ThreatCategories, Feeds: feeds,
		FirstSeen: v.FirstDetected, LastSeen: v.LastDetected,
		Abuse: enr.AbuseIPDB, Geo: enr.Geo, OTX: enr.OTX,
	}
	if typ == models.TypeCVE {
		in.KEV = s.store.GetCVE(value)
	}
	if typ == models.TypeURL {
		if addr, err := netip.ParseAddr(URLHost(value)); err == nil {
			in.HostIP = addr.Unmap().String()
		}
	}
	v.DefensiveArtifacts = rules.Build(in)
	return v, nil
}

// hostMatches correlates a URL with feed records for its host (domain or
// IP), skipping records already matched directly.
func (s *Service) hostMatches(typ models.IndicatorType, value string, direct []*models.Indicator) []*models.Indicator {
	if typ != models.TypeURL {
		return nil
	}
	host := URLHost(value)
	if host == "" {
		return nil
	}
	var out []*models.Indicator
	for _, m := range s.store.Search(host) {
		if !slices.Contains(direct, m) {
			out = append(out, m)
		}
	}
	return out
}

// enrich runs all enrichers concurrently under the lookup timeout. Failures
// are logged and leave their section empty; they never fail the lookup.
func (s *Service) enrich(ctx context.Context, q enrichment.Query) models.Enrichment {
	var out models.Enrichment
	if len(s.enrichers) == 0 {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, e := range s.enrichers {
		wg.Go(func() {
			defer func() {
				if p := recover(); p != nil {
					s.log.Error("enricher panic", "enricher", e.Name(), "panic", p)
				}
			}()
			if err := e.Enrich(ctx, q, &out); err != nil {
				s.log.Warn("enrichment failed", "enricher", e.Name(), "error", err)
			}
		})
	}
	wg.Wait()
	return out
}

func (s *Service) matchedFeed(m *models.Indicator, prefix string) models.MatchedFeed {
	return models.MatchedFeed{Feed: m.Source, Confidence: m.Confidence, Details: prefix + s.matchDetails(m)}
}

func (s *Service) matchDetails(m *models.Indicator) string {
	port := ""
	if m.Context.Port > 0 {
		port = fmt.Sprintf(" on port %d", m.Context.Port)
	}
	family := m.MalwareFamily
	switch m.Source {
	case models.SourceFeodo:
		state := "Active C2 node"
		if m.Context.Status != "online" {
			state = "C2 node (currently offline)"
		}
		if family != "" {
			return fmt.Sprintf("%s%s (%s)", state, port, family)
		}
		return state + port
	case models.SourceThreatFox:
		what := strings.ReplaceAll(m.ThreatType, "_", " ")
		switch m.ThreatType {
		case models.ThreatBotnetC2:
			what = "botnet C2 infrastructure"
		case models.ThreatMalwarePayload:
			what = "malware payload"
		}
		if family != "" {
			return fmt.Sprintf("Associated with %s %s%s", family, what, port)
		}
		return fmt.Sprintf("Listed as %s%s", what, port)
	case models.SourceURLhaus:
		state := m.Context.Status
		if state == "" {
			state = "unknown status"
		}
		d := "Malware distribution URL (" + state + ")"
		if len(m.Tags) > 0 {
			d += ", tags: " + strings.Join(m.Tags[:min(len(m.Tags), 4)], ", ")
		}
		return d
	case models.SourceCISAKEV:
		if c := s.store.GetCVE(m.Value); c != nil {
			d := fmt.Sprintf("Actively exploited: %s (remediation due %s)", c.VulnerabilityName, c.DueDate)
			if strings.EqualFold(c.KnownRansomwareCampaignUse, "Known") {
				d += "; known ransomware use"
			}
			return d
		}
		return "Listed in the CISA Known Exploited Vulnerabilities catalog"
	}
	return "Listed by " + rules.FeedName(m.Source)
}

// categories maps a feed record to analyst-facing threat categories.
func categories(m *models.Indicator) []string {
	var out []string
	switch m.ThreatType {
	case models.ThreatBotnetC2:
		out = append(out, "Botnet C2")
	case models.ThreatPayloadDelivery:
		out = append(out, "Payload Delivery")
	case models.ThreatMalwarePayload:
		out = append(out, "Malware Payload")
	case models.ThreatActivelyExploitedVuln:
		out = append(out, "Actively Exploited Vulnerability")
	}
	for _, t := range m.Tags {
		switch t {
		case "banking_trojan":
			out = append(out, "Banking Trojan")
		case "ransomware":
			out = append(out, "Ransomware")
		}
	}
	return out
}
