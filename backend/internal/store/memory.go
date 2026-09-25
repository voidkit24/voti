package store

import (
	"slices"
	"strings"
	"sync"
	"time"

	"voti-engine/internal/models"
)

// maxTags caps merged tag lists so repeated syncs cannot grow them unboundedly.
const maxTags = 16

// noTags is shared by indicators without tags so they encode as [] not null.
var noTags = []string{}

// MemoryStore is the in-memory Store implementation.
type MemoryStore struct {
	mu             sync.RWMutex
	indicatorsByID map[string]*models.Indicator
	// indicatorsList is sorted newest last_seen first. It is rebuilt (never
	// mutated in place) on every write.
	indicatorsList []*models.Indicator
	// byValue indexes lower-cased values for O(1) exact lookups.
	byValue      map[string][]*models.Indicator
	sourceCounts map[models.Source]int
	cvesByID     map[string]*models.CVEItem
	cvesList     []*models.CVEItem // sorted newest date_added first
	feedOrder    []models.Source
	feedStats    map[models.Source]*models.FeedStatus
	startTime    time.Time
}

var _ Store = (*MemoryStore)(nil)

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		indicatorsByID: make(map[string]*models.Indicator),
		byValue:        make(map[string][]*models.Indicator),
		sourceCounts:   make(map[models.Source]int),
		cvesByID:       make(map[string]*models.CVEItem),
		feedStats:      make(map[models.Source]*models.FeedStatus),
		startTime:      time.Now(),
	}
}

// InsertBatch implements Store.
func (s *MemoryStore) InsertBatch(inds []*models.Indicator) BatchResult {
	batch := collapseBatch(inds)
	s.mu.Lock()
	defer s.mu.Unlock()
	var res BatchResult
	for _, in := range batch {
		s.upsertLocked(in, &res)
	}
	s.rebuildListLocked()
	return res
}

// ReplaceSource implements Store.
func (s *MemoryStore) ReplaceSource(src models.Source, inds []*models.Indicator) BatchResult {
	for _, in := range inds {
		if in != nil {
			in.Source = src
		}
	}
	batch := collapseBatch(inds)
	s.mu.Lock()
	defer s.mu.Unlock()
	var res BatchResult
	keep := make(map[string]struct{}, len(batch))
	for _, in := range batch {
		s.upsertLocked(in, &res)
		keep[in.ID] = struct{}{}
	}
	for id, ind := range s.indicatorsByID {
		if ind.Source != src {
			continue
		}
		if _, ok := keep[id]; !ok {
			delete(s.indicatorsByID, id)
			s.unindexValueLocked(ind)
			s.sourceCounts[src]--
			res.Removed++
		}
	}
	s.rebuildListLocked()
	return res
}

// collapseBatch normalizes a batch and merges records sharing an ID (feeds
// such as ThreatFox list one IP once per port). Collapsing before touching the
// index keeps re-syncs of unchanged data allocation-free: the stored record
// is compared against one stable merged record rather than each duplicate.
func collapseBatch(inds []*models.Indicator) []*models.Indicator {
	out := make([]*models.Indicator, 0, len(inds))
	pos := make(map[string]int, len(inds))
	for _, in := range inds {
		if in == nil || in.Value == "" {
			continue
		}
		if in.ID == "" {
			in.ID = models.IndicatorID(in.Source, in.Type, in.Value)
		}
		if in.Tags == nil {
			in.Tags = noTags
		}
		if i, ok := pos[in.ID]; ok {
			out[i] = mergeIndicators(out[i], in)
			continue
		}
		pos[in.ID] = len(out)
		out = append(out, in)
	}
	return out
}

// upsertLocked inserts or merges one normalized record from collapseBatch.
func (s *MemoryStore) upsertLocked(in *models.Indicator, res *BatchResult) {
	prev, ok := s.indicatorsByID[in.ID]
	if !ok {
		s.indicatorsByID[in.ID] = in
		key := valueKey(in.Value)
		s.byValue[key] = append(s.byValue[key], in)
		s.sourceCounts[in.Source]++
		res.Added++
		return
	}
	res.Updated++
	merged := mergeIndicators(prev, in)
	if merged == prev {
		return
	}
	s.indicatorsByID[in.ID] = merged
	list := s.byValue[valueKey(prev.Value)]
	if i := slices.Index(list, prev); i >= 0 {
		list[i] = merged
	}
}

func (s *MemoryStore) unindexValueLocked(ind *models.Indicator) {
	key := valueKey(ind.Value)
	list := slices.DeleteFunc(s.byValue[key], func(x *models.Indicator) bool { return x == ind })
	if len(list) == 0 {
		delete(s.byValue, key)
		return
	}
	s.byValue[key] = list
}

func (s *MemoryStore) rebuildListLocked() {
	list := make([]*models.Indicator, 0, len(s.indicatorsByID))
	for _, ind := range s.indicatorsByID {
		list = append(list, ind)
	}
	slices.SortFunc(list, func(a, b *models.Indicator) int {
		if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	s.indicatorsList = list
}

// mergeIndicators combines two records of the same indicator. Scalar fields
// come from the fresher record (later last_seen; ties go to next), first_seen
// keeps the earliest value and tags are unioned with prev's tags first so their
// order stays stable across syncs. It returns prev itself when
// the merge changes nothing, so re-syncs of unchanged data allocate nothing.
func mergeIndicators(prev, next *models.Indicator) *models.Indicator {
	older, newer := prev, next
	if next.LastSeen.Before(prev.LastSeen) {
		older, newer = next, prev
	}
	m := *newer
	if !older.FirstSeen.IsZero() && (m.FirstSeen.IsZero() || older.FirstSeen.Before(m.FirstSeen)) {
		m.FirstSeen = older.FirstSeen
	}
	m.Tags = mergeTags(prev.Tags, next.Tags)
	if m.MalwareFamily == "" {
		m.MalwareFamily = older.MalwareFamily
	}
	if m.Context.Port == 0 {
		m.Context.Port = older.Context.Port
	}
	if m.Context.ASN == "" {
		m.Context.ASN = older.Context.ASN
	}
	if m.Context.Country == "" {
		m.Context.Country = older.Context.Country
	}
	if m.Context.Org == "" {
		m.Context.Org = older.Context.Org
	}
	if m.Context.Status == "" {
		m.Context.Status = older.Context.Status
	}
	if equalIndicators(&m, prev) {
		return prev
	}
	return &m
}

func mergeTags(a, b []string) []string {
	var extra []string
	for _, t := range b {
		if !slices.Contains(a, t) && !slices.Contains(extra, t) {
			extra = append(extra, t)
		}
	}
	if len(extra) == 0 || len(a) >= maxTags {
		return a
	}
	out := make([]string, 0, min(len(a)+len(extra), maxTags))
	out = append(out, a...)
	return append(out, extra[:min(len(extra), maxTags-len(a))]...)
}

func equalIndicators(a, b *models.Indicator) bool {
	return a.ID == b.ID && a.Value == b.Value && a.Type == b.Type &&
		a.ThreatType == b.ThreatType && a.MalwareFamily == b.MalwareFamily &&
		a.Confidence == b.Confidence && a.Severity == b.Severity && a.Source == b.Source &&
		a.FirstSeen.Equal(b.FirstSeen) && a.LastSeen.Equal(b.LastSeen) &&
		a.Context == b.Context && slices.Equal(a.Tags, b.Tags)
}

// ReplaceCVEs implements Store.
func (s *MemoryStore) ReplaceCVEs(cves []*models.CVEItem) {
	byID := make(map[string]*models.CVEItem, len(cves))
	for _, c := range cves {
		if c != nil && c.CVEID != "" {
			byID[c.CVEID] = c
		}
	}
	list := make([]*models.CVEItem, 0, len(byID))
	for _, c := range byID {
		list = append(list, c)
	}
	slices.SortFunc(list, func(a, b *models.CVEItem) int {
		if c := strings.Compare(b.DateAdded, a.DateAdded); c != 0 {
			return c
		}
		return strings.Compare(b.CVEID, a.CVEID)
	})
	s.mu.Lock()
	s.cvesByID, s.cvesList = byID, list
	s.mu.Unlock()
}

// Search implements Store.
func (s *MemoryStore) Search(value string) []*models.Indicator {
	key := valueKey(strings.TrimSpace(value))
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.byValue[key])
}

// ListIndicators implements Store.
func (s *MemoryStore) ListIndicators(f IndicatorFilter) ([]*models.Indicator, int) {
	page := max(f.Page, 1)
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, MaxLimit)
	offset := (page - 1) * limit
	q := strings.ToLower(strings.TrimSpace(f.Search))

	s.mu.RLock()
	defer s.mu.RUnlock()
	if q == "" && f.Type == "" && f.Severity == "" && f.Source == "" && f.ThreatType == "" {
		total := len(s.indicatorsList)
		if offset >= total {
			return []*models.Indicator{}, total
		}
		return slices.Clone(s.indicatorsList[offset:min(offset+limit, total)]), total
	}
	out := make([]*models.Indicator, 0, limit)
	total := 0
	for _, ind := range s.indicatorsList {
		if (f.Type != "" && ind.Type != f.Type) ||
			(f.Severity != "" && ind.Severity != f.Severity) ||
			(f.Source != "" && ind.Source != f.Source) ||
			(f.ThreatType != "" && ind.ThreatType != f.ThreatType) ||
			(q != "" && !matchesIndicator(ind, q)) {
			continue
		}
		if total >= offset && len(out) < limit {
			out = append(out, ind)
		}
		total++
	}
	return out, total
}

func matchesIndicator(ind *models.Indicator, lowerQuery string) bool {
	if containsFold(ind.Value, lowerQuery) || containsFold(ind.MalwareFamily, lowerQuery) {
		return true
	}
	for _, t := range ind.Tags {
		if strings.EqualFold(t, lowerQuery) {
			return true
		}
	}
	return false
}

// ListCVEs implements Store.
func (s *MemoryStore) ListCVEs(f CVEFilter) ([]*models.CVEItem, int) {
	q := strings.ToLower(strings.TrimSpace(f.Search))
	vendor := strings.TrimSpace(f.Vendor)
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = len(s.cvesList)
	}
	out := make([]*models.CVEItem, 0, min(limit, len(s.cvesList)))
	total := 0
	for _, c := range s.cvesList {
		if vendor != "" && !strings.EqualFold(c.Vendor, vendor) {
			continue
		}
		if q != "" && !containsFold(c.CVEID, q) && !containsFold(c.Vendor, q) &&
			!containsFold(c.Product, q) && !containsFold(c.VulnerabilityName, q) {
			continue
		}
		if len(out) < limit {
			out = append(out, c)
		}
		total++
	}
	return out, total
}

// TopMalware implements Store.
func (s *MemoryStore) TopMalware(limit int) ([]FamilyCount, int) {
	type agg struct {
		name  string
		count int
	}
	s.mu.RLock()
	byKey := make(map[string]*agg)
	total := 0
	for _, ind := range s.indicatorsList {
		if ind.MalwareFamily == "" {
			continue
		}
		total++
		key := strings.ToLower(ind.MalwareFamily)
		if a, ok := byKey[key]; ok {
			a.count++
		} else {
			byKey[key] = &agg{name: ind.MalwareFamily, count: 1}
		}
	}
	s.mu.RUnlock()

	out := make([]FamilyCount, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, FamilyCount{Name: a.name, Count: a.count})
	}
	slices.SortFunc(out, func(a, b FamilyCount) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Name, b.Name)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// GetCVE implements Store.
func (s *MemoryStore) GetCVE(id string) *models.CVEItem {
	id = strings.ToUpper(strings.TrimSpace(id))
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cvesByID[id]
}

// SourceCount implements Store.
func (s *MemoryStore) SourceCount(src models.Source) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sourceCounts[src]
}

// RegisterFeeds implements Store.
func (s *MemoryStore) RegisterFeeds(srcs ...models.Source) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, src := range srcs {
		if _, ok := s.feedStats[src]; ok {
			continue
		}
		s.feedOrder = append(s.feedOrder, src)
		s.feedStats[src] = &models.FeedStatus{Name: src, Status: models.FeedPending}
	}
}

// RecordSync implements Store.
func (s *MemoryStore) RecordSync(src models.Source, health models.FeedHealth, at time.Time, took time.Duration) {
	at = at.UTC().Truncate(time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.feedStats[src]
	if !ok {
		fs = &models.FeedStatus{Name: src}
		s.feedStats[src] = fs
		s.feedOrder = append(s.feedOrder, src)
	}
	fs.Status = health
	fs.LastSync = &at
	fs.SyncDurationMS = took.Milliseconds()
}

// GetStats implements Store.
func (s *MemoryStore) GetStats() models.EngineStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := models.EngineStats{
		UptimeSeconds:          int64(time.Since(s.startTime).Seconds()),
		TotalIndicatorsIndexed: len(s.indicatorsByID),
		TotalCVEsIndexed:       len(s.cvesList),
		Feeds:                  make([]models.FeedStatus, 0, len(s.feedOrder)),
	}
	counts := map[models.FeedHealth]int{}
	for _, src := range s.feedOrder {
		fs := *s.feedStats[src]
		fs.Count = s.sourceCounts[src]
		st.Feeds = append(st.Feeds, fs)
		counts[fs.Status]++
	}
	switch n := len(st.Feeds); {
	case counts[models.FeedPending] > 0:
		st.Status = models.EngineInitializing
	case n > 0 && counts[models.FeedOffline] == n:
		st.Status = models.EngineOffline
	case counts[models.FeedHealthy] == n:
		st.Status = models.EngineOperational
	default:
		st.Status = models.EngineDegraded
	}
	return st
}

func valueKey(v string) string { return strings.ToLower(v) }

// containsFold reports whether lowerSub (already lower-cased) occurs in s,
// ignoring case, without allocating.
func containsFold(s, lowerSub string) bool {
	n := len(lowerSub)
	if n == 0 {
		return true
	}
	first := lowerSub[0]
	upperFirst := first
	if 'a' <= first && first <= 'z' {
		upperFirst -= 'a' - 'A'
	}
	for i := 0; i+n <= len(s); i++ {
		if c := s[i]; c != first && c != upperFirst {
			continue
		}
		if strings.EqualFold(s[i:i+n], lowerSub) {
			return true
		}
	}
	return false
}
