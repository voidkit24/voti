package tests

import (
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"voti-engine/internal/models"
	"voti-engine/internal/store"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

var t0 = time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)

func ind(src models.Source, typ models.IndicatorType, value string, last time.Time, tags ...string) *models.Indicator {
	return &models.Indicator{
		ID: models.IndicatorID(src, typ, value), Value: value, Type: typ, Source: src,
		ThreatType: models.ThreatBotnetC2, Severity: models.SeverityHigh, Confidence: 80,
		FirstSeen: last.Add(-time.Hour), LastSeen: last, Tags: tags,
	}
}

func TestStoreDeduplicatesAndMerges(t *testing.T) {
	st := store.NewMemoryStore()
	res := st.InsertBatch([]*models.Indicator{ind(models.SourceFeodo, models.TypeIPv4, "192.0.2.15", t0, "c2")})
	if res.Added != 1 {
		t.Fatalf("first insert = %+v", res)
	}
	later := ind(models.SourceFeodo, models.TypeIPv4, "192.0.2.15", t0.Add(2*time.Hour), "active", "c2")
	later.FirstSeen = t0 // later observation reports a later first_seen; earliest must win
	res = st.InsertBatch([]*models.Indicator{later})
	if res.Added != 0 || res.Updated != 1 {
		t.Fatalf("re-insert = %+v, want 1 update", res)
	}
	got, total := st.ListIndicators(store.IndicatorFilter{})
	if total != 1 {
		t.Fatalf("total = %d, want 1 (deduplicated)", total)
	}
	m := got[0]
	if !m.LastSeen.Equal(t0.Add(2*time.Hour)) || !m.FirstSeen.Equal(t0.Add(-time.Hour)) {
		t.Errorf("seen range = %v..%v", m.FirstSeen, m.LastSeen)
	}
	if fmt.Sprint(m.Tags) != "[c2 active]" {
		t.Errorf("tags = %v, want merged [c2 active]", m.Tags)
	}
	// An older record must not roll last_seen back, but still contributes tags.
	st.InsertBatch([]*models.Indicator{ind(models.SourceFeodo, models.TypeIPv4, "192.0.2.15", t0.Add(-5*time.Hour), "legacy")})
	m = st.Search("192.0.2.15")[0]
	if !m.LastSeen.Equal(t0.Add(2*time.Hour)) || fmt.Sprint(m.Tags) != "[c2 active legacy]" {
		t.Errorf("after stale insert: last_seen %v tags %v", m.LastSeen, m.Tags)
	}
}

func TestStoreReplaceSourceEvictsAndIsIdempotent(t *testing.T) {
	st := store.NewMemoryStore()
	batch := func(values ...string) []*models.Indicator {
		var out []*models.Indicator
		for _, v := range values {
			out = append(out, ind(models.SourceURLhaus, models.TypeURL, v, t0))
		}
		return out
	}
	st.InsertBatch([]*models.Indicator{ind(models.SourceFeodo, models.TypeIPv4, "192.0.2.1", t0)})
	st.ReplaceSource(models.SourceURLhaus, batch("http://a.test/", "http://b.test/", "http://b.test/"))
	if n := st.SourceCount(models.SourceURLhaus); n != 2 {
		t.Fatalf("URLhaus count = %d, want 2 (in-batch duplicate collapsed)", n)
	}
	before := st.Search("http://a.test/")[0]
	res := st.ReplaceSource(models.SourceURLhaus, batch("http://a.test/", "http://c.test/"))
	if res.Added != 1 || res.Updated != 1 || res.Removed != 1 {
		t.Errorf("replace = %+v, want 1 added / 1 updated / 1 removed", res)
	}
	if len(st.Search("http://b.test/")) != 0 {
		t.Error("b.test should have been evicted")
	}
	if st.Search("http://a.test/")[0] != before {
		t.Error("unchanged indicator was reallocated on re-sync")
	}
	if st.SourceCount(models.SourceFeodo) != 1 {
		t.Error("other sources must not be evicted")
	}
}

func TestStoreSearchAcrossSources(t *testing.T) {
	st := store.NewMemoryStore()
	st.InsertBatch([]*models.Indicator{
		ind(models.SourceFeodo, models.TypeIPv4, "192.0.2.15", t0),
		ind(models.SourceThreatFox, models.TypeIPv4, "192.0.2.15", t0),
		ind(models.SourceThreatFox, models.TypeDomain, "evil.example", t0),
	})
	if n := len(st.Search("192.0.2.15")); n != 2 {
		t.Errorf("Search matched %d, want 2", n)
	}
	if n := len(st.Search("  EVIL.example ")); n != 1 {
		t.Errorf("case-insensitive Search matched %d, want 1", n)
	}
}

func TestStoreListFiltersAndPagination(t *testing.T) {
	st := store.NewMemoryStore()
	var batch []*models.Indicator
	for i := range 120 {
		d := ind(models.SourceThreatFox, models.TypeDomain, fmt.Sprintf("host%03d.example", i), t0.Add(time.Duration(i)*time.Minute))
		if i%3 == 0 {
			d.Severity = models.SeverityCritical
			d.MalwareFamily = "QakBot"
		}
		batch = append(batch, d)
	}
	batch = append(batch, ind(models.SourceURLhaus, models.TypeURL, "http://Payload.test/Mozi.bin", t0, "mozi"))
	st.InsertBatch(batch)

	page, total := st.ListIndicators(store.IndicatorFilter{Page: 1, Limit: 10})
	if total != 121 || len(page) != 10 || page[0].Value != "host119.example" {
		t.Fatalf("page 1: total %d len %d first %s (want newest first)", total, len(page), page[0].Value)
	}
	for i := 1; i < len(page); i++ {
		if page[i].LastSeen.After(page[i-1].LastSeen) {
			t.Fatal("results not sorted by last_seen desc")
		}
	}
	if p, _ := st.ListIndicators(store.IndicatorFilter{Page: 13, Limit: 10}); len(p) != 1 {
		t.Errorf("last page len = %d, want 1", len(p))
	}
	if _, n := st.ListIndicators(store.IndicatorFilter{Type: models.TypeURL}); n != 1 {
		t.Errorf("type filter total = %d", n)
	}
	crit, n := st.ListIndicators(store.IndicatorFilter{Severity: models.SeverityCritical, Page: 2, Limit: 30})
	if n != 40 || len(crit) != 10 {
		t.Errorf("severity filter: total %d page len %d, want 40/10", n, len(crit))
	}
	for _, q := range []string{"qakbot", "QAKBOT"} {
		if _, n := st.ListIndicators(store.IndicatorFilter{Search: q}); n != 40 {
			t.Errorf("malware family search %q total = %d, want 40", q, n)
		}
	}
	if _, n := st.ListIndicators(store.IndicatorFilter{Search: "payload.TEST/mozi"}); n != 1 {
		t.Errorf("case-insensitive value substring total = %d", n)
	}
	if _, n := st.ListIndicators(store.IndicatorFilter{Search: "MOZI"}); n != 1 {
		t.Errorf("tag search total = %d", n)
	}
}

func TestStoreCVEs(t *testing.T) {
	st := store.NewMemoryStore()
	st.ReplaceCVEs([]*models.CVEItem{
		{CVEID: "CVE-2021-44228", Vendor: "Apache", Product: "Log4j2", DateAdded: "2021-12-10"},
		{CVEID: "CVE-2024-21413", Vendor: "Microsoft", Product: "Outlook", DateAdded: "2025-02-06"},
		{CVEID: "CVE-2023-35311", Vendor: "Microsoft", Product: "Outlook", DateAdded: "2023-07-11"},
	})
	all, total := st.ListCVEs(store.CVEFilter{})
	if total != 3 || all[0].CVEID != "CVE-2024-21413" {
		t.Errorf("want newest first, got %s (total %d)", all[0].CVEID, total)
	}
	ms, total := st.ListCVEs(store.CVEFilter{Vendor: "microsoft", Limit: 1})
	if total != 2 || len(ms) != 1 {
		t.Errorf("vendor filter: total %d len %d", total, len(ms))
	}
	if _, total := st.ListCVEs(store.CVEFilter{Search: "log4"}); total != 1 {
		t.Errorf("search total %d", total)
	}
}

func TestStoreConcurrentReadersAndWriters(t *testing.T) {
	st := store.NewMemoryStore()
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for round := range 50 {
				var batch []*models.Indicator
				for i := range 50 {
					batch = append(batch, ind(models.SourceThreatFox, models.TypeIPv4, fmt.Sprintf("10.%d.%d.%d", w, round%5, i), t0.Add(time.Duration(round)*time.Second)))
				}
				st.InsertBatch(batch)
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 200 {
				page, _ := st.ListIndicators(store.IndicatorFilter{Search: "10.1", Limit: 20})
				for _, p := range page {
					_ = p.LastSeen.String() + fmt.Sprint(p.Tags)
				}
				st.Search("10.0.0.1")
				st.GetStats()
			}
		})
	}
	wg.Wait()
	if _, total := st.ListIndicators(store.IndicatorFilter{}); total != 4*5*50 {
		t.Errorf("total = %d, want %d", total, 4*5*50)
	}
}

// BenchmarkListIndicatorsSearch measures a worst-case full scan (substring
// search) over an index the size of the live feeds.
func BenchmarkListIndicatorsSearch(b *testing.B) {
	st := store.NewMemoryStore()
	var batch []*models.Indicator
	for i := range 40_000 {
		batch = append(batch, ind(models.SourceURLhaus, models.TypeURL, fmt.Sprintf("http://198.51.%d.%d:8080/bins/Payload%05d.elf", i/250, i%250, i), t0.Add(time.Duration(i)*time.Second)))
	}
	st.InsertBatch(batch)
	b.ResetTimer()
	for b.Loop() {
		st.ListIndicators(store.IndicatorFilter{Search: "payload3999", Limit: 50})
	}
}

// BenchmarkSearchExact measures the O(1) value lookup used for triage.
func BenchmarkSearchExact(b *testing.B) {
	st := store.NewMemoryStore()
	var batch []*models.Indicator
	for i := range 40_000 {
		batch = append(batch, ind(models.SourceThreatFox, models.TypeIPv4, fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), t0))
	}
	st.InsertBatch(batch)
	b.ResetTimer()
	for b.Loop() {
		st.Search("10.0.100.7")
	}
}
