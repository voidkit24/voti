// Package collector fetches, normalizes and indexes upstream threat feeds.
package collector

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"voti-engine/internal/models"
	"voti-engine/internal/store"
)

// Result is the normalized output of one feed sync.
type Result struct {
	Indicators []*models.Indicator
	// CVEs is only populated by the CISA KEV collector.
	CVEs []*models.CVEItem
	// Origin names the endpoint that served the data (for logs).
	Origin string
}

// Collector fetches and normalizes one upstream feed.
type Collector interface {
	Source() models.Source
	Collect(ctx context.Context) (Result, error)
	// Fallback parses the embedded sample dataset used when the feed is
	// unreachable, so the API stays functional offline.
	Fallback() (Result, error)
}

//go:embed fixtures/*.json
var fixtures embed.FS

func parseFixture(name string, parse func(io.Reader) ([]*models.Indicator, error)) (Result, error) {
	f, err := fixtures.Open("fixtures/" + name)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	inds, err := parse(f)
	return Result{Indicators: inds, Origin: "embedded:" + name}, err
}

// Endpoints overrides upstream URLs (mirrors, air-gapped setups, tests).
// Empty fields use the public defaults.
type Endpoints struct {
	CISAKEV         string
	Feodo           string
	URLhausExport   string
	URLhausAPI      string
	ThreatFoxExport string
	ThreatFoxAPI    string
}

// Defaults returns the four production collectors in dashboard display order.
// authKey is an optional abuse.ch Auth-Key enabling the ThreatFox and URLhaus
// APIs; without it the public bulk exports are used.
func Defaults(client *http.Client, ep Endpoints, authKey string) []Collector {
	return []Collector{
		NewCISAKEV(client, or(ep.CISAKEV, DefaultCISAKEVURL)),
		NewThreatFox(client, or(ep.ThreatFoxAPI, DefaultThreatFoxAPIURL), or(ep.ThreatFoxExport, DefaultThreatFoxExportURL), authKey),
		NewURLhaus(client, or(ep.URLhausAPI, DefaultURLhausAPIURL), or(ep.URLhausExport, DefaultURLhausExportURL), authKey),
		NewFeodo(client, or(ep.Feodo, DefaultFeodoURL)),
	}
}

func or(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// RunnerOptions configures a Runner.
type RunnerOptions struct {
	// Interval between syncs (default 30 minutes).
	Interval time.Duration
	// Offline skips the network and indexes the embedded datasets once.
	Offline bool
	Logger  *slog.Logger
	// Client, when set, has its idle connections closed after each sync so
	// no sockets or buffers linger between polls.
	Client *http.Client
}

// Runner periodically syncs all collectors into a store.
type Runner struct {
	store      store.Store
	collectors []Collector
	opts       RunnerOptions
	log        *slog.Logger
}

// NewRunner registers the collectors' feeds with st and returns a Runner.
func NewRunner(st store.Store, collectors []Collector, opts RunnerOptions) *Runner {
	if opts.Interval <= 0 {
		opts.Interval = 30 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	for _, c := range collectors {
		st.RegisterFeeds(c.Source())
	}
	return &Runner{store: st, collectors: collectors, opts: opts, log: opts.Logger}
}

// Run syncs immediately, then on every interval tick until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	r.SyncAll(ctx)
	if r.opts.Offline {
		return
	}
	t := time.NewTicker(r.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.SyncAll(ctx)
		}
	}
}

// SyncAll syncs every collector in parallel and waits for them to finish.
func (r *Runner) SyncAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range r.collectors {
		wg.Go(func() { r.syncOne(ctx, c) })
	}
	wg.Wait()
	if r.opts.Client != nil {
		r.opts.Client.CloseIdleConnections()
	}
	// Feed parsing leaves megabytes of garbage; collect it now and return the
	// pages to the OS so the idle footprint reflects only the live index.
	debug.FreeOSMemory()
}

func (r *Runner) syncOne(ctx context.Context, c Collector) {
	src := c.Source()
	start := time.Now()
	log := r.log.With("feed", src)

	if r.opts.Offline {
		r.seedFallback(c, models.FeedOffline, start, log)
		return
	}
	res, err := safeCollect(ctx, c)
	if err != nil {
		if ctx.Err() != nil {
			return // shutting down
		}
		if n := r.store.SourceCount(src); n > 0 {
			log.Warn("feed sync failed; keeping previously indexed data", "error", err, "indexed", n)
			r.store.RecordSync(src, models.FeedDegraded, time.Now(), time.Since(start))
			return
		}
		log.Warn("feed unreachable; seeding embedded fallback dataset", "error", err)
		r.seedFallback(c, models.FeedDegraded, start, log)
		return
	}
	br := r.apply(src, res)
	took := time.Since(start)
	r.store.RecordSync(src, models.FeedHealthy, time.Now(), took)
	log.Info("feed synced", "origin", res.Origin, "indicators", len(res.Indicators),
		"added", br.Added, "updated", br.Updated, "removed", br.Removed, "took", took.Round(time.Millisecond).String())
}

func (r *Runner) seedFallback(c Collector, health models.FeedHealth, start time.Time, log *slog.Logger) {
	res, err := c.Fallback()
	if err != nil {
		// Embedded data is compiled in, so this is a build defect; keep serving.
		log.Error("embedded fallback dataset is invalid", "error", err)
		r.store.RecordSync(c.Source(), health, time.Now(), time.Since(start))
		return
	}
	br := r.apply(c.Source(), res)
	r.store.RecordSync(c.Source(), health, time.Now(), time.Since(start))
	log.Info("indexed embedded dataset", "origin", res.Origin, "added", br.Added)
}

func (r *Runner) apply(src models.Source, res Result) store.BatchResult {
	if res.CVEs != nil {
		r.store.ReplaceCVEs(res.CVEs)
	}
	return r.store.ReplaceSource(src, res.Indicators)
}

// safeCollect turns a panicking parser into an error so one bad feed can
// never take the engine down.
func safeCollect(ctx context.Context, c Collector) (res Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("collector panic: %v", p)
		}
	}()
	return c.Collect(ctx)
}

// --- HTTP helpers ------------------------------------------------------------

const (
	userAgent = "voti-engine/0.1"
	// maxFeedBytes guards against runaway upstream responses.
	maxFeedBytes = 64 << 20
)

type limitedBody struct {
	io.Reader
	io.Closer
}

// fetch performs req and returns the size-limited body of a 200 response.
func fetch(client *http.Client, req *http.Request) (io.ReadCloser, error) {
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: unexpected status %s", req.URL.Redacted(), resp.Status)
	}
	return limitedBody{io.LimitReader(resp.Body, maxFeedBytes), resp.Body}, nil
}

func get(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return fetch(client, req)
}

// --- parsing helpers ---------------------------------------------------------

// errQueryStatus reports an abuse.ch error envelope such as {"query_status":"unknown_auth_key"}.
var errQueryStatus = errors.New("upstream query_status not ok")

// decodeKeyedExport streams abuse.ch bulk exports shaped {"<id>": [entry, ...], ...}
// so multi-megabyte payloads are never held in memory at once. Malformed
// entries are skipped rather than failing the whole feed.
func decodeKeyedExport[T any](r io.Reader, fn func(*T)) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("expected JSON object, got %v", tok)
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		if keyTok == "query_status" {
			var status string
			if json.Unmarshal(raw, &status) == nil && status != "ok" {
				return fmt.Errorf("%w: %q", errQueryStatus, status)
			}
			continue
		}
		if len(raw) == 0 || raw[0] != '[' {
			continue
		}
		var entries []T
		if json.Unmarshal(raw, &entries) != nil {
			continue
		}
		for i := range entries {
			fn(&entries[i])
		}
	}
	_, err = dec.Token()
	return err
}

// flexTags accepts tags as a JSON array, a comma-separated string or null.
type flexTags []string

func (t *flexTags) UnmarshalJSON(b []byte) error {
	switch {
	case len(b) == 0 || string(b) == "null":
		*t = nil
		return nil
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*t = strings.Split(s, ",")
		return nil
	}
	var list []string
	err := json.Unmarshal(b, &list)
	*t = list
	return err
}

// interner deduplicates repeated strings and tag sets within one feed parse
// so thousands of records share a single copy of each.
type interner struct {
	strs map[string]string
	sets map[string][]string
}

func newInterner() *interner {
	return &interner{strs: map[string]string{}, sets: map[string][]string{}}
}

func (in *interner) str(s string) string {
	if s == "" {
		return ""
	}
	if v, ok := in.strs[s]; ok {
		return v
	}
	in.strs[s] = s
	return s
}

const maxParsedTags = 12

// tags lower-cases, trims and dedupes raw tags (prefixed by extra), returning
// a shared slice for identical sets.
func (in *interner) tags(extra []string, raw []string) []string {
	out := make([]string, 0, len(extra)+len(raw))
	for _, list := range [][]string{extra, raw} {
		for _, t := range list {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" || len(out) >= maxParsedTags || containsStr(out, t) {
				continue
			}
			out = append(out, in.str(t))
		}
	}
	if len(out) == 0 {
		return nil
	}
	key := strings.Join(out, "\x1f")
	if v, ok := in.sets[key]; ok {
		return v
	}
	in.sets[key] = out
	return out
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

var timeLayouts = []string{
	"2006-01-02 15:04:05 UTC",
	"2006-01-02 15:04:05",
	time.RFC3339,
	"2006-01-02",
}

// parseTime parses the timestamp formats used by the feeds (all UTC). It
// returns the zero time for empty or unparseable input.
func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// seenRange fills in missing timestamps: first falls back to last (or
// now), last is never earlier than first, and neither may lie in the future
// (upstream clock skew would otherwise pin records to the top of listings).
func seenRange(first, last, now time.Time) (time.Time, time.Time) {
	if first.After(now) {
		first = now
	}
	if last.After(now) {
		last = now
	}
	if first.IsZero() {
		first = last
	}
	if first.IsZero() {
		first = now
	}
	if last.Before(first) {
		last = first
	}
	return first, last
}

func clampConfidence(c int) int { return min(max(c, 0), 100) }

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return s != ""
}
