// Package enrichment adds third-party context (AbuseIPDB, AlienVault OTX,
// GeoIP) to triage lookups. Every client caches results and rate-limits
// upstream calls to protect free-tier quotas.
package enrichment

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"voti-engine/internal/models"
)

// DefaultCacheTTL keeps upstream answers for 6 hours (M3 §3.3).
const DefaultCacheTTL = 6 * time.Hour

// ErrRateLimited is returned when the local request budget is exhausted.
var ErrRateLimited = errors.New("enrichment rate limit reached; try again shortly")

// Query describes the IOC being enriched.
type Query struct {
	Type  models.IndicatorType
	Value string
	// Local holds the feed records already matched for the IOC.
	Local []*models.Indicator
}

// Enricher adds one kind of context. Implementations write only their own
// section of out, so enrichers can run concurrently on the same value.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, q Query, out *models.Enrichment) error
}

// --- TTL LRU cache -------------------------------------------------------------

// Cache is a size-bounded LRU whose entries also expire after a TTL, so
// memory stays flat no matter how many distinct IOCs are looked up.
type Cache[V any] struct {
	mu    sync.Mutex
	ttl   time.Duration
	cap   int
	ll    *list.List
	items map[string]*list.Element
	now   func() time.Time
}

type cacheEntry[V any] struct {
	key     string
	val     V
	expires time.Time
}

// NewCache returns a cache holding at most capacity entries for ttl each.
func NewCache[V any](capacity int, ttl time.Duration) *Cache[V] {
	return &Cache[V]{ttl: ttl, cap: max(capacity, 1), ll: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

// Get returns a live entry and marks it recently used.
func (c *Cache[V]) Get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V
	el, ok := c.items[key]
	if !ok {
		return zero, false
	}
	e := el.Value.(*cacheEntry[V])
	if c.now().After(e.expires) {
		c.ll.Remove(el)
		delete(c.items, key)
		return zero, false
	}
	c.ll.MoveToFront(el)
	return e.val, true
}

// Put stores val, evicting the least recently used entry when full.
func (c *Cache[V]) Put(key string, val V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp := c.now().Add(c.ttl)
	if el, ok := c.items[key]; ok {
		e := el.Value.(*cacheEntry[V])
		e.val, e.expires = val, exp
		c.ll.MoveToFront(el)
		return
	}
	c.items[key] = c.ll.PushFront(&cacheEntry[V]{key: key, val: val, expires: exp})
	for c.ll.Len() > c.cap {
		oldest := c.ll.Back()
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry[V]).key)
	}
}

// Len reports the number of cached entries (including expired ones not yet evicted).
func (c *Cache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// --- rate limiter ------------------------------------------------------------

// Limiter is a token bucket: burst tokens, refilled at one per interval.
type Limiter struct {
	mu       sync.Mutex
	tokens   float64
	burst    float64
	interval time.Duration
	last     time.Time
}

// NewLimiter allows burst immediate calls, then one call per interval.
func NewLimiter(burst int, interval time.Duration) *Limiter {
	return &Limiter{tokens: float64(burst), burst: float64(burst), interval: interval, last: time.Now()}
}

// Allow consumes a token if one is available.
func (l *Limiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.tokens = min(l.burst, l.tokens+float64(now.Sub(l.last))/float64(l.interval))
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// isPublicIP reports whether value is a globally routable IP. Private,
// loopback and documentation ranges are never sent to third parties.
func isPublicIP(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() ||
		addr.IsUnspecified() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
}
