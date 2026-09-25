package enrichment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"voti-engine/internal/models"
)

func TestCacheLRUAndTTL(t *testing.T) {
	c := NewCache[int](2, time.Hour)
	now := time.Now()
	c.now = func() time.Time { return now }
	c.Put("a", 1)
	c.Put("b", 2)
	c.Get("a") // a is now most recently used
	c.Put("c", 3)
	if _, ok := c.Get("b"); ok {
		t.Error("least recently used entry b should have been evicted")
	}
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Error("a should survive")
	}
	now = now.Add(2 * time.Hour)
	if _, ok := c.Get("a"); ok {
		t.Error("a should have expired")
	}
	if c.Len() != 1 {
		t.Errorf("len = %d, want 1 after expiry eviction", c.Len())
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2, time.Hour)
	if !l.Allow() || !l.Allow() {
		t.Fatal("burst of 2 should be allowed")
	}
	if l.Allow() {
		t.Error("third call should be rate limited")
	}
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"10.0.0.1": false, "192.168.1.1": false, "127.0.0.1": false, "192.0.2.15": false,
		"198.51.100.1": false, "2001:db8::1": false, "::1": false, "not-ip": false,
	} {
		if got := isPublicIP(ip); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestAbuseIPDBDemoMode(t *testing.T) {
	a := NewAbuseIPDB(http.DefaultClient, "", "")
	var listed, unlisted models.Enrichment
	ind := &models.Indicator{LastSeen: time.Now()}
	_ = a.Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "192.0.2.15", Local: []*models.Indicator{ind}}, &listed)
	_ = a.Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "8.8.8.8"}, &unlisted)
	if l := listed.AbuseIPDB; l == nil || l.Live || l.Note != DemoAbuseNote || l.AbuseConfidenceScore < 60 || l.TotalReports == 0 {
		t.Errorf("listed demo = %+v", l)
	}
	if u := unlisted.AbuseIPDB; u == nil || u.AbuseConfidenceScore != 0 || u.TotalReports != 0 {
		t.Errorf("unlisted demo = %+v", u)
	}
	var dom models.Enrichment
	_ = a.Enrich(context.Background(), Query{Type: models.TypeDomain, Value: "x.example"}, &dom)
	if dom.AbuseIPDB != nil {
		t.Error("AbuseIPDB must only enrich IPs")
	}
}

func TestAbuseIPDBSkipsNonPublicIPs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("non-public IP sent upstream: %s", r.URL)
	}))
	defer srv.Close()
	var out models.Enrichment
	if err := NewAbuseIPDB(srv.Client(), "k", srv.URL).Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "10.1.2.3"}, &out); err != nil || out.AbuseIPDB != nil {
		t.Errorf("err %v out %+v", err, out.AbuseIPDB)
	}
}

func TestOTX(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-OTX-API-KEY") != "k" || !strings.HasSuffix(r.URL.Path, "/indicators/domain/evil.example/general") {
			http.Error(w, "unexpected "+r.URL.Path, http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"pulse_info":{"count":7,"pulses":[{"name":"p1"},{"name":"p2"},{"name":"p3"},{"name":"p4"},{"name":"p5"},{"name":"p6"}]}}`))
	}))
	defer srv.Close()
	var out models.Enrichment
	if err := NewOTX(srv.Client(), "k", srv.URL).Enrich(context.Background(), Query{Type: models.TypeDomain, Value: "evil.example"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.OTX == nil || out.OTX.PulseCount != 7 || len(out.OTX.Pulses) != maxPulseNames {
		t.Errorf("otx = %+v", out.OTX)
	}
	var none models.Enrichment
	_ = NewOTX(srv.Client(), "", srv.URL).Enrich(context.Background(), Query{Type: models.TypeDomain, Value: "evil.example"}, &none)
	if none.OTX != nil {
		t.Error("OTX without a key must add nothing")
	}
}

func TestGeoIPLocalFirstThenExternal(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"status":"success","country":"Germany","countryCode":"DE","as":"AS24940 Hetzner Online GmbH","org":""}`))
	}))
	defer srv.Close()
	g := NewGeoIP(srv.Client(), true, srv.URL)

	var local models.Enrichment
	_ = g.Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "8.8.8.8",
		Local: []*models.Indicator{{Context: models.IndicatorContext{Country: "nl", ASN: "AS14061"}}}}, &local)
	if local.Geo == nil || local.Geo.Country != "Netherlands" || calls != 0 {
		t.Errorf("local geo = %+v, calls %d", local.Geo, calls)
	}

	var ext models.Enrichment
	_ = g.Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "8.8.8.8"}, &ext)
	if ext.Geo == nil || ext.Geo.ASN != "AS24940" || ext.Geo.Org != "Hetzner Online GmbH" || calls != 1 {
		t.Errorf("external geo = %+v, calls %d", ext.Geo, calls)
	}

	var off models.Enrichment
	_ = NewGeoIP(srv.Client(), false, srv.URL).Enrich(context.Background(), Query{Type: models.TypeIPv4, Value: "1.1.1.1"}, &off)
	if off.Geo != nil || calls != 1 {
		t.Error("disabled external GeoIP must not call out")
	}
}
