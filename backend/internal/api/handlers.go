package api

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"voti-engine/internal/models"
	"voti-engine/internal/store"
	"voti-engine/internal/triage"
)

const (
	maxPage      = 1_000_000
	maxSearchLen = 256
	// KEV listings default to the whole catalog (a few thousand entries) so
	// dashboards can build vendor breakdowns in one request.
	defaultCVELimit = 5000
	maxCVELimit     = 5000
	// Defang request bounds.
	maxDefangValues = 1000
	maxDefangBody   = 1 << 20
)

// Handlers serves the v1 REST endpoints.
type Handlers struct {
	store  store.Store
	triage *triage.Service
}

// HealthResponse is the payload of GET /api/v1/health.
type HealthResponse struct {
	Status    string    `json:"status"`
	Timestamp time.Time `json:"timestamp"`
}

// IndicatorPage is the payload of GET /api/v1/indicators.
type IndicatorPage struct {
	Total      int                 `json:"total"`
	Page       int                 `json:"page"`
	Limit      int                 `json:"limit"`
	Indicators []*models.Indicator `json:"indicators"`
}

// CVEList is the payload of GET /api/v1/cve/kev.
type CVEList struct {
	Total int               `json:"total"`
	CVEs  []*models.CVEItem `json:"cves"`
}

// ErrorResponse is the standard error body (CONTRACTS.md §3).
type ErrorResponse struct {
	Error     bool      `json:"error"`
	Code      string    `json:"code"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// Health handles GET /api/v1/health.
func (h *Handlers) Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok", Timestamp: now()})
}

// Stats handles GET /api/v1/stats.
func (h *Handlers) Stats(w http.ResponseWriter, _ *http.Request) {
	st := h.store.GetStats()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	st.MemoryAllocatedMB = math.Round(float64(m.Alloc)/(1<<20)*100) / 100
	st.GoroutinesActive = runtime.NumGoroutine()
	writeJSON(w, http.StatusOK, st)
}

// Indicators handles GET /api/v1/indicators?page=&limit=&type=&search=&severity=
// (plus optional source= and threat_type= filters).
func (h *Handlers) Indicators(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := intParam(q, "page", 1)
	if err != nil || page < 1 || page > maxPage {
		badRequest(w, "Query parameter 'page' must be an integer between 1 and 1000000.")
		return
	}
	limit, err := intParam(q, "limit", store.DefaultLimit)
	if err != nil || limit < 1 {
		badRequest(w, "Query parameter 'limit' must be a positive integer (max 200).")
		return
	}
	limit = min(limit, store.MaxLimit)

	f := store.IndicatorFilter{Page: page, Limit: limit}
	if v := strings.TrimSpace(q.Get("type")); v != "" {
		t, ok := models.ParseIndicatorType(v)
		if !ok {
			badRequest(w, "Query parameter 'type' must be one of: ipv4, ipv6, domain, url, sha256, md5, cve.")
			return
		}
		f.Type = t
	}
	if v := strings.TrimSpace(q.Get("severity")); v != "" {
		s, ok := models.ParseSeverity(v)
		if !ok {
			badRequest(w, "Query parameter 'severity' must be one of: critical, high, medium, low, info.")
			return
		}
		f.Severity = s
	}
	if v := strings.TrimSpace(q.Get("source")); v != "" {
		src, ok := validSources[models.Source(strings.ToLower(v))]
		if !ok {
			badRequest(w, "Query parameter 'source' must be one of: cisa_kev, threatfox, urlhaus, feodo_tracker, alienvault_otx, abuseipdb.")
			return
		}
		f.Source = src
	}
	if v := strings.TrimSpace(q.Get("threat_type")); v != "" {
		if len(v) > 64 {
			badRequest(w, "Query parameter 'threat_type' is too long.")
			return
		}
		f.ThreatType = strings.ToLower(v)
	}
	if f.Search, err = searchParam(q); err != nil {
		badRequest(w, err.Error())
		return
	}

	inds, total := h.store.ListIndicators(f)
	writeJSON(w, http.StatusOK, IndicatorPage{Total: total, Page: page, Limit: limit, Indicators: inds})
}

// MalwareFamilies is the payload of GET /api/v1/malware/top.
type MalwareFamilies struct {
	// Total is the number of indexed indicators attributed to any family.
	Total    int                 `json:"total"`
	Families []store.FamilyCount `json:"families"`
}

// TopMalware handles GET /api/v1/malware/top?limit= (default 10, max 100).
func (h *Handlers) TopMalware(w http.ResponseWriter, r *http.Request) {
	limit, err := intParam(r.URL.Query(), "limit", 10)
	if err != nil || limit < 1 {
		badRequest(w, "Query parameter 'limit' must be a positive integer (max 100).")
		return
	}
	fams, total := h.store.TopMalware(min(limit, 100))
	writeJSON(w, http.StatusOK, MalwareFamilies{Total: total, Families: fams})
}

var validSources = map[models.Source]models.Source{
	models.SourceCISAKEV: models.SourceCISAKEV, models.SourceThreatFox: models.SourceThreatFox,
	models.SourceURLhaus: models.SourceURLhaus, models.SourceFeodo: models.SourceFeodo,
	models.SourceOTX: models.SourceOTX, models.SourceAbuseIPDB: models.SourceAbuseIPDB,
}

// KEV handles GET /api/v1/cve/kev?search=&vendor=&limit=.
func (h *Handlers) KEV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := intParam(q, "limit", defaultCVELimit)
	if err != nil || limit < 1 {
		badRequest(w, "Query parameter 'limit' must be a positive integer (max 5000).")
		return
	}
	search, err := searchParam(q)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	vendor := strings.TrimSpace(q.Get("vendor"))
	if len(vendor) > maxSearchLen {
		badRequest(w, "Query parameter 'vendor' is too long.")
		return
	}
	cves, total := h.store.ListCVEs(store.CVEFilter{Search: search, Vendor: vendor, Limit: min(limit, maxCVELimit)})
	writeJSON(w, http.StatusOK, CVEList{Total: total, CVEs: cves})
}

// Lookup handles GET /api/v1/lookup?ioc=.
func (h *Handlers) Lookup(w http.ResponseWriter, r *http.Request) {
	ioc := strings.TrimSpace(r.URL.Query().Get("ioc"))
	if ioc == "" {
		badRequest(w, "Query parameter 'ioc' is required.")
		return
	}
	v, err := h.triage.Lookup(r.Context(), ioc)
	if errors.Is(err, triage.ErrInvalidIOC) {
		badRequest(w, "Invalid IOC format supplied.")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Lookup failed.")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// DefangRequest is the body of POST /api/v1/defang.
type DefangRequest struct {
	Values []string `json:"values"`
}

// DefangResponse is the payload of POST /api/v1/defang.
type DefangResponse struct {
	Defanged []string `json:"defanged"`
}

// Defang handles POST /api/v1/defang.
func (h *Handlers) Defang(w http.ResponseWriter, r *http.Request) {
	var req DefangRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDefangBody))
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request body must be at most 1 MB.")
			return
		}
		badRequest(w, `Request body must be JSON like {"values": ["https://evil.com"]}.`)
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		badRequest(w, "Request body must contain a single JSON object.")
		return
	}
	if req.Values == nil {
		badRequest(w, "Field 'values' is required.")
		return
	}
	if len(req.Values) > maxDefangValues {
		badRequest(w, "Field 'values' may contain at most 1000 entries.")
		return
	}
	out := make([]string, len(req.Values))
	for i, v := range req.Values {
		out[i] = triage.DefangAny(v)
	}
	writeJSON(w, http.StatusOK, DefangResponse{Defanged: out})
}

// --- helpers -----------------------------------------------------------------

type paramError string

func (e paramError) Error() string { return string(e) }

func intParam(q url.Values, key string, def int) (int, error) {
	v := strings.TrimSpace(q.Get(key))
	if v == "" {
		return def, nil
	}
	return strconv.Atoi(v)
}

func searchParam(q url.Values) (string, error) {
	s := strings.TrimSpace(q.Get("search"))
	if len(s) > maxSearchLen {
		return "", paramError("Query parameter 'search' must be at most 256 characters.")
	}
	return s, nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // a failed write means the client went away
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, ErrorResponse{Error: true, Code: code, Message: msg, Timestamp: now()})
}

func badRequest(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "BAD_REQUEST", msg)
}
