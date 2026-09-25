// Package api exposes the engine's REST endpoints.
package api

import (
	"log/slog"
	"net/http"
	"strings"

	"voti-engine/internal/store"
	"voti-engine/internal/triage"
)

// Options configures the router.
type Options struct {
	AllowedOrigins []string
	Logger         *slog.Logger
	// Triage serves /lookup; when nil a local-only service is created.
	Triage *triage.Service
}

type route struct {
	method  string
	path    string
	handler http.HandlerFunc
}

// NewRouter wires the v1 API onto a Go 1.22+ method-aware ServeMux, wrapped
// in recovery, request logging and CORS. Unknown paths and methods get the
// standard JSON error body rather than ServeMux's plain-text defaults.
func NewRouter(st store.Store, opts Options) http.Handler {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	ts := opts.Triage
	if ts == nil {
		ts = triage.NewService(st, triage.Options{Logger: log})
	}
	h := &Handlers{store: st, triage: ts}
	routes := []route{
		{http.MethodGet, "/api/v1/health", h.Health},
		{http.MethodGet, "/api/v1/stats", h.Stats},
		{http.MethodGet, "/api/v1/indicators", h.Indicators},
		{http.MethodGet, "/api/v1/cve/kev", h.KEV},
		{http.MethodGet, "/api/v1/malware/top", h.TopMalware},
		{http.MethodGet, "/api/v1/lookup", h.Lookup},
		{http.MethodPost, "/api/v1/defang", h.Defang},
	}

	mux := http.NewServeMux()
	allowed := map[string][]string{}
	for _, rt := range routes {
		mux.HandleFunc(rt.method+" "+rt.path, rt.handler)
		allowed[rt.path] = append(allowed[rt.path], rt.method)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if methods, ok := allowed[r.URL.Path]; ok {
			w.Header().Set("Allow", strings.Join(append(methods, http.MethodOptions), ", "))
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED",
				"Method "+r.Method+" is not allowed on "+r.URL.Path+".")
			return
		}
		writeError(w, http.StatusNotFound, "NOT_FOUND", "No endpoint at "+r.URL.Path+".")
	})

	return chain(mux, RequestLogger(log), Recover(log), CORS(opts.AllowedOrigins))
}
