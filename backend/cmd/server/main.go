// Command voti-engine runs the VOTI threat-intelligence ingestion engine and
// REST API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"voti-engine/internal/api"
	"voti-engine/internal/collector"
	"voti-engine/internal/config"
	"voti-engine/internal/enrichment"
	"voti-engine/internal/store"
	"voti-engine/internal/triage"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "voti-engine:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	flag.IntVar(&cfg.Port, "port", cfg.Port, "HTTP listen port (env PORT)")
	flag.DurationVar(&cfg.SyncInterval, "sync-interval", cfg.SyncInterval, "feed polling interval (env SYNC_INTERVAL)")
	flag.BoolVar(&cfg.Offline, "offline", cfg.Offline, "serve embedded datasets without network access (env OFFLINE_MODE)")
	healthcheck := flag.Bool("healthcheck", false, "probe the local /api/v1/health endpoint and exit 0 if healthy (for container HEALTHCHECK)")
	flag.Parse()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if *healthcheck {
		return probe(cfg.Port)
	}

	log := newLogger(cfg)
	slog.SetDefault(log)
	if cfg.MemoryLimitMB > 0 && os.Getenv("GOMEMLIMIT") == "" {
		// A soft limit makes the GC collect before the heap drifts past the
		// footprint budget, instead of waiting for GOGC's 2x-live-heap target.
		debug.SetMemoryLimit(int64(cfg.MemoryLimitMB) << 20)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st := store.NewMemoryStore()
	client := &http.Client{Timeout: cfg.FetchTimeout}
	collectors := collector.Defaults(client, collector.Endpoints{
		CISAKEV:         cfg.CISAKEVURL,
		Feodo:           cfg.FeodoURL,
		URLhausExport:   cfg.URLhausURL,
		ThreatFoxExport: cfg.ThreatFoxURL,
	}, cfg.AbuseCHAuthKey)
	runner := collector.NewRunner(st, collectors, collector.RunnerOptions{
		Interval: cfg.SyncInterval,
		Offline:  cfg.Offline,
		Logger:   log,
		Client:   client,
	})

	// Enrichment gets its own client: lookups must not share the feed
	// client's long timeout or have its idle connections closed mid-request.
	enrichClient := &http.Client{Timeout: cfg.EnrichTimeout}
	triageSvc := triage.NewService(st, triage.Options{
		Enrichers: []enrichment.Enricher{
			enrichment.NewAbuseIPDB(enrichClient, cfg.AbuseIPDBKey, ""),
			enrichment.NewOTX(enrichClient, cfg.OTXKey, ""),
			enrichment.NewGeoIP(enrichClient, cfg.GeoIPEnabled && !cfg.Offline, ""),
		},
		Timeout: cfg.EnrichTimeout,
		Logger:  log,
	})

	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Handler:           api.NewRouter(st, api.Options{AllowedOrigins: cfg.AllowedOrigins, Logger: log, Triage: triageSvc}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	// Bind before starting the sync so a busy port fails fast.
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}

	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		runner.Run(ctx)
	}()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	log.Info("VOTI engine listening", "addr", ln.Addr().String(), "offline", cfg.Offline,
		"sync_interval", cfg.SyncInterval.String(), "abusech_api", cfg.AbuseCHAuthKey != "",
		"abuseipdb", cfg.AbuseIPDBKey != "", "otx", cfg.OTXKey != "", "geoip_external", cfg.GeoIPEnabled)

	select {
	case <-ctx.Done():
		log.Info("shutdown signal received")
	case err := <-serveErr:
		stop()
		<-syncDone
		return fmt.Errorf("http server: %w", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = srv.Shutdown(shutdownCtx)
	<-syncDone // in-flight feed fetches abort via ctx
	if err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	log.Info("shutdown complete")
	return nil
}

func newLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

// probe checks the health endpoint of an engine on this host. It lets the
// scratch-based container image run a HEALTHCHECK without curl or a shell.
func probe(port int) error {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/api/v1/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("health endpoint returned " + resp.Status)
	}
	return nil
}
