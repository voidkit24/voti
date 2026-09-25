// Package config loads engine settings from environment variables.
//
//	HOST                   bind address                        (default 0.0.0.0)
//	PORT                   HTTP port                           (default 8080)
//	SYNC_INTERVAL          feed polling interval, Go duration  (default 30m)
//	SYNC_INTERVAL_MINUTES  same, in whole minutes (used when SYNC_INTERVAL is unset)
//	FETCH_TIMEOUT          per-feed HTTP timeout               (default 30s)
//	OFFLINE_MODE           serve embedded datasets, no network (default false)
//	CORS_ALLOWED_ORIGINS   comma-separated origins             (default http://localhost:3000,http://127.0.0.1:3000)
//	ABUSECH_AUTH_KEY       optional abuse.ch Auth-Key for the ThreatFox/URLhaus APIs
//	ABUSEIPDB_API_KEY      optional; enables live AbuseIPDB enrichment (demo data otherwise)
//	OTX_API_KEY            optional; enables AlienVault OTX pulse enrichment
//	GEOIP_ENABLED          query ip-api.com for IPs without feed geo data (default false:
//	                       it discloses looked-up IOCs to a third party)
//	ENRICHMENT_TIMEOUT     max time a lookup waits on enrichment APIs (default 2s)
//	MEMORY_LIMIT_MB        Go soft memory limit, 0 disables    (default 24; ignored when GOMEMLIMIT is set)
//	LOG_LEVEL              debug|info|warn|error               (default info)
//	LOG_FORMAT             text|json                           (default text)
//	FEED_CISA_KEV_URL, FEED_FEODO_URL, FEED_URLHAUS_URL, FEED_THREATFOX_URL
//	                       override upstream feed URLs (mirrors, air-gapped setups)
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings.
type Config struct {
	Host           string
	Port           int
	SyncInterval   time.Duration
	FetchTimeout   time.Duration
	Offline        bool
	AllowedOrigins []string
	AbuseCHAuthKey string
	AbuseIPDBKey   string
	OTXKey         string
	GeoIPEnabled   bool
	EnrichTimeout  time.Duration
	MemoryLimitMB  int
	LogLevel       slog.Level
	LogFormat      string

	CISAKEVURL   string
	FeodoURL     string
	URLhausURL   string
	ThreatFoxURL string
}

// Load reads the environment, applying defaults, and validates the result.
func Load() (Config, error) {
	var errs []error
	cfg := Config{
		Host:           envStr("HOST", "0.0.0.0"),
		AllowedOrigins: splitList(envStr("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")),
		AbuseCHAuthKey: strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		AbuseIPDBKey:   strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY")),
		OTXKey:         strings.TrimSpace(os.Getenv("OTX_API_KEY")),
		LogFormat:      strings.ToLower(envStr("LOG_FORMAT", "text")),
		CISAKEVURL:     os.Getenv("FEED_CISA_KEV_URL"),
		FeodoURL:       os.Getenv("FEED_FEODO_URL"),
		URLhausURL:     os.Getenv("FEED_URLHAUS_URL"),
		ThreatFoxURL:   os.Getenv("FEED_THREATFOX_URL"),
	}
	cfg.Port = envInt("PORT", 8080, &errs)
	cfg.MemoryLimitMB = envInt("MEMORY_LIMIT_MB", 24, &errs)
	cfg.SyncInterval = envDuration("SYNC_INTERVAL", 30*time.Minute, &errs)
	if os.Getenv("SYNC_INTERVAL") == "" && os.Getenv("SYNC_INTERVAL_MINUTES") != "" {
		cfg.SyncInterval = time.Duration(envInt("SYNC_INTERVAL_MINUTES", 30, &errs)) * time.Minute
	}
	cfg.FetchTimeout = envDuration("FETCH_TIMEOUT", 30*time.Second, &errs)
	cfg.Offline = envBool("OFFLINE_MODE", false, &errs)
	cfg.GeoIPEnabled = envBool("GEOIP_ENABLED", false, &errs)
	cfg.EnrichTimeout = envDuration("ENRICHMENT_TIMEOUT", 2*time.Second, &errs)
	if err := cfg.LogLevel.UnmarshalText([]byte(envStr("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("LOG_LEVEL: %w", err))
	}
	if len(errs) > 0 {
		return cfg, errors.Join(errs...)
	}
	return cfg, cfg.Validate()
}

// Validate reports invalid settings.
func (c Config) Validate() error {
	var errs []error
	if c.Port < 1 || c.Port > 65535 {
		errs = append(errs, fmt.Errorf("port %d out of range 1-65535", c.Port))
	}
	if c.SyncInterval <= 0 {
		errs = append(errs, errors.New("sync interval must be positive"))
	}
	if c.FetchTimeout <= 0 {
		errs = append(errs, errors.New("fetch timeout must be positive"))
	}
	if c.EnrichTimeout <= 0 {
		errs = append(errs, errors.New("ENRICHMENT_TIMEOUT must be positive"))
	}
	if c.MemoryLimitMB < 0 {
		errs = append(errs, errors.New("MEMORY_LIMIT_MB must be >= 0"))
	}
	if c.LogFormat != "text" && c.LogFormat != "json" {
		errs = append(errs, fmt.Errorf("LOG_FORMAT %q must be text or json", c.LogFormat))
	}
	return errors.Join(errs...)
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int, errs *[]error) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not an integer", key, v))
		return def
	}
	return n
}

func envDuration(key string, def time.Duration, errs *[]error) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a duration (e.g. 30m, 90s)", key, v))
		return def
	}
	return d
}

func envBool(key string, def bool, errs *[]error) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a boolean", key, v))
		return def
	}
	return b
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
