# Milestone 1: High-Performance Go Ingestion Engine & REST API
> **Target Agent / Developer:** Claude Code (Golang Engine Specialist)  
> **Scope:** Entirely within the `backend/` directory.  
> **Reference Contract:** Refer to `milestones/CONTRACTS.md` for shared data structures, ports, and JSON schemas.

---

## 1. Objective
Build an ultra-fast, lightweight, compiled Golang service that:
1. Concurrently fetches, parses, and deduplicates threat indicators from 4 primary open-source feeds:
   - **CISA KEV** (Known Exploited Vulnerabilities JSON)
   - **Abuse.ch ThreatFox** (Malware IOCs)
   - **Abuse.ch URLhaus** (Malicious URLs)
   - **Abuse.ch Feodo Tracker** (Botnet C2 IPs)
2. Indexes them in a thread-safe in-memory store (`sync.RWMutex`) with sub-5ms lookup latency.
3. Exposes clean REST API endpoints on `http://localhost:8080`.
4. Keeps idle memory footprint **under 25MB** with zero memory leaks.

---

## 2. Directory Layout to Build

```
backend/
├── cmd/
│   └── server/
│       └── main.go                 # Server entrypoint, flag parsing, graceful shutdown
├── internal/
│   ├── api/
│   │   ├── handlers.go             # HTTP handlers (Indicators, CVEs, Stats, Health)
│   │   ├── middleware.go           # CORS, structured request logger, recovery
│   │   └── router.go               # Chi / Go 1.22+ net/http router setup
│   ├── collector/
│   │   ├── collector.go            # Collector interface & runner
│   │   ├── cisa.go                 # CISA KEV JSON parser
│   │   ├── threatfox.go            # ThreatFox CSV / JSON parser
│   │   ├── urlhaus.go              # URLhaus JSON parser
│   │   └── feodo.go                # Feodo Tracker JSON parser
│   ├── config/
│   │   └── config.go               # Env-based config (PORT, SYNC_INTERVAL, etc.)
│   ├── models/
│   │   ├── indicator.go            # Indicator struct, types, severities
│   │   ├── cve.go                  # CVEItem struct
│   │   └── stats.go                # EngineStats & FeedStatus structs
│   └── store/
│       ├── memory.go               # Thread-safe in-memory index
│       └── store.go                # Store interface (Search, InsertBatch, GetStats)
├── tests/
│   ├── collector_test.go           # Feed parser unit tests
│   └── api_test.go                 # REST endpoint integration tests
├── go.mod
├── go.sum
└── Dockerfile                      # Multi-stage scratch/alpine build
```

---

## 3. Feed Endpoints & Ingestion Specifications

### 3.1 CISA KEV (Known Exploited Vulnerabilities)
- **URL:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Method:** `GET` (No auth required)
- **Parse Logic:**
  - Map `vulnerabilities` array to `models.CVEItem`.
  - Also create corresponding `models.Indicator` with `type: "cve"`, `threat_type: "actively_exploited_vuln"`.

### 3.2 Abuse.ch Feodo Tracker
- **URL:** `https://feodotracker.abuse.ch/downloads/ipblocklist.json`
- **Method:** `GET` (No auth required)
- **Parse Logic:**
  - Ingest C2 IP addresses, ports, malware families (`Qakbot`, `Dridex`, `Trickbot`).
  - Set `type: "ipv4"`, `threat_type: "botnet_c2"`, `severity: "critical"`.

### 3.3 Abuse.ch URLhaus
- **URL:** `https://urlhaus-api.abuse.ch/v1/urls/recent/`
- **Method:** `GET` (Direct or fallback open feed: `https://urlhaus.abuse.ch/downloads/json/recent/`)
- **Parse Logic:**
  - Ingest payload delivery URLs and tags.
  - Set `type: "url"`, `threat_type: "payload_delivery"`, `severity: "high"`.

### 3.4 Abuse.ch ThreatFox
- **URL:** `https://threatfox-api.abuse.ch/api/v1/`
- **Payload:** `{"query": "get_iocs", "days": 1}`
- **Fallback / Alternative:** ThreatFox daily export JSON or sanitized sample file if rate-limited.
- **Parse Logic:**
  - Ingest SHA256 hashes, C2 IPs, and domain names.

### 3.5 Offline Fallback / Mock Data (Crucial for CI & Demo)
- If network requests fail (offline development or feed outage), the engine **must not crash**.
- It must log a warning and seed the store with an embedded mock dataset (~100 sample IOCs & 20 CVEs) so the API remains functional immediately.

---

## 4. In-Memory Store Architecture (`internal/store/memory.go`)

```go
type MemoryStore struct {
    mu             sync.RWMutex
    indicatorsByID map[string]*models.Indicator
    indicatorsList []*models.Indicator
    cvesByID       map[string]*models.CVEItem
    cvesList       []*models.CVEItem
    feedStats      map[string]*models.FeedStatus
    startTime      time.Time
}
```

- **Thread Safety:** All reads must use `mu.RLock()`, writes use `mu.Lock()`.
- **Deduplication:** When ingesting an indicator that already exists, update its `last_seen` timestamp and merge `tags` instead of duplicating it.
- **Filtering & Search:** The `ListIndicators(query string, iocType string, page int, limit int)` method must support:
  - Substring search against indicator value and malware family.
  - Filter by `type` (e.g. `ipv4`, `hash_sha256`, `url`).
  - Pagination (`page`, `limit` default 50, max 200).

---

## 5. API Handler Endpoints to Implement

The server must listen on `0.0.0.0:8080` (or `PORT` env var):

1. **`GET /api/v1/health`**
   - Returns `{"status": "ok", "timestamp": "..."}`.
2. **`GET /api/v1/stats`**
   - Returns memory usage (from `runtime.MemStats`), goroutine count, feed sync durations, and total counts. (Matches `EngineStats` schema in `CONTRACTS.md`).
3. **`GET /api/v1/indicators`**
   - Query params: `page` (int), `limit` (int), `type` (string), `search` (string), `severity` (string).
   - Returns:
     ```json
     {
       "total": 38450,
       "page": 1,
       "limit": 50,
       "indicators": [...]
     }
     ```
4. **`GET /api/v1/cve/kev`**
   - Query params: `search` (string), `vendor` (string), `limit` (int).
   - Returns:
     ```json
     {
       "total": 1180,
       "cves": [...]
     }
     ```

---

## 6. Concurrency & Periodic Polling
- Use a background worker in a goroutine with `time.NewTicker(syncInterval)` (default: 30 minutes).
- Run feed updates in parallel using `errgroup.Group` or worker goroutines with `sync.WaitGroup`.
- Handle graceful shutdown via `context.WithCancel` listening to `os.Interrupt` and `syscall.SIGTERM`.

---

## 7. Acceptance Criteria & Verification

When Milestone 1 is complete, run the following verification checks:

1. **Build Verification:**
   ```bash
   cd backend
   go build -o bin/voti-engine cmd/server/main.go
   ```
2. **Run Server:**
   ```bash
   ./bin/voti-engine
   ```
3. **Health Check:**
   ```bash
   curl -s http://localhost:8080/api/v1/health | jq .
   # Expected: {"status": "ok", ...}
   ```
4. **Stats Check (Sub-25MB RAM, Active Counts):**
   ```bash
   curl -s http://localhost:8080/api/v1/stats | jq .
   # Expected: memory_allocated_mb < 25, total_indicators_indexed > 0
   ```
5. **Indicators Query:**
   ```bash
   curl -s "http://localhost:8080/api/v1/indicators?limit=5" | jq .
   ```
