<div align="center">

```
 __      __  ____   _______  _____
 \ \    / / / __ \ |__   __||_   _|
  \ \  / / | |  | |   | |     | |
   \ \/ /  | |  | |   | |     | |
    \  /   | |__| |   | |    _| |_
     \/     \____/    |_|   |_____|
  VOID THREAT INTELLIGENCE PLATFORM
```

### High-throughput, compiled Cyber Threat Intelligence (CTI) & Rapid SOC Triage Platform built with Go and Next.js.

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Next.js](https://img.shields.io/badge/Next.js-15-black?style=for-the-badge&logo=next.js&logoColor=white)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7?style=for-the-badge)](LICENSE)

[Capabilities](#key-capabilities) • [Architecture](#architecture) • [Benchmarks](#benchmarks) • [Quickstart](#quickstart-in-30-seconds) • [Triage Walkthrough](#soc-analyst-triage-walkthrough) • [API](#rest-api) • [Feeds](#threat-feeds--attributions)

![VOTI SOC triage dashboard](docs/screenshots/dashboard-soc-triage.jpg)

</div>

---

## Overview

**VOTI** (`VOid Threat Intelligence`) turns free, authoritative threat feeds into an analyst workbench. A single statically compiled **Go engine** concurrently ingests, normalizes and deduplicates tens of thousands of indicators into a lock-protected in-memory index, then answers IOC lookups in about a millisecond. A **Next.js 15** operations terminal puts that data on a drag-and-drop grid tuned for SOC shift work.

Paste any IP, domain, URL, hash or CVE (defanged input is fine) and VOTI returns a verdict, a composite 0–100 risk score, the feeds that list it, enrichment, and ready-to-paste **Suricata**, **iptables** and **Markdown incident** artifacts.

---

## Key Capabilities

- **Sub-25ms SOC triage engine (IP, domain, URL, hash, CVE).** Regex type detection with automatic *refanging* of analyst input (`hxxps://evil[.]com` → `https://evil.com`), multi-feed correlation, URL→host pivoting, and a transparent composite scoring model. Measured at ~1 ms per HTTP round trip on the live dataset.
- **Concurrent goroutine feed ingestion.** CISA KEV, ThreatFox, URLhaus and Feodo Tracker sync in parallel on a ticker, stream-decode multi-megabyte exports, dedupe within and across syncs, and evict records that age out of each feed's window, so memory stays bounded.
- **Defanging & one-click rule generation.** Suricata signatures with stable local-range SIDs and hex-escaped content, `iptables`/`ip6tables` drops (or DNS-sinkhole guidance for hostnames), and a Markdown triage ticket that only ever contains the defanged IOC.
- **Modular drag-and-drop cyberpunk grid.** Nine widgets on a `react-grid-layout` canvas that can be dragged, resized, maximized, hidden and restored, with three one-click presets, `localStorage` persistence and JSON import/export (`voti-layout.json`).
- **Enrichment without quota burn.** Optional AbuseIPDB, AlienVault OTX and GeoIP clients, each behind a bounded TTL-LRU cache (6 h) and a token-bucket rate limiter. Private and documentation IPs are never sent to third parties.
- **Offline by design.** If feeds are unreachable, the engine serves an embedded sample dataset built only from RFC 5737 / RFC 2606 documentation values and keeps stale live data rather than dropping it. The frontend has its own clearly labelled demo mode.

---

## Architecture

```mermaid
flowchart LR
    subgraph Feeds["Open threat feeds"]
        KEV["CISA KEV<br/>(exploited CVEs)"]
        TF["abuse.ch ThreatFox<br/>(malware IOCs)"]
        UH["abuse.ch URLhaus<br/>(payload URLs)"]
        FT["abuse.ch Feodo Tracker<br/>(botnet C2)"]
    end

    subgraph Engine["Go engine :8080 (single static binary)"]
        R["Runner<br/>ticker + WaitGroup,<br/>one goroutine per feed"]
        P["Stream parsers<br/>normalize · intern · dedupe"]
        S[("In-memory store<br/>sync.RWMutex<br/>by-ID / by-value index")]
        T["Triage service<br/>detect · score · correlate"]
        E["Enrichers<br/>AbuseIPDB · OTX · GeoIP<br/>(TTL-LRU + rate limit)"]
        G["Rule generators<br/>Suricata · iptables · Markdown"]
        A["net/http REST API<br/>CORS · logging · recovery"]
    end

    subgraph UI["Next.js 15 terminal :3000"]
        GRID["Drag-and-drop grid<br/>(react-grid-layout + Zustand)"]
        K["Cmd+K triage dossier"]
    end

    KEV & TF & UH & FT -->|parallel sync| R --> P --> S
    S --> T
    E --> T --> G
    S & T --> A
    A -->|JSON| GRID & K
```

| Path | Responsibility |
| :--- | :--- |
| `backend/internal/collector` | Feed collectors, streaming parsers, runner, embedded offline fixtures |
| `backend/internal/store` | Thread-safe index: upsert/merge, per-feed snapshot eviction, filtered pagination |
| `backend/internal/triage` | IOC detection, refanging/defanging, composite scorer, lookup orchestration |
| `backend/internal/enrichment` | AbuseIPDB, OTX and GeoIP clients with TTL-LRU cache and token-bucket limiter |
| `backend/internal/rules` | Suricata / iptables / Markdown artifact generators |
| `backend/internal/api` | Routes, JSON error contract, CORS, structured request logging, panic recovery |
| `frontend/src/components/grid` | Grid canvas, tile chrome, widget catalog |
| `frontend/src/components/widgets` | Nine dashboard widgets and the shared triage dossier card |

The JSON contracts between the two halves are specified in [`milestones/CONTRACTS.md`](milestones/CONTRACTS.md).

---

## Benchmarks

All figures were measured on the live feeds (~24,400 indicators plus 1,723 KEV entries) on an Apple Silicon laptop.

| Metric | VOTI result | How it was measured |
| :--- | :--- | :--- |
| Idle heap (`memory_allocated_mb`) | **~12 MB** | `GET /api/v1/stats` after a full live sync |
| Heap stability over repeated syncs | **11.8 → 12.0 MB over ~150 syncs** | 5-minute soak at a 2 s sync interval under query load |
| Full four-feed sync (parallel) | **~1–2 s wall clock** | Engine logs, network-bound |
| IOC lookup (`/api/v1/lookup`) | **~1 ms** HTTP round trip | `curl -w %{time_total}` against the live index |
| Triage computation (in-process) | **~7 µs** | `BenchmarkLookupLocal` |
| Exact value index lookup | **~40 ns** | `BenchmarkSearchExact`, 40k indicators |
| Worst-case substring search | **~2.2 ms** | `BenchmarkListIndicatorsSearch`, full scan of 40k indicators |
| Engine artifact | **8.0 MB** static binary, `FROM scratch` image | `go build -ldflags="-w -s"`, linux/amd64 |

Why it stays small: records are immutable (updates swap pointers, so readers never block on writers or copy), repeated strings and tag sets are interned per parse, multi-megabyte exports are stream-decoded, and a soft Go memory limit (`MEMORY_LIMIT_MB`, default 24) plus a post-sync GC keep garbage from inflating the idle footprint.

Reproduce: `cd backend && go test -run XXX -bench . ./tests/ ./internal/triage/`.

---

## Quickstart in 30 Seconds

### Docker Compose

```bash
git clone https://github.com/your-username/voti.git
cd voti
cp .env.example .env        # every key is optional
docker compose up --build
```

- Dashboard: **http://localhost:3000**
- Engine API: **http://localhost:8080/api/v1/health**

### Local development

```bash
# Terminal 1: Go engine (Go 1.27+)
cd backend
go run ./cmd/server          # add -offline to run without network access

# Terminal 2: operations terminal (Node 20+)
cd frontend
npm install
npm run dev
```

If the engine isn't running, the dashboard switches to **DEMO MODE (OFFLINE)** and uses an embedded sample dataset. Every demo value is labelled as such, so it's never mistaken for live intelligence.

### Configuration

All settings are environment variables (see [`.env.example`](.env.example)). The most useful:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PORT` | `8080` | Engine listen port |
| `SYNC_INTERVAL` / `SYNC_INTERVAL_MINUTES` | `30m` / `30` | Feed polling interval |
| `OFFLINE_MODE` | `false` | Serve the embedded dataset, no network |
| `ABUSECH_AUTH_KEY` | — | Use the ThreatFox / URLhaus APIs (public bulk exports otherwise) |
| `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | — | Live enrichment (AbuseIPDB demo data otherwise) |
| `GEOIP_ENABLED` | `false` | ip-api.com geo lookups for IPs without feed geo data |
| `MEMORY_LIMIT_MB` | `24` | Go soft memory limit |

---

## SOC Analyst Triage Walkthrough

```
1. ALERT        An IP / hash / URL lands in the SIEM queue or a ticket
2. Cmd+K        Open the triage dossier from anywhere; paste it (defanged is fine)
3. VERDICT      Score dial + MALICIOUS / SUSPICIOUS / SAFE / UNKNOWN banner
4. EVIDENCE     Matching feeds with confidence, malware families, categories, geo/ASN
5. ACT          One click copies the defanged IOC, Suricata rule, iptables drop or ticket
```

![Triage dossier](docs/screenshots/triage-dossier.jpg)

**Scoring model.** The strongest single feed match sets the base score: CISA KEV 90, active Feodo C2 80, high-confidence ThreatFox 75, online URLhaus 70, with weaker evidence from the same feeds scoring lower. Listing by two or more distinct feeds adds a +15 correlation bonus (capped at 100). Live AbuseIPDB reputation is averaged in. Verdict bands: ≥75 `MALICIOUS`, 40–74 `SUSPICIOUS`, below 40 `SAFE`, and no evidence at all is `UNKNOWN`.

```bash
$ curl -sg "localhost:8080/api/v1/lookup?ioc=192[.]0[.]2[.]15" | jq '{verdict, composite_score, defanged}'   # -g: literal brackets
{ "verdict": "MALICIOUS", "composite_score": 95, "defanged": "192[.]0[.]2[.]15" }
```

Generated artifacts for that indicator (a documentation address from the offline dataset):

```suricata
alert ip any any -> 192.0.2.15 any (msg:"VOTI IOC Detected - QakBot C2"; reference:url,voti.local; classtype:trojan-activity; sid:9144416; rev:1;)
```

```bash
iptables -A INPUT -s 192.0.2.15 -j DROP
iptables -A OUTPUT -d 192.0.2.15 -j DROP
```

### Layout presets

| Preset | Widgets |
| :--- | :--- |
| **Active SOC Triage** | Quick triage lookup · Live IOC firehose · Botnet C2 alert list |
| **Ransomware & C2 Watch** | Malware family breakdown · ThreatFox payload tracker · Botnet C2 nodes |
| **Vulnerability / KEV Hotlist** | CISA KEV exploitation watch · Due-date countdown · CVE vendor breakdown |

![KEV hotlist preset](docs/screenshots/kev-hotlist.jpg)

---

## REST API

| Endpoint | Description |
| :--- | :--- |
| `GET /api/v1/health` | Liveness: `{"status":"ok","timestamp":…}` |
| `GET /api/v1/stats` | Engine telemetry: memory, goroutines, index sizes, per-feed sync status |
| `GET /api/v1/indicators` | `page`, `limit` (≤200), `type`, `severity`, `search`, `source`, `threat_type` |
| `GET /api/v1/cve/kev` | CISA KEV entries: `search`, `vendor`, `limit` |
| `GET /api/v1/lookup?ioc=` | Full triage verdict with enrichment and defensive artifacts |
| `POST /api/v1/defang` | `{"values": [...]}` → `{"defanged": [...]}` |
| `GET /api/v1/malware/top` | Top malware families across the whole index |

Every non-200 response uses one error shape: `{"error": true, "code": "BAD_REQUEST", "message": "…", "timestamp": "…"}`.

---

## Quality

- **Backend:** 51 Go tests (parsers against real feed shapes, store merge/eviction semantics, API contract key sets, CORS, scoring bands, enrichment caching and timeouts), all run under `-race`.
- **Frontend:** strict TypeScript, ESLint and a production build in CI.
- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)): gofmt, vet, race tests, an offline-mode smoke test of the real binary, frontend lint/type-check/build, and a Docker image build.

---

## Threat Feeds & Attributions

VOTI is built on the generosity of the community intelligence ecosystem:

- **[CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**: U.S. Cybersecurity and Infrastructure Security Agency.
- **[abuse.ch ThreatFox](https://threatfox.abuse.ch/)**, **[URLhaus](https://urlhaus.abuse.ch/)** and **[Feodo Tracker](https://feodotracker.abuse.ch/)**: community malware, payload-URL and botnet C2 tracking.
- **[AlienVault OTX](https://otx.alienvault.com/)**: open threat exchange pulses (optional enrichment).
- **[AbuseIPDB](https://www.abuseipdb.com/)**: crowd-sourced IP reputation (optional enrichment).

Please respect each provider's terms of use and rate limits. The default 30-minute sync interval is intentionally polite.

---

## License

MIT, see [LICENSE](LICENSE).
