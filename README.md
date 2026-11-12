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

### A fast threat intelligence dashboard and IOC triage tool, built with Go and Next.js.

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Next.js](https://img.shields.io/badge/Next.js-15-black?style=for-the-badge&logo=next.js&logoColor=white)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7?style=for-the-badge)](LICENSE)
<a href="https://www.namtao.com/0rwx/"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/ai-w-dark.svg"><img src=".github/ai-w-light.svg" alt="AI use: Level W (Write), with help from an AI co-writer" height="28"></picture></a>

[What it does](#what-it-does) • [How it works](#how-it-works) • [Performance](#performance) • [Getting started](#getting-started) • [Triaging an IOC](#triaging-an-ioc) • [API](#rest-api) • [Feeds](#threat-feeds-and-credits)

![VOTI SOC triage dashboard](docs/screenshots/dashboard-soc-triage.jpg)

</div>

---

## Why I built this

Most threat intel dashboards I've looked at are either read-only feed viewers or heavyweight enterprise platforms. What I actually wanted during triage was simple: paste a suspicious IP or hash, get an answer in a blink, and walk away with a block rule I can use.

**VOTI** (short for *VOid Threat Intelligence*) is my take on that. A small Go engine pulls in free, reputable threat feeds, keeps everything in memory, and answers lookups in about a millisecond. A Next.js dashboard sits on top with a drag-and-drop layout you can shape around your own shift.

Paste an IP, domain, URL, file hash or CVE (defanged input like `hxxps://evil[.]com` works too) and you get back a verdict, a risk score from 0 to 100, which feeds flagged it, some enrichment, and ready-to-paste **Suricata**, **iptables** and **Markdown ticket** output.

---

## What it does

- **Quick triage for IPs, domains, URLs, hashes and CVEs.** It figures out what kind of indicator you pasted, undoes defanging, checks every feed, follows a URL to its host, and explains how it got the score. A lookup takes about 1 ms on the live dataset.
- **Pulls feeds in parallel.** CISA KEV, ThreatFox, URLhaus and Feodo Tracker all sync at the same time on a timer. Big exports are streamed instead of loaded whole, duplicates are merged, and old entries drop off when a feed stops listing them, so memory doesn't creep up over time.
- **Defangs and writes the rules for you.** Suricata signatures with stable IDs, `iptables`/`ip6tables` drop commands (or DNS sinkhole tips for hostnames), and a Markdown ticket that only ever shows the defanged indicator, so nobody clicks a live link by accident.
- **A dashboard you can rearrange.** Nine widgets you can drag, resize, maximize, hide and bring back. There are three presets, your layout is saved in the browser, and you can export or import it as `voti-layout.json`.
- **Enrichment that respects free tiers.** AbuseIPDB, AlienVault OTX and GeoIP are all optional. Each one caches answers for 6 hours and rate-limits itself, and private or documentation IPs are never sent to anyone.
- **Works offline.** If the feeds can't be reached, the engine keeps whatever it already had, or falls back to a built-in sample that only uses reserved documentation addresses (RFC 5737 / RFC 2606). The dashboard has its own demo mode too, and it's always clearly labelled.

---

## How it works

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

    subgraph UI["Next.js 15 dashboard :3000"]
        GRID["Drag-and-drop grid<br/>(react-grid-layout + Zustand)"]
        K["Cmd+K triage dossier"]
    end

    KEV & TF & UH & FT -->|parallel sync| R --> P --> S
    S --> T
    E --> T --> G
    S & T --> A
    A -->|JSON| GRID & K
```

Here's where things live:

| Path | What's in it |
| :--- | :--- |
| `backend/internal/collector` | Feed collectors, streaming parsers, the sync runner and the offline sample data |
| `backend/internal/store` | The in-memory index: merging, per-feed cleanup, filtering and paging |
| `backend/internal/triage` | Indicator detection, defanging, scoring and the lookup logic |
| `backend/internal/enrichment` | AbuseIPDB, OTX and GeoIP clients with caching and rate limiting |
| `backend/internal/rules` | Suricata, iptables and Markdown generators |
| `backend/internal/api` | Routes, error format, CORS, request logging and panic recovery |
| `frontend/src/components/grid` | The grid, the tile frame and the widget catalog |
| `frontend/src/components/widgets` | The nine widgets and the shared triage card |

The JSON shapes the two halves agree on are written down in [`milestones/CONTRACTS.md`](milestones/CONTRACTS.md).

---

## Performance

I measured these against the live feeds (about 24,400 indicators plus 1,723 KEV entries) on an Apple Silicon laptop.

| What | Result | How I measured it |
| :--- | :--- | :--- |
| Memory at idle (`memory_allocated_mb`) | **about 12 MB** | `GET /api/v1/stats` after a full sync |
| Memory over repeated syncs | **stayed between 11.8 and 12.0 MB over about 150 syncs** | 5-minute soak test, syncing every 2 s while being queried |
| Syncing all four feeds | **about 1 to 2 s** | Engine logs (mostly network time) |
| IOC lookup (`/api/v1/lookup`) | **about 1 ms** round trip | `curl -w %{time_total}` against the live index |
| Triage logic on its own | **about 7 µs** | `BenchmarkLookupLocal` |
| Exact match in the index | **about 40 ns** | `BenchmarkSearchExact`, 40k indicators |
| Worst-case text search | **about 2.2 ms** | `BenchmarkListIndicatorsSearch`, scanning all 40k indicators |
| Engine size | **8.0 MB** static binary, image built `FROM scratch` | `go build -ldflags="-w -s"`, linux/amd64 |

A few things keep it small. Records are never edited in place, so readers don't wait on writers. Repeated strings like tags and family names are stored once. Large exports are streamed rather than read into memory. And a soft Go memory limit (`MEMORY_LIMIT_MB`, 24 by default) plus a cleanup after each sync stop leftover garbage from inflating the numbers.

Want to check them yourself? Run `cd backend && go test -run XXX -bench . ./tests/ ./internal/triage/`.

---

## Getting started

### With Docker Compose

```bash
git clone https://github.com/MrWaifu24/voti.git
cd voti
cp .env.example .env        # every key in here is optional
docker compose up --build
```

Then open **http://localhost:3000**. The engine API is at **http://localhost:8080/api/v1/health**.

### Running it locally

You'll need Go 1.27+ and Node 20+.

```bash
# Terminal 1: the Go engine
cd backend
go run ./cmd/server          # add -offline to run without network access

# Terminal 2: the dashboard
cd frontend
npm install
npm run dev
```

If the engine isn't running, the dashboard switches to **DEMO MODE (OFFLINE)** and shows built-in sample data. Everything in demo mode is labelled, so you won't mistake it for real intel.

### Settings

Everything is configured with environment variables (see [`.env.example`](.env.example)). The ones you're most likely to touch:

| Variable | Default | What it does |
| :--- | :--- | :--- |
| `PORT` | `8080` | Port the engine listens on |
| `SYNC_INTERVAL` / `SYNC_INTERVAL_MINUTES` | `30m` / `30` | How often feeds are refreshed |
| `OFFLINE_MODE` | `false` | Use only the built-in sample data, no network |
| `ABUSECH_AUTH_KEY` | not set | Use the ThreatFox and URLhaus APIs instead of the public bulk exports |
| `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | not set | Turn on live enrichment (AbuseIPDB shows demo data without a key) |
| `GEOIP_ENABLED` | `false` | Look up location and ASN on ip-api.com for IPs the feeds don't cover |
| `MEMORY_LIMIT_MB` | `24` | Soft memory limit for the Go runtime |

---

## Triaging an IOC

Here's the flow I had in mind:

```
1. ALERT        An IP, hash or URL shows up in the SIEM queue or a ticket
2. Cmd+K        Open the triage window from anywhere and paste it (defanged is fine)
3. VERDICT      See the score and a MALICIOUS / SUSPICIOUS / SAFE / UNKNOWN banner
4. EVIDENCE     Check which feeds flagged it, how confident they are, malware families, geo/ASN
5. ACT          Copy the defanged IOC, the Suricata rule, the iptables drop or the ticket in one click
```

![Triage dossier](docs/screenshots/triage-dossier.jpg)

**How the score works.** The strongest single feed match sets the starting score: CISA KEV is 90, an active Feodo C2 is 80, a high-confidence ThreatFox hit is 75, and an online URLhaus URL is 70. Weaker hits from the same feeds count for less. If two or more different feeds agree, it adds 15 points (never going past 100). Live AbuseIPDB data gets averaged in. A score of 75 or more is `MALICIOUS`, 40 to 74 is `SUSPICIOUS`, anything lower is `SAFE`, and if nothing knows about the indicator at all it's `UNKNOWN`.

```bash
$ curl -sg "localhost:8080/api/v1/lookup?ioc=192[.]0[.]2[.]15" | jq '{verdict, composite_score, defanged}'   # -g keeps the brackets literal
{ "verdict": "MALICIOUS", "composite_score": 95, "defanged": "192[.]0[.]2[.]15" }
```

And here's what it generates for that indicator (a documentation address from the sample data):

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

| Endpoint | What you get |
| :--- | :--- |
| `GET /api/v1/health` | A simple liveness check: `{"status":"ok","timestamp":…}` |
| `GET /api/v1/stats` | Engine stats: memory, goroutines, index sizes and each feed's sync status |
| `GET /api/v1/indicators` | Paged indicators. Filters: `page`, `limit` (max 200), `type`, `severity`, `search`, `source`, `threat_type` |
| `GET /api/v1/cve/kev` | CISA KEV entries. Filters: `search`, `vendor`, `limit` |
| `GET /api/v1/lookup?ioc=` | The full triage result, including enrichment and generated rules |
| `POST /api/v1/defang` | Send `{"values": [...]}`, get back `{"defanged": [...]}` |
| `GET /api/v1/malware/top` | The most common malware families across everything indexed |

Errors always come back in the same shape: `{"error": true, "code": "BAD_REQUEST", "message": "…", "timestamp": "…"}`.

---

## Testing

- **Backend:** 51 Go tests covering the feed parsers (using real feed formats), how the store merges and cleans up data, the exact API response fields, CORS, scoring, and enrichment caching and timeouts. They all run with the race detector on.
- **Frontend:** strict TypeScript, ESLint and a production build.
- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs gofmt, vet, the race tests, a smoke test of the real binary in offline mode, the frontend checks, and a Docker image build on every push.

---

## Threat feeds and credits

None of this would work without the people who run these free feeds:

- **[CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** from the U.S. Cybersecurity and Infrastructure Security Agency.
- **[abuse.ch ThreatFox](https://threatfox.abuse.ch/)**, **[URLhaus](https://urlhaus.abuse.ch/)** and **[Feodo Tracker](https://feodotracker.abuse.ch/)**, community tracking of malware, payload URLs and botnet C2 servers.
- **[AlienVault OTX](https://otx.alienvault.com/)** for threat exchange pulses (optional).
- **[AbuseIPDB](https://www.abuseipdb.com/)** for crowd-sourced IP reputation (optional).

Please stick to each provider's terms and rate limits. The default 30-minute sync interval is deliberately gentle on them.

---

## License

MIT. See [LICENSE](LICENSE).
