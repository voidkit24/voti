# VOTI: VOid Threat Intelligence
## Master Architectural Blueprint & Implementation Plan

> **Codename:** VOTI (`VOid Threat Intelligence`)  
> **Core Architecture:** **Go (Golang)** + **Next.js 15 (TypeScript)**  
> **Design Philosophy:** Fast, compiled, lightweight, data-efficient, low memory footprint.  
> **Aesthetic:** Dark Synth / Neo-Brutalist Cyberpunk (Deep obsidian `#050508`, electric purple `#a855f7` / `#7c3aed`, sharp geometric edges, monospace telemetry).  
> **Primary Role Focus:** **SOC Analyst / Incident Responder** (Rapid IOC triage, live multi-feed correlation, AbuseIPDB/OTX enrichment, high-throughput ingestion).

---

## 1. Executive Summary & Vision

**VOTI** is an open-source, high-throughput Cyber Threat Intelligence (CTI) and Incident Triage platform engineered for modern Security Operations Centers (SOCs) and incident responders. 

Built with a **compiled Go backend** and a **Next.js 15 frontend**, VOTI provides:
1. **High-Throughput Concurrent Ingestion:** Go routines asynchronously stream and deduplicate tens of thousands of threat indicators from top open-source feeds (CISA KEV, Abuse.ch ThreatFox/URLhaus/Feodo Tracker, AlienVault OTX, AbuseIPDB) with minimal CPU and memory usage.
2. **Instant SOC IOC Triage & Pivot:** Instant lookup bar to investigate any suspicious IP, domain, hash, or URL with multi-source reputation scoring and contextual evidence in under 50ms.
3. **Total Customizability:** Draggable, resizable, and configurable dashboard tiles (`react-grid-layout`) tuned to analyst workflows (e.g., *Active Shift Triage*, *Ransomware C2 Watch*, *Executive Pulse*).
4. **Moody, High-Contrast Visuals:** Obsidian and neon-purple aesthetic designed for dark SOC environments with sharp, brutalist borders and monospace telemetry.
5. **Zero-Fluff Deployment:** Self-contained compiled binary backend + lightweight Next.js frontend, deployable anywhere via a clean single `docker-compose.yml`.

---

## 2. Why Go + Next.js Makes This Stand Out to Employers

Most portfolio projects use heavy, slow Python scripts or basic Node wrappers. Deploying a **Go-powered security engine** immediately signals senior-level engineering rigor:

| Criterion | Standard Student Project | VOTI (Go + Next.js Engine) |
| :--- | :--- | :--- |
| **Backend Engine** | Interpreted Python/Node script | **Compiled Go binary** (Zero runtime dependencies, sub-15MB RAM usage) |
| **Concurrency** | Sequential HTTP requests | **Goroutines + Channels** (Parallel multi-feed polling in milliseconds) |
| **Triage Speed** | 2-5 second lookups | **Sub-50ms local cached lookup** |
| **SOC Applicability**| Static charts, no workflow | **Active Incident Triage**, indicator deduplication & confidence scoring |
| **Extensibility** | Hardcoded logic | **Pluggable Feed Collector interface in Go** |
| **Deployment** | Complex dependency hell | **Single Go binary or 1-command Docker Compose** |

### Employer Pitch:
> *"VOTI demonstrates full-lifecycle security engineering: writing high-performance systems code in Go to ingest and normalize threat telemetry at scale, paired with an analyst-centric dashboard built in Next.js that solves the real-world SOC problem of alert fatigue and slow IOC triage."*

---

## 3. High-Level Architecture

```
                          +-------------------------------------------------+
                          |             External Threat Feeds               |
                          |  CISA KEV  |  ThreatFox  |  URLhaus  |  OTX      |
                          +------------------------+------------------------+
                                                   |
                                            (Goroutine Poll)
                                                   v
+-----------------------------------------------------------------------------------------+
| VOTI Engine (Golang Binary)                                                             |
|                                                                                         |
|   +--------------------------+    +-----------------------+    +--------------------+   |
|   | Feed Collectors (Go)     |--->| Ingestion Pipeline    |--->| In-Memory Cache    |   |
|   | - Concurrent HTTP clients|    | - Normalizer & Parser |    | - Sync.Map / Ristretto|
|   | - Rate limiter & backoff |    | - Deduplication Engine|    | - Fast hash index  |   |
|   +--------------------------+    +-----------------------+    +---------+----------+   |
|                                                                          |              |
|   +--------------------------------------------------------------------+ |              |
|   | High-Speed REST & WebSocket API (Go net/http or Chi)                | |              |
|   | - `GET /api/v1/indicators` (Paginated, filterable)                 |<+              |
|   | - `GET /api/v1/lookup?ioc=...` (Instant multi-source SOC triage)   |                |
|   | - `GET /api/v1/cve/kev` (Active exploitation watch)                |                |
|   | - `WS  /ws/stream` (Real-time live IOC firehose)                   |                |
|   +--------------------------------------------------------------------+                |
+--------------------------------------------+--------------------------------------------+
                                             | (REST + WebSockets)
                                             v
+-----------------------------------------------------------------------------------------+
| VOTI Frontend (Next.js 15 / TypeScript / Tailwind CSS)                                  |
|                                                                                         |
|   +-----------------------+   +------------------------+   +------------------------+   |
|   | Quick Triage Bar      |   | Resizable Grid Canvas  |   | Visual Analytics       |   |
|   | - Instant IP/Hash/URL |   | - Drag-and-drop tiles  |   | - Threat trend charts  |   |
|   | - Multi-source score  |   | - Persistent layouts   |   | - Attack origin map    |   |
|   | - Verdict badge       |   | - Custom widget toggle |   | - Malware breakdown    |   |
|   +-----------------------+   +------------------------+   +------------------------+   |
|                                                                                         |
|   Aesthetic: Moody Obsidian (`#050508`) + Electric Violet (`#a855f7`) + Sharp Borders  |
+-----------------------------------------------------------------------------------------+
```

---

## 4. UI/UX Design System: Dark Synth & Rough Edges

Designed specifically for dark security operations centers:
- **Base Canvas:** `#050508` (Obsidian Void).
- **Cards & Surfaces:** `#0c0a14` (Deep Charcoal with subtle indigo undertones).
- **Borders:** `1px solid rgba(168, 85, 247, 0.25)` (Geometric, razor-sharp edges; `rounded-none` or `rounded-xs`).
- **Primary Glow / Accents:** `#a855f7` (Electric Violet), `#7c3aed` (Deep Purple).
- **Monospace Data:** Hashes, IPs, ASNs, and timestamps rendered in `JetBrains Mono` or `Fira Code`.
- **Verdict Badges:**
  - **MALICIOUS:** `#ef4444` (Vivid Crimson, glowing pulse).
  - **SUSPICIOUS:** `#f97316` (Amber Alert).
  - **BENIGN / SAFE:** `#10b981` (Emerald).
  - **UNKNOWN / UNRATED:** `#64748b` (Slate).

---

## 5. Staged Milestone Roadmap

To ensure rapid, verifiable progress, development is structured into **5 distinct milestones**. Each milestone produces a fully working, testable product increment.

---

### Milestone 1: The Core Go Engine & Concurrent Ingestion
> **Goal:** Build the lightweight, high-performance Go backend with concurrent feed parsers and instant REST endpoints.

- [ ] **M1.1: Project Skeleton:** Setup Go module (`voti-engine`), structured layout (`cmd/server`, `internal/collector`, `internal/models`, `internal/api`).
- [ ] **M1.2: Feed Ingestion Interface:** Define the `Collector` interface in Go.
  - Implement **CISA KEV collector** (JSON parser).
  - Implement **Abuse.ch ThreatFox collector** (IOC parser).
  - Implement **Abuse.ch URLhaus collector** (Malicious payload URLs).
  - Implement **Feodo Tracker collector** (C2 botnet IPs).
- [ ] **M1.3: Concurrency & Storage:**
  - Ingest feeds concurrently using Goroutines and `sync.WaitGroup`.
  - In-memory thread-safe cache (`sync.RWMutex` / Ristretto) with lightning-fast hash/IP lookups.
  - Optional local persistence via SQLite / JSON snapshots for zero-setup persistence.
- [ ] **M1.4: REST API Server:**
  - Setup high-speed router (Chi or Gin) with structured JSON logging and CORS.
  - Endpoints:
    - `GET /api/v1/health`
    - `GET /api/v1/indicators` (with search, type filter, pagination)
    - `GET /api/v1/cve` (CISA KEV list)
    - `GET /api/v1/stats` (feed counts, last sync time, memory footprint)
- [ ] **Verification:** Benchmarking test showing sub-5ms API response times and sub-20MB RAM usage.

---

### Milestone 2: Next.js 15 Frontend & Moody Terminal Aesthetic
> **Goal:** Create the signature dark-purple interface and wire it to the Go backend.

- [ ] **M2.1: Next.js Setup:** Initialize Next.js 15 (TypeScript, Tailwind CSS, Lucide icons).
- [ ] **M2.2: Design Tokens & Components:**
  - Implement the obsidian/purple theme palette, geometric borders, and monospace telemetry.
  - Build rough-edge primitives: `CyberCard`, `TelemetryBadge`, `NeonButton`, `StatusIndicator`.
- [ ] **M2.3: Core Dashboard Views:**
  - **Header Telemetry Bar:** Active feeds status, total indexed IOCs, memory footprint, sync timer.
  - **Live IOC Stream Table:** Real-time indicator feed with type badges, malware families, and confidence scores.
  - **CISA KEV Exploit Watch:** Interactive vulnerability tracker highlighting actively weaponized CVEs and due dates.
- [ ] **M2.4: API Client & Demo Fallback:**
  - Direct connection to Go backend.
  - Automatic fallback to embedded mock telemetry when the Go backend is not yet started (instant GitHub preview).

---

### Milestone 3: Rapid SOC Triage Hub & Enrichment Engine
> **Goal:** Build the primary feature for SOC Analysts: an on-demand investigation tool that correlates any indicator across feeds.

- [ ] **M3.1: Global Triage Search Bar:**
  - Hotkey-accessible (`Cmd+K` or `/`) input supporting IPs, domains, SHA256/MD5 hashes, and URLs.
  - Automatic indicator type detection (Regex validation for IPv4, SHA256, Domain, URL, CVE).
- [ ] **M3.2: Multi-Source Enrichment in Go:**
  - Enrich queried indicator across cached local feeds + external AbuseIPDB / AlienVault OTX APIs (with rate-limit caching).
  - Unified verdict engine: calculates a **Composite Threat Score (0–100)** and a clear triage verdict (`MALICIOUS`, `SUSPICIOUS`, `SAFE`).
- [ ] **M3.3: Triage Dossier Modal:**
  - Displays indicator details: First seen, source feeds, associated malware families, geolocation/ASN (for IPs), and DNS reputation.
  - 1-Click SOC Actions:
    - Copy Defanged IOC (e.g. `hxxps://malicious[.]com`, `192[.]168[.]1[.]1`).
    - Copy FireWall / Suricata / Snort block rule.
    - Export Triage Summary Markdown for incident ticket updates.

---

### Milestone 4: Immense Customizability & Modular Grid
> **Goal:** Fulfill the core vision of immense customizability and total control over data displays.

- [ ] **M4.1: Drag-and-Drop Tile Grid:**
  - Integrate `react-grid-layout` with responsive breakpoints.
  - Analysts can drag, resize, maximize, or remove any widget.
- [ ] **M4.2: Layout Presets & State Persistence:**
  - Built-in presets:
    - *SOC Triage Shift* (Triage bar + Live IOCs + C2 Botnet tracker).
    - *Vulnerability & Patch Mgmt* (CISA KEV + Ransomware campaigns + CVE timeline).
    - *Threat Hunter Overview* (Full multi-feed grid + Geo heatmap).
  - Custom user layouts saved automatically to `localStorage` with JSON Import/Export.
- [ ] **M4.3: Widget Customizer:**
  - Ability to filter specific widgets by threat confidence (>80%), malware family, or feed source.

---

### Milestone 5: Production Packaging, Docker, & Employer Showcase
> **Goal:** Package VOTI for seamless one-command deployment and craft an employer-winning GitHub repository.

- [ ] **M5.1: Multi-Stage Docker Build:**
  - Go backend compiled into a minimal scratch/Alpine image (~15MB).
  - Next.js frontend built into a lightweight standalone container.
  - Single `docker-compose.yml` orchestrating the full platform.
- [ ] **M5.2: Public Safety & Zero-Secret Audit:**
  - Ensure all API keys are strictly in `.env.example`.
  - Thorough `.gitignore` configuration.
  - Offline demo mode enabled by default if no external API keys are configured.
- [ ] **M5.3: Employer-Ready README.md:**
  - High-resolution dark-mode UI screenshots & architecture diagram.
  - Quickstart instructions (`docker compose up` in 30 seconds).
  - Performance benchmarks (Go memory footprint vs Python/Node, sub-50ms query latency).
  - Detailed SOC triage walkthrough.

---

## 6. How to Fit VOTI on Your Resume (SOC Analyst Focus)

### Resume Experience / Projects Section:

**VOTI — Real-Time Threat Intelligence & IOC Triage Platform**  
*Technologies: Go (Golang), Next.js 15, TypeScript, Tailwind CSS, Docker, AbuseIPDB, CISA KEV, AlienVault OTX*  
*GitHub: [github.com/username/voti] | Demo: [voti.demo]*

*   **High-Throughput Feed Aggregation:**  
    *Built a high-concurrency CTI ingestion engine in Go utilizing goroutines to stream and normalize 25,000+ daily indicators across 5 open-source threat feeds (CISA KEV, ThreatFox, Feodo Tracker, OTX), achieving sub-15ms parsing and deduplication.*
*   **Rapid SOC Incident Triage:**  
    *Designed an on-demand IOC triage engine providing multi-source reputation scoring and automatic defanging, cutting down indicator investigation time for Tier-1/Tier-2 SOC analysts from minutes to sub-50ms.*
*   **Actionable Defensive Outputs:**  
    *Automated defensive artifact generation directly from correlated threat data, enabling instant creation of Suricata block rules, firewall blacklists, and sanitized incident ticket summaries.*
*   **Customizable Operations Dashboard:**  
    *Developed a dark-mode, modular operations interface in Next.js 15 and TypeScript featuring a customizable drag-and-drop tile grid, persistent analyst presets, and real-time telemetry streaming.*

---

## 7. Next Immediate Action

We are ready to begin **Milestone 1**:
1. Initialize the Go backend project structure (`backend/`).
2. Implement the core models and feed collectors (CISA KEV + ThreatFox).
3. Verify concurrent ingestion speed and memory footprint.
