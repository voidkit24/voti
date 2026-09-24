# Milestone 3: Go Rapid SOC Triage Hub & Enrichment Engine
> **Target Agent / Developer:** Claude Code (Golang Engine Specialist)  
> **Scope:** Entirely within the `backend/` directory (`internal/triage/`, `internal/enrichment/`, `internal/rules/`).  
> **Reference Contract:** Refer to `milestones/CONTRACTS.md` (Section 2.4: `TriageVerdict` JSON Schema).

---

## 1. Objective
Transform the Go engine from a passive feed aggregator into an **active SOC investigation workbench**:
1. Implement instant on-demand IOC lookup (`GET /api/v1/lookup?ioc={value}`) that queries local indexed threat intelligence in **under 25ms**.
2. Automatically detect indicator types (IPv4, SHA256, MD5, Domain, URL, CVE) using fast regex matching.
3. Automatically generate **defanged representations** (e.g., `192[.]0[.]2[.]15`, `hxxp://bad[.]com`).
4. Correlate indicators across multiple active feeds and calculate a **Composite Threat Score (0–100)** and a definitive verdict (`MALICIOUS`, `SUSPICIOUS`, `SAFE`, `UNKNOWN`).
5. Support external enrichment via **AbuseIPDB** and **AlienVault OTX** APIs with an in-memory LRU cache to conserve free tier quotas.
6. Generate 1-click **Defensive Artifacts**: Suricata IDS rule, iptables drop command, and Markdown incident triage summary.

---

## 2. Directory Layout Extensions

```
backend/
├── internal/
│   ├── triage/
│   │   ├── detector.go             # Fast regex type detection (IP, Hash, URL, Domain)
│   │   ├── defanger.go             # Defanging algorithms for safe sharing
│   │   ├── scorer.go               # Composite risk scoring algorithm (0-100)
│   │   └── service.go              # Orchestrates local search + enrichment + verdict
│   ├── enrichment/
│   │   ├── enricher.go             # Enricher interface
│   │   ├── abuseipdb.go            # AbuseIPDB v2 client with rate-limiting
│   │   ├── otx.go                  # AlienVault OTX client
│   │   └── geoip.go                # ASN & Geolocation resolver (Free public API or MaxMind)
│   └── rules/
│       ├── generator.go            # Rule generator interface
│       ├── suricata.go             # Suricata rule builder
│       ├── iptables.go             # Firewall command builder
│       └── markdown.go             # Analyst Incident Triage ticket formatter
```

---

## 3. Core Logic Specifications

### 3.1 Indicator Detection & Defanging (`internal/triage/detector.go` & `defanger.go`)
- **Detection Types:**
  - `ipv4`: `^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`
  - `sha256`: `^[a-fA-F0-9]{64}$`
  - `md5`: `^[a-fA-F0-9]{32}$`
  - `cve`: `^CVE-\d{4}-\d{4,7}$` (case-insensitive)
  - `url`: `^https?://`
  - `domain`: Valid FQDN regex.
- **Defanging Logic:**
  - Replace `.` with `[.]` in IPs and domains.
  - Replace `http://` with `hxxp://` and `https://` with `hxxps://`.

### 3.2 Composite Threat Scoring Algorithm (`internal/triage/scorer.go`)
Compute score $S \in [0, 100]$:
- **Base Match Weight:**
  - Feodo Tracker match: +80 points (active verified C2).
  - ThreatFox high-confidence match: +75 points.
  - URLhaus active payload match: +70 points.
  - CISA KEV match: +90 points.
- **Multi-Feed Correlation Bonus:**
  - If indicator matches $\ge 2$ distinct feeds, add +15 bonus points (capped at 100).
- **External Enrichment Weight:**
  - AbuseIPDB `abuseConfidenceScore` factored into score average if available.
- **Verdict Thresholds:**
  - $S \ge 75$: `MALICIOUS`
  - $40 \le S < 75$: `SUSPICIOUS`
  - $1 \le S < 40$: `SAFE`
  - If not found in any feed: `UNKNOWN` (Score: 0).

### 3.3 External Enrichment with Safe Fallback (`internal/enrichment/`)
- Check environment variables: `ABUSEIPDB_API_KEY`, `OTX_API_KEY`.
- If key is **not set**, return synthetic mock enrichment for testing/demo without throwing an error:
  ```json
  {
    "abuseipdb": {
      "abuse_confidence_score": 85,
      "total_reports": 24,
      "note": "Demo enrichment (configure ABUSEIPDB_API_KEY for live data)"
    }
  }
  ```
- If key **is set**, query upstream API, cache result in memory with a 6-hour TTL to prevent quota exhaustion.

### 3.4 Defensive Rule Generator (`internal/rules/`)
Given an IOC `192.0.2.15` associated with `Qakbot`:
1. **Suricata:**
   ```
   alert ip any any -> 192.0.2.15 any (msg:"VOTI IOC Detected - Qakbot C2"; reference:url,voti.local; sid:9000001; rev:1;)
   ```
2. **iptables:**
   ```
   iptables -A INPUT -s 192.0.2.15 -j DROP
   iptables -A OUTPUT -d 192.0.2.15 -j DROP
   ```
3. **Markdown Ticket:**
   ```markdown
   ### VOTI Threat Triage Report
   - **Indicator:** `192[.]0[.]2[.]15` (IPv4)
   - **Verdict:** MALICIOUS (Risk Score: 92/100)
   - **Threat Family:** Qakbot
   - **Feeds:** Feodo Tracker, ThreatFox
   - **First Seen:** 2026-09-24T12:00:00Z
   ```

---

## 4. API Endpoints to Expose

1. **`GET /api/v1/lookup`**
   - Query parameter: `ioc` (string, required). Example: `/api/v1/lookup?ioc=192.0.2.15`.
   - Returns the complete `TriageVerdict` object as defined in `CONTRACTS.md`.
2. **`POST /api/v1/defang`**
   - Body: `{"values": ["https://evil.com", "1.1.1.1"]}`
   - Returns: `{"defanged": ["hxxps://evil[.]com", "1[.]1[.]1[.]1"]}`

---

## 5. Acceptance Criteria & Verification

1. **Unit Test Suite:**
   ```bash
   cd backend
   go test -v ./internal/triage/... ./internal/rules/...
   ```
   - Must verify detection regexes for IP, URL, Hash, and CVE.
   - Must verify defanger escapes protocols and dots correctly.
   - Must verify scoring weights and verdict assignment.

2. **Integration Lookup Test:**
   ```bash
   curl -s "http://localhost:8080/api/v1/lookup?ioc=192.0.2.15" | jq .
   ```
   - Must respond in **under 25 milliseconds**.
   - Must contain `verdict`, `composite_score`, `defanged`, and `defensive_artifacts`.
