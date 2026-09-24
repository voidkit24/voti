# VOTI: Data Contracts & Architecture Specifications
## Cross-Milestone Integration Standards

> **Purpose:** This document defines the shared API schemas, data models, network ports, and design contracts between the **Golang Backend Engine** (Milestones 1 & 3) and the **Next.js Frontend** (Milestones 2 & 4). Any agent or developer working on any milestone must strictly adhere to these specifications to ensure seamless concurrent development.

---

## 1. Network & Environment Topology

| Service | Dev URL | Docker URL | Description |
| :--- | :--- | :--- | :--- |
| **Go Backend Engine** | `http://localhost:8080` | `http://backend:8080` | High-throughput CTI Ingestion & Triage REST API |
| **Next.js Frontend** | `http://localhost:3000` | `http://frontend:3000` | Dark-synth modular SOC operations dashboard |

### CORS Requirements (Go Backend)
The Go backend must permit requests from:
- `http://localhost:3000`
- `http://127.0.0.1:3000`
- Headers: `Content-Type`, `Authorization`, `X-Requested-With`
- Methods: `GET`, `POST`, `OPTIONS`

---

## 2. Shared Data Models (JSON Schemas)

### 2.1 Unified Indicator Model (`Indicator`)
Represents an atomic Threat Indicator normalized from any upstream feed.

```json
{
  "id": "ioc-feodo-192-0-2-15",
  "value": "192.0.2.15",
  "type": "ipv4", 
  "threat_type": "botnet_c2",
  "malware_family": "Qakbot",
  "confidence": 90,
  "severity": "critical",
  "source": "feodo_tracker",
  "first_seen": "2026-09-24T12:00:00Z",
  "last_seen": "2026-09-25T00:30:00Z",
  "tags": ["c2", "banking_trojan", "active"],
  "context": {
    "port": 443,
    "asn": "AS13335",
    "country": "US"
  }
}
```

#### Allowed Enums:
- `type`: `"ipv4"`, `"ipv6"`, `"domain"`, `"url"`, `"sha256"`, `"md5"`, `"cve"`
- `severity`: `"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`
- `source`: `"cisa_kev"`, `"threatfox"`, `"urlhaus"`, `"feodo_tracker"`, `"alienvault_otx"`, `"abuseipdb"`

---

### 2.2 CISA KEV Vulnerability Model (`CVEItem`)
Represents an actively exploited vulnerability from CISA KEV.

```json
{
  "cve_id": "CVE-2024-21413",
  "vendor": "Microsoft",
  "product": "Outlook",
  "vulnerability_name": "Microsoft Outlook Remote Code Execution Vulnerability",
  "date_added": "2024-02-14",
  "short_description": "Microsoft Outlook contains a remote code execution vulnerability...",
  "required_action": "Apply mitigations per vendor instructions.",
  "due_date": "2024-03-05",
  "known_ransomware_campaign_use": "Known",
  "notes": ""
}
```

---

### 2.3 System Telemetry & Ingestion Stats (`EngineStats`)
Endpoint: `GET /api/v1/stats`

```json
{
  "status": "operational",
  "uptime_seconds": 1420,
  "memory_allocated_mb": 14.8,
  "goroutines_active": 18,
  "total_indicators_indexed": 38450,
  "total_cves_indexed": 1180,
  "feeds": [
    {
      "name": "cisa_kev",
      "status": "healthy",
      "last_sync": "2026-09-25T01:30:00Z",
      "count": 1180,
      "sync_duration_ms": 120
    },
    {
      "name": "threatfox",
      "status": "healthy",
      "last_sync": "2026-09-25T01:35:00Z",
      "count": 14200,
      "sync_duration_ms": 280
    },
    {
      "name": "urlhaus",
      "status": "healthy",
      "last_sync": "2026-09-25T01:35:00Z",
      "count": 18500,
      "sync_duration_ms": 310
    },
    {
      "name": "feodo_tracker",
      "status": "healthy",
      "last_sync": "2026-09-25T01:40:00Z",
      "count": 4570,
      "sync_duration_ms": 85
    }
  ]
}
```

---

### 2.4 SOC Triage Lookup & Verdict Model (`TriageVerdict`)
Endpoint: `GET /api/v1/lookup?ioc={value}`

```json
{
  "query": "192.0.2.15",
  "detected_type": "ipv4",
  "verdict": "MALICIOUS",
  "composite_score": 92,
  "defanged": "192[.]0[.]2[.]15",
  "first_detected": "2026-09-20T10:15:00Z",
  "last_detected": "2026-09-25T00:30:00Z",
  "threat_categories": ["Botnet C2", "Banking Trojan"],
  "associated_malware": ["Qakbot", "BlackBasta"],
  "matched_feeds": [
    {
      "feed": "feodo_tracker",
      "confidence": 100,
      "details": "Active C2 node on port 443"
    },
    {
      "feed": "threatfox",
      "confidence": 85,
      "details": "Associated with Qakbot payload delivery"
    }
  ],
  "enrichment": {
    "geo": {
      "country": "United States",
      "country_code": "US",
      "asn": "AS13335",
      "org": "Cloudflare Inc."
    },
    "abuseipdb": {
      "abuse_confidence_score": 88,
      "total_reports": 42,
      "last_reported_at": "2026-09-24T22:15:00Z"
    }
  },
  "defensive_artifacts": {
    "suricata_rule": "alert ip any any -> 192.0.2.15 any (msg:\"VOTI C2 Communication Detected - Qakbot\"; sid:9000001; rev:1;)",
    "iptables_command": "iptables -A INPUT -s 192.0.2.15 -j DROP",
    "incident_summary_md": "### Incident Triage Summary\n- **IOC:** `192[.]0[.]2[.]15`\n- **Verdict:** MALICIOUS (Score: 92/100)\n- **Threat:** Qakbot C2"
  }
}
```

#### Verdict Values:
- `"MALICIOUS"` (Score 75–100) -> Red crimson alert
- `"SUSPICIOUS"` (Score 40–74) -> Orange alert
- `"SAFE"` (Score 0–39) -> Emerald badge
- `"UNKNOWN"` (Not in feeds and no reports) -> Slate neutral

---

## 3. Standard API Error Response Format
All endpoints return standard errors on non-200 status:

```json
{
  "error": true,
  "code": "BAD_REQUEST",
  "message": "Invalid IOC format supplied.",
  "timestamp": "2026-09-25T01:45:00Z"
}
```

---

## 4. UI Style Tokens (Tailwind CSS)

```css
/* Color Palette */
--bg-void: #050508;
--card-surface: #0c0a14;
--card-border: rgba(168, 85, 247, 0.25);
--card-border-hover: rgba(168, 85, 247, 0.6);
--neon-purple: #a855f7;
--deep-violet: #7c3aed;
--text-telemetry: #c084fc;

/* Severity Colors */
--sev-critical: #ef4444;
--sev-high: #f97316;
--sev-medium: #eab308;
--sev-low: #06b6d4;
```
