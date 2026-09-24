# Milestone 5: Production Packaging, Docker, & Employer Showcase
> **Target Agent / Developer:** DevOps & Project Showcase Specialist  
> **Scope:** Root directory (`docker-compose.yml`, `Dockerfile`s, `.env.example`, `README.md`, `.github/`).  
> **Reference Contract:** Refer to `milestones/CONTRACTS.md`.

---

## 1. Objective
Package **VOTI** for effortless 1-command deployment and craft a showcase-level GitHub presence that wows cybersecurity hiring managers:
1. Build optimized, production-ready multi-stage `Dockerfile`s for both Go backend and Next.js frontend.
2. Build root `docker-compose.yml` that boots the full platform in under 30 seconds.
3. Conduct a strict **Public Safety & Zero-Secret Audit** (no personal data, no hardcoded API keys, complete `.gitignore`).
4. Write an elite, employer-ready `README.md` complete with architecture diagrams, benchmark comparisons, quickstart guides, and SOC triage workflows.
5. Create `.github/workflows/ci.yml` for automated testing badges.

---

## 2. Containerization Specifications

### 2.1 Backend Dockerfile (`backend/Dockerfile`)
Multi-stage build:
- Stage 1: `golang:1.24-alpine` as builder, compiles static binary with `-ldflags="-w -s"`.
- Stage 2: `alpine:latest` (or `scratch`) as minimal runner.
- Final image size must be **under 25MB**.
- Expose port `8080`.

### 2.2 Frontend Dockerfile (`frontend/Dockerfile`)
Multi-stage build:
- Stage 1: `node:20-alpine` dependencies and Next.js standalone build.
- Stage 2: `node:20-alpine` minimal runner executing `server.js`.
- Expose port `3000`.

### 2.3 Root `docker-compose.yml`
```yaml
version: '3.8'

services:
  backend:
    build:
      context: ./backend
      dockerfile: Dockerfile
    ports:
      - "8080:8080"
    environment:
      - PORT=8080
      - SYNC_INTERVAL_MINUTES=30
      - ABUSEIPDB_API_KEY=${ABUSEIPDB_API_KEY:-}
      - OTX_API_KEY=${OTX_API_KEY:-}
    restart: unless-stopped

  frontend:
    build:
      context: ./frontend
      dockerfile: Dockerfile
    ports:
      - "3000:3000"
    environment:
      - NEXT_PUBLIC_API_URL=http://localhost:8080
    depends_on:
      - backend
    restart: unless-stopped
```

---

## 3. Public Safety & Zero-Secret Audit Checklist

To strictly respect the user's requirement: *"it will be public so dont mention any personal information of me, etc"*:
- [ ] Ensure `.gitignore` ignores:
  - `.env`, `.env.local`, `.env.*.local`
  - `backend/bin/`, `*.exe`
  - `frontend/.next/`, `frontend/node_modules/`
  - `*.log`, local database files (`*.db`, `*.sqlite`)
- [ ] Create `.env.example`:
  ```bash
  # ==============================================================================
  # VOTI Environment Configuration Template
  # Copy this file to .env before starting the services.
  # ALL KEYS ARE OPTIONAL. VOTI will run in mock/public feed mode if omitted.
  # ==============================================================================
  PORT=8080
  SYNC_INTERVAL_MINUTES=30
  ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
  OTX_API_KEY=your_otx_api_key_here
  NEXT_PUBLIC_API_URL=http://localhost:8080
  ```
- [ ] Verify zero personal emails, names, or private directory paths anywhere in git history or committed files.

---

## 4. Employer-Facing `README.md` Structure

The root `README.md` should read like a top-tier open-source security tool:

1. **Header Banner & Badges:**
   - Go Version badge, Next.js 15 badge, Docker badge, License (MIT).
   - One-sentence pitch: *"High-throughput, compiled Cyber Threat Intelligence (CTI) & Rapid SOC Triage Platform built with Go and Next.js."*
2. **Key Capabilities:**
   - Sub-50ms SOC Triage Engine (IP, Hash, URL, Domain, CVE).
   - Concurrent Goroutine Feed Ingestion (CISA KEV, ThreatFox, Feodo, URLhaus).
   - Defanging & 1-Click Rule Generation (Suricata, iptables, Incident Markdown).
   - Modular Drag-and-Drop Cyberpunk Grid.
3. **Architecture Diagram (ASCII / Mermaid):** Visualizing data flow from open feeds -> Go engine -> In-memory cache -> Next.js client.
4. **Benchmark Comparison Table:**
   - Memory usage: Go (~15MB) vs Python/Node (~150MB+).
   - Lookup latency: Go In-Memory (<10ms) vs SQLite/Postgres disk queries.
5. **Quickstart in 30 Seconds:**
   ```bash
   git clone https://github.com/your-username/voti.git
   cd voti
   docker compose up --build
   ```
6. **SOC Analyst Triage Walkthrough:** Screenshots and code snippets illustrating an incident triage workflow.
7. **Threat Feeds & Attributions:** Respectful credits to CISA, Abuse.ch, AlienVault, and AbuseIPDB.

---

## 5. Acceptance Criteria & Verification

1. **Container Build Test:**
   ```bash
   docker compose build
   docker compose up -d
   ```
2. **Endpoint Smoke Test:**
   - Verify `http://localhost:8080/api/v1/health` responds inside container.
   - Verify `http://localhost:3000` loads properly inside container.
3. **Public Audit Scan:**
   ```bash
   git status
   # Ensure no sensitive files or untracked credentials are staged.
   ```
