# VOTI Milestone Execution Index
## Multi-Agent Concurrent Orchestration Guide

This directory contains standalone, self-contained milestone specifications designed for concurrent development across multiple AI agents and engineers:

```
voti/
├── milestones/
│   ├── README.md                           # Master orchestration index (this file)
│   ├── CONTRACTS.md                        # Shared API schemas, models, ports, and design tokens
│   ├── MILESTONE_1_GO_ENGINE.md            # [Assigned to Claude Code] Go backend & feed ingestion
│   ├── MILESTONE_2_FRONTEND_CORE.md        # [Frontend Subagent] Next.js 15 UI & dark-synth aesthetic
│   ├── MILESTONE_3_GO_TRIAGE_ENRICHMENT.md # [Assigned to Claude Code] Go SOC triage engine & rules
│   ├── MILESTONE_4_GRID_CUSTOMIZATION.md   # [Frontend Subagent] Modular drag-and-drop grid
│   └── MILESTONE_5_PACKAGING_SHOWCASE.md   # [DevOps / Release] Docker & Employer README
```

---

## Agent Task Assignments

| Milestone | Title | Assigned Agent / Tool | Working Directory | Key Deliverables |
| :--- | :--- | :--- | :--- | :--- |
| **M1** | **Go Engine & Ingestion** | **Claude Code** | `backend/` | Concurrent feed collectors (CISA, Feodo, URLhaus, ThreatFox), in-memory store, REST API (`:8080`). |
| **M2** | **Next.js Core & Moody UI** | **Antigravity / Subagent** | `frontend/` | Obsidian/purple theme, telemetry bar, Live IOC table, KEV tracker, offline mock fallback. |
| **M3** | **Go Triage & Enrichment** | **Claude Code** | `backend/` | Sub-25ms `/api/v1/lookup`, auto-defanging, composite threat scorer, Suricata/iptables rules. |
| **M4** | **Grid Customization** | **Antigravity / Subagent** | `frontend/` | `react-grid-layout`, draggable/resizable tiles, layout presets, `localStorage` persistence, `Cmd+K` triage modal. |
| **M5** | **Docker & Showcase** | **Antigravity / Subagent** | Root (`./`) | Multi-stage Dockerfiles, `docker-compose.yml`, zero-secret audit, employer-winning `README.md`. |

---

## Ground Rules for Concurrent Execution
1. **Strict Contract Adherence:** All agents must treat `CONTRACTS.md` as the single source of truth for JSON field names, types, HTTP status codes, and ports.
2. **Directory Isolation:**
   - Claude Code operates strictly in `backend/`.
   - Frontend developers operate strictly in `frontend/`.
   - DevOps / Root operations (`docker-compose.yml`, `.env.example`, `README.md`) operate in the repository root.
3. **Mock Data Guarantees:** 
   - The frontend includes mock fallback datasets so it can be built and tested independently of whether the Go backend is running.
   - The backend includes fallback datasets so it can be built and tested without requiring live internet or active upstream APIs.
4. **Zero-Secret Rule:** Never commit personal information, real API keys, or private paths. Everything must rely on `.env` with `.env.example` templates.
