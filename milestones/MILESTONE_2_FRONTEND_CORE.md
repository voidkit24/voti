# Milestone 2: Next.js 15 Frontend & Moody Terminal Aesthetic
> **Target Agent / Developer:** Frontend Subagent / Next.js Specialist  
> **Scope:** Entirely within the `frontend/` directory.  
> **Reference Contract:** Refer to `milestones/CONTRACTS.md` for shared API schemas and design tokens.

---

## 1. Objective
Build an ultra-sleek, moody, responsive dark-synth operations interface in **Next.js 15 (TypeScript + Tailwind CSS)** that:
1. Implements the signature **Obsidian + Electric Violet** aesthetic with sharp geometric borders and monospace data displays.
2. Displays real-time telemetry from the Go backend (`/api/v1/stats`).
3. Renders a high-density, filterable **Live IOC Firehose** table.
4. Renders the **CISA KEV Exploitation Watch** panel.
5. Implements **offline mock fallback mode** so the frontend runs beautifully even before the Go backend is started.

---

## 2. Directory Layout to Build

```
frontend/
├── src/
│   ├── app/
│   │   ├── layout.tsx              # Dark theme wrapper, font config (Inter + JetBrains Mono)
│   │   ├── page.tsx                # Main operations dashboard view
│   │   └── globals.css             # Tailwind base styles, custom scanlines & scrollbars
│   ├── components/
│   │   ├── common/
│   │   │   ├── CyberCard.tsx       # Rough-edged container with purple border glow
│   │   │   ├── TelemetryBadge.tsx  # Monospace metric badge with status pulse
│   │   │   └── SeverityTag.tsx     # Color-coded severity badge (Critical/High/Med/Low)
│   │   ├── layout/
│   │   │   ├── Header.tsx          # Top telemetry bar (Memory MB, IOC count, Feeds status)
│   │   │   └── Navigation.tsx      # Minimalist brutalist nav & quick search hotkey
│   │   ├── widgets/
│   │   │   ├── IocStreamTable.tsx  # High-density live indicator table
│   │   │   ├── CisaKevWatch.tsx    # Active exploited zero-days list
│   │   │   └── FeedHealthGrid.tsx  # Ingestion latency & sync status by feed
│   │   └── modals/
│   │       └── QuickLookupModal.tsx# Placeholder for Cmd+K search dialog (M3 prep)
│   ├── lib/
│   │   ├── api.ts                  # Fetch client hitting http://localhost:8080
│   │   ├── mockData.ts             # Embedded fallback IOCs & CVEs for offline demo
│   │   └── utils.ts                # Defang helpers, formatting, tailwind merge (cn)
│   └── types/
│       └── contracts.ts            # TypeScript interfaces matching CONTRACTS.md
├── tailwind.config.ts
├── package.json
└── tsconfig.json
```

---

## 3. Styling & Theme Specifications

### 3.1 Color System (`tailwind.config.ts` or `globals.css`)
```typescript
colors: {
  void: {
    DEFAULT: '#050508',  // Canvas background
    surface: '#0c0a14',  // Card panel background
    hover: '#131020',    // Row hover state
  },
  violet: {
    neon: '#a855f7',     // Primary interactive glow
    deep: '#7c3aed',     // Secondary brand accent
    dim: 'rgba(168, 85, 247, 0.25)', // Sharp borders
  },
  severity: {
    critical: '#ef4444',
    high: '#f97316',
    medium: '#eab308',
    low: '#06b6d4',
    info: '#64748b',
  }
}
```

### 3.2 Visual Identity Rules
- **Rough Edges:** Use `rounded-none` or `rounded-xs` (0 to 2px max). Do not use soft rounded pills.
- **Borders:** Panels should have `border border-violet-dim hover:border-violet-neon/50 transition-colors`.
- **Fonts:**
  - Body/Headers: Sleek sans-serif (`Geist` or `Inter`).
  - Data / Hashes / IPs / Ports / Timestamps: Strict monospace (`JetBrains Mono` or `Fira Code`).
- **Tactile Details:** Scanline accent line at the top of cards (`border-t-2 border-violet-neon/40`), glowing status dots (`animate-pulse`).

---

## 4. Key Component Requirements

### 4.1 Header Telemetry Bar (`components/layout/Header.tsx`)
Must display:
- **Brand Identity:** `VOTI // VOID THREAT INTELLIGENCE` with version badge (`v0.1.0-alpha`).
- **Engine Status Indicator:** Green glowing dot (`ENGINE ONLINE`) or Amber dot (`DEMO MODE (OFFLINE)`).
- **Live Metrics:**
  - Memory Footprint (e.g. `14.8 MB`)
  - Total Indicators Indexed (e.g. `38,450 IOCs`)
  - Active Goroutines / Feeds Count (e.g. `4/4 ACTIVE`)
  - Last Synchronized timestamp.

### 4.2 Live IOC Firehose Table (`components/widgets/IocStreamTable.tsx`)
- Displays streaming indicators with columns:
  - `INDICATOR` (Monospace, truncated if SHA256, with 1-click copy).
  - `TYPE` (e.g., `IPv4`, `SHA256`, `URL`).
  - `THREAT / MALWARE` (e.g., `Qakbot`, `Cobalt Strike`).
  - `SEVERITY` (`CRITICAL`, `HIGH`, etc. with colored badge).
  - `SOURCE` (`ThreatFox`, `Feodo`, `URLhaus`).
  - `LAST SEEN` (Relative time, e.g. `2m ago`).
- **Controls:**
  - Search input (instant client-side or API filter).
  - Type dropdown filter (`All`, `IPv4`, `SHA256`, `URL`).
  - Pagination controls (`Previous`, `Next`, rows per page).

### 4.3 CISA KEV Watch (`components/widgets/CisaKevWatch.tsx`)
- Displays high-priority vulnerabilities actively exploited in the wild.
- Cards show:
  - CVE Identifier (`CVE-2024-XXXX`).
  - Affected Vendor & Product.
  - Known Ransomware Campaign tag (Red badge if `Known`).
  - Remediation Due Date countdown.

### 4.4 Graceful API Client with Mock Fallback (`lib/api.ts`)
```typescript
export async function getStats(): Promise<EngineStats> {
  try {
    const res = await fetch('http://localhost:8080/api/v1/stats', { cache: 'no-store' });
    if (!res.ok) throw new Error('Backend offline');
    return await res.json();
  } catch (err) {
    // Return embedded mock fallback data
    return MOCK_STATS;
  }
}
```

---

## 5. Acceptance Criteria & Verification

1. **Clean Installation:**
   ```bash
   cd frontend
   npm install
   npm run build
   ```
2. **Local Dev Execution:**
   ```bash
   npm run dev
   ```
   - Open `http://localhost:3000`.
   - Verify dark-synth palette, sharp borders, and monospace font styling.
   - Verify table displays at least 25 indicators with filtering and copy button.
   - Verify CISA KEV items show up with proper ransomware warning badges.
   - Verify header shows operational telemetry.
