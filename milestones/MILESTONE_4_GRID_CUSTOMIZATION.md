# Milestone 4: Immense Customizability & Modular Grid
> **Target Agent / Developer:** Frontend Subagent / Next.js Specialist  
> **Scope:** Entirely within the `frontend/` directory.  
> **Reference Contract:** Refer to `milestones/CONTRACTS.md` for shared data structures.

---

## 1. Objective
Bring to life the core vision of VOTI from `IDEA.md`: **"immense customizability and control over all data displays"**:
1. Implement a **modular drag-and-drop, resizable grid system** using `react-grid-layout` (or equivalent responsive grid).
2. Allow analysts to rearrange, resize, add, remove, and maximize any dashboard widget.
3. Provide one-click **Layout Presets**:
   - **Active SOC Triage:** Quick Lookup at top, Live IOC firehose, C2 botnet alert list.
   - **Ransomware & C2 Watch:** Malware breakdown, ThreatFox payload tracker, Botnet nodes.
   - **Vulnerability / KEV Hotlist:** CISA KEV exploitation watch, due date countdowns, CVE vendor breakdown.
4. Persist layouts automatically in browser `localStorage` and provide JSON **Import / Export Layout** buttons.
5. Wire the **Quick Triage Investigation Modal** (`Cmd+K`) to the Go backend's `/api/v1/lookup` endpoint with interactive defanging and rule copying.

---

## 2. Directory Layout Extensions

```
frontend/
├── src/
│   ├── components/
│   │   ├── grid/
│   │   │   ├── DashboardGrid.tsx      # Main react-grid-layout canvas
│   │   │   ├── GridTileWrapper.tsx    # Cyberpunk widget container with drag handles & close/maximize buttons
│   │   │   └── WidgetCatalogModal.tsx # "Add Widget" drawer to re-enable hidden widgets
│   │   ├── modals/
│   │   │   ├── QuickLookupModal.tsx   # Cmd+K triage investigation dialog
│   │   │   └── LayoutConfigModal.tsx  # Layout preset selector & JSON import/export
│   │   └── widgets/
│   │       ├── QuickLookupWidget.tsx  # Embedded search bar widget
│   │       ├── MalwareBreakdown.tsx   # Top malware families breakdown chart
│   │       └── TriageDossierCard.tsx  # Verdict badge, score dial, defanged IOC & rule export
│   └── store/
│       └── useLayoutStore.ts          # Zustand or React state for layout persistence
```

---

## 3. Grid Customization Architecture

### 3.1 Layout State Schema (`store/useLayoutStore.ts`)
```typescript
interface WidgetConfig {
  id: string;
  title: string;
  component: string;
  defaultPosition: { x: number; y: number; w: number; h: number };
  minW?: number;
  minH?: number;
  visible: boolean;
}

interface LayoutState {
  currentPreset: 'soc_triage' | 'ransomware_watch' | 'kev_hotlist' | 'custom';
  layouts: {
    lg: Array<{ i: string; x: number; y: number; w: number; h: number }>;
  };
  visibleWidgets: string[];
  setPreset: (presetName: string) => void;
  updateLayout: (newLayout: any) => void;
  toggleWidget: (widgetId: string, visible: boolean) => void;
  exportLayoutJson: () => string;
  importLayoutJson: (json: string) => boolean;
  resetToDefault: () => void;
}
```

### 3.2 Rough-Edge Tile Styling (`GridTileWrapper.tsx`)
- Drag handle icon in top-left corner with monospace title.
- Widget controls in top-right:
  - Refresh button (`RotateCw`).
  - Maximize / Minimize button (`Maximize2`).
  - Hide widget button (`X`).
- Subtle purple grid dot background pattern visible in edit mode.
- Sharp, tactile border styling (`border border-violet-dim`).

---

## 4. SOC Triage Modal (`Cmd+K`) Integration

1. Global keyboard listener for `Cmd+K` (Mac) or `Ctrl+K` (Linux/Windows).
2. Input bar with instant auto-focus: "Enter IP, Domain, Hash, URL, or CVE to triage...".
3. Hits Go backend endpoint: `http://localhost:8080/api/v1/lookup?ioc={query}`.
4. Renders:
   - Huge Verdict Banner (`MALICIOUS` with crimson neon glow or `SAFE` with emerald).
   - Composite Threat Score Dial (e.g. `92 / 100`).
   - Defanged String with 1-click copy badge.
   - List of matching threat feeds and malware families.
   - One-click copy tabs for:
     - **Suricata Rule**
     - **iptables Drop Command**
     - **Incident Markdown Summary**

---

## 5. Acceptance Criteria & Verification

1. **Interactive Grid Testing:**
   - Drag tiles around the screen and resize them; verify smooth snapping.
   - Click "Presets" -> Switch to "Ransomware & C2 Watch"; verify layout updates immediately.
   - Refresh the browser page; verify the custom grid arrangement is restored from `localStorage`.
   - Click "Export Layout"; verify a clean `voti-layout.json` file downloads.
2. **Triage Modal Verification:**
   - Press `Cmd+K`, enter `192.0.2.15`.
   - Verify verdict banner, composite score, and defanged IOC display cleanly.
   - Click "Copy Suricata Rule" and verify clipboard content matches the generated rule.
