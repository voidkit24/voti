# VOTI Operations Terminal (frontend)

Next.js 15 + TypeScript + Tailwind v4 dashboard for the VOTI Go engine. See the [root README](../README.md) for the full picture.

```bash
npm install
npm run dev        # http://localhost:3000
npm run lint && npx tsc --noEmit && npm run build
```

- `NEXT_PUBLIC_API_URL` (default `http://localhost:8080`) sets the engine URL as seen from the browser. It's inlined at build time.
- When the engine is unreachable, the UI falls back to the embedded demo dataset in `src/lib/mock/dataset.json`, which is generated from the engine's offline fixtures. Errors from a reachable engine (such as an invalid IOC) are always shown as errors, never replaced with demo data.

| Directory | Contents |
| :--- | :--- |
| `src/components/grid` | `react-grid-layout` canvas, tile wrapper (drag / refresh / maximize / hide), widget catalog |
| `src/components/widgets` | Dashboard widgets and the shared triage dossier card |
| `src/components/modals` | Cmd+K triage dossier, layout presets and JSON import/export |
| `src/store/useLayoutStore.ts` | Persisted layout state (presets, visibility, lock) |
| `src/lib` | API client, polling hooks, widget registry, demo triage, utilities |
| `src/types/contracts.ts` | TypeScript mirror of `milestones/CONTRACTS.md` |
