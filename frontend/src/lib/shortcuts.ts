// Keyboard shortcut catalog. Rendered by the "?" overlay; handled in
// app/page.tsx (global + tile), IocStreamTable (paging) and
// QuickLookupModal (dossier).

export interface Shortcut {
  keys: string[];
  label: string;
}

export interface ShortcutGroup {
  title: string;
  items: Shortcut[];
}

export const SHORTCUTS: ShortcutGroup[] = [
  {
    title: 'Global',
    items: [
      { keys: ['⌘K', 'T'], label: 'Open IOC triage' },
      { keys: ['1', '2', '3'], label: 'Switch preset' },
      { keys: ['A'], label: 'Add / remove widgets' },
      { keys: ['P'], label: 'Presets & layout import/export' },
      { keys: ['L'], label: 'Lock / unlock layout' },
      { keys: ['R'], label: 'Refresh (focused tile, or everything)' },
      { keys: ['?'], label: 'Show this help' },
      { keys: ['Esc'], label: 'Close / restore / unfocus' },
    ],
  },
  {
    title: 'Tiles',
    items: [
      { keys: ['[', ']'], label: 'Focus previous / next tile' },
      { keys: ['/'], label: 'Jump to the tile’s search box' },
      { keys: ['M'], label: 'Maximize / restore tile' },
      { keys: ['X'], label: 'Hide tile' },
      { keys: ['⇧ ←↑↓→'], label: 'Move tile' },
      { keys: ['⌥ ←↑↓→'], label: 'Resize tile' },
      { keys: ['←', '→'], label: 'Previous / next page (firehose)' },
    ],
  },
  {
    title: 'Triage dossier',
    items: [
      { keys: ['1', '2', '3'], label: 'Suricata / iptables / ticket tab' },
      { keys: ['C'], label: 'Copy the current rule' },
      { keys: ['D'], label: 'Copy the defanged IOC' },
      { keys: ['/'], label: 'Back to the search box' },
    ],
  },
];

/** True when a key event comes from a text field (shortcuts must not steal typing). */
export function isTyping(e: KeyboardEvent): boolean {
  const t = e.target as HTMLElement | null;
  if (!t) return false;
  const tag = t.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || t.isContentEditable;
}

/** True when any modal dialog is open. */
export function dialogOpen(): boolean {
  return typeof document !== 'undefined' && document.querySelector('[role="dialog"]') !== null;
}
