import React from 'react';
import { Bug, Globe, Hash, Link2, Server, type LucideProps } from 'lucide-react';
import type { IndicatorType } from '@/types/contracts';
import { typeLabel } from '@/lib/utils';

const ICONS: Record<IndicatorType, React.ComponentType<LucideProps>> = {
  ipv4: Server,
  ipv6: Server,
  domain: Globe,
  url: Link2,
  sha256: Hash,
  md5: Hash,
  cve: Bug,
};

/** Small glyph standing in for the indicator type label. */
export function TypeIcon({ type, className = 'w-3.5 h-3.5' }: { type: IndicatorType; className?: string }) {
  const Icon = ICONS[type] ?? Hash;
  return (
    <span title={typeLabel(type)} className="inline-flex shrink-0 text-zinc-500">
      <Icon className={className} aria-label={typeLabel(type)} />
    </span>
  );
}
