import React, { useState } from 'react';
import { CVEItem } from '@/types/contracts';
import { CyberCard } from '@/components/common/CyberCard';
import { Flame, Calendar, ExternalLink, Search } from 'lucide-react';

interface CisaKevWatchProps {
  cves: CVEItem[];
  isLoading?: boolean;
}

export function CisaKevWatch({ cves, isLoading = false }: CisaKevWatchProps) {
  const [search, setSearch] = useState('');

  const filtered = cves.filter(
    (c) =>
      c.cve_id.toLowerCase().includes(search.toLowerCase()) ||
      c.vendor.toLowerCase().includes(search.toLowerCase()) ||
      c.product.toLowerCase().includes(search.toLowerCase()) ||
      c.vulnerability_name.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <CyberCard
      title="CISA KEV Exploit Watch"
      subtitle="Actively exploited zero-days in the wild"
      badge="AUTHORITATIVE"
      headerAction={
        <div className="relative w-44">
          <Search className="w-3 h-3 absolute left-2 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            placeholder="Search CVE..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-7 pr-2 py-1 bg-[#08060f] border border-[rgba(168,85,247,0.2)] focus:border-[#a855f7] outline-none text-[11px] font-mono text-zinc-200"
          />
        </div>
      }
    >
      <div className="space-y-2.5 overflow-y-auto max-h-[520px] pr-1">
        {isLoading ? (
          <div className="py-8 text-center text-zinc-500 font-mono text-xs">
            Syncing CISA KEV catalog...
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-8 text-center text-zinc-500 font-mono text-xs">
            No matching exploited vulnerabilities.
          </div>
        ) : (
          filtered.map((item) => {
            const isRansomware =
              item.known_ransomware_campaign_use.toLowerCase() === 'known';

            return (
              <div
                key={item.cve_id}
                className="p-3 bg-[#08060f] border border-[rgba(168,85,247,0.18)] hover:border-[#a855f7]/50 transition-all flex flex-col gap-2 group"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-xs font-bold text-[#c084fc] group-hover:text-zinc-100 transition-colors">
                      {item.cve_id}
                    </span>
                    <span className="px-1.5 py-0.2 bg-zinc-900 border border-zinc-800 text-[10px] font-mono text-zinc-400">
                      {item.vendor} {'//'} {item.product}
                    </span>
                  </div>

                  {isRansomware && (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 bg-red-950/80 border border-red-500/60 text-red-400 font-mono text-[9px] font-bold uppercase tracking-wider shadow-[0_0_8px_rgba(239,68,68,0.3)]">
                      <Flame className="w-2.5 h-2.5" />
                      RANSOMWARE
                    </span>
                  )}
                </div>

                <p className="text-xs text-zinc-300 font-sans line-clamp-2 leading-relaxed">
                  {item.short_description}
                </p>

                <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500 border-t border-[rgba(168,85,247,0.1)] pt-2 mt-1">
                  <div className="flex items-center gap-1.5">
                    <Calendar className="w-3 h-3 text-[#a855f7]" />
                    <span>Remediation Due:</span>
                    <span className="text-zinc-300 font-semibold">{item.due_date}</span>
                  </div>

                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${item.cve_id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-zinc-400 hover:text-[#c084fc] transition-colors"
                  >
                    <span>NVD</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                </div>
              </div>
            );
          })
        )}
      </div>
    </CyberCard>
  );
}
