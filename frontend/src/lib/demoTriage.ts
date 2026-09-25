// Offline demo triage: mirrors the Go engine's detection, weights and verdict
// bands (backend/internal/triage) against the embedded dataset only. Every
// result is labelled as demo data.
import type { Indicator, IndicatorType, MatchedFeed, TriageVerdict, Verdict } from '@/types/contracts';
import { MOCK_CVES, MOCK_INDICATORS } from './mockData';
import { defangIndicator, feedName, typeLabel } from './utils';

const PATTERNS: [IndicatorType, RegExp][] = [
  ['ipv4', /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/],
  ['sha256', /^[a-f0-9]{64}$/i],
  ['md5', /^[a-f0-9]{32}$/i],
  ['cve', /^CVE-\d{4}-\d{4,7}$/i],
  ['url', /^https?:\/\/\S+$/i],
  ['ipv6', /^[0-9a-f:]+:[0-9a-f:]*$/i],
  ['domain', /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i],
];

export function refang(s: string): string {
  return s
    .trim()
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/^hxxp(s?):\/\//i, 'http$1://');
}

export function detectType(raw: string): { type: IndicatorType; value: string } | null {
  const v = refang(raw);
  for (const [type, re] of PATTERNS) {
    if (!re.test(v)) continue;
    if (type === 'sha256' || type === 'md5' || type === 'domain') return { type, value: v.toLowerCase() };
    if (type === 'cve') return { type, value: v.toUpperCase() };
    return { type, value: v };
  }
  return null;
}

function weight(m: Indicator): number {
  switch (m.source) {
    case 'cisa_kev':
      return 90;
    case 'feodo_tracker':
      return m.confidence >= 90 ? 80 : 65;
    case 'threatfox':
      return m.confidence >= 75 ? 75 : 55;
    case 'urlhaus':
      return m.confidence >= 90 ? 70 : 55;
    default:
      return 50;
  }
}

function verdictFor(score: number): Verdict {
  if (score >= 75) return 'MALICIOUS';
  if (score >= 40) return 'SUSPICIOUS';
  return 'SAFE';
}

const CATEGORY: Record<string, string> = {
  botnet_c2: 'Botnet C2',
  payload_delivery: 'Payload Delivery',
  malware_payload: 'Malware Payload',
  actively_exploited_vuln: 'Actively Exploited Vulnerability',
};

/** Returns null when the input is not a supported IOC. */
export function demoLookup(raw: string): TriageVerdict | null {
  const detected = detectType(raw);
  if (!detected) return null;
  const { type, value } = detected;
  const key = value.toLowerCase();
  const matches = MOCK_INDICATORS.filter((i) => i.value.toLowerCase() === key);
  const kev = type === 'cve' ? MOCK_CVES.find((c) => c.cve_id === value) : undefined;

  const feeds = new Set(matches.map((m) => m.source));
  let score = Math.max(0, ...matches.map(weight), kev ? 90 : 0);
  if (kev) feeds.add('cisa_kev');
  if (feeds.size >= 2) score = Math.min(score + 15, 100);
  const verdict: Verdict = feeds.size === 0 ? 'UNKNOWN' : verdictFor(score);
  if (verdict === 'UNKNOWN') score = 0;

  const matched: MatchedFeed[] = matches.map((m) => ({
    feed: m.source,
    confidence: m.confidence,
    details: `${CATEGORY[m.threat_type] ?? m.threat_type}${m.malware_family ? ` (${m.malware_family})` : ''}${
      m.context.port ? ` on port ${m.context.port}` : ''
    } — demo dataset`,
  }));
  if (kev) matched.push({ feed: 'cisa_kev', confidence: 100, details: `Actively exploited: ${kev.vulnerability_name} — demo dataset` });

  const families = [...new Set(matches.map((m) => m.malware_family).filter(Boolean))];
  const categories = [...new Set(matches.map((m) => CATEGORY[m.threat_type]).filter(Boolean))];
  if (kev) categories.push(CATEGORY.actively_exploited_vuln);
  const first = matches.map((m) => m.first_seen).sort()[0] ?? null;
  const last = matches.map((m) => m.last_seen).sort().at(-1) ?? null;
  const defanged = defangIndicator(value, type);
  const geoSrc = matches.find((m) => m.context.country);
  const label = families[0] ? `${families[0]}${categories.includes('Botnet C2') ? ' C2' : ''}` : 'Suspicious Indicator';

  const isIP = type === 'ipv4' || type === 'ipv6';
  const bin = type === 'ipv6' ? 'ip6tables' : 'iptables';
  return {
    query: raw.trim(),
    detected_type: type,
    verdict,
    composite_score: score,
    defanged,
    first_detected: first,
    last_detected: last,
    threat_categories: categories,
    associated_malware: families,
    matched_feeds: matched,
    enrichment: {
      ...(geoSrc && {
        geo: {
          country_code: geoSrc.context.country,
          country: geoSrc.context.country,
          asn: geoSrc.context.asn,
          org: geoSrc.context.org,
        },
      }),
      ...(isIP && {
        abuseipdb: {
          abuse_confidence_score: matches.length ? 80 : 0,
          total_reports: matches.length ? 12 : 0,
          note: 'Demo enrichment (configure ABUSEIPDB_API_KEY for live data)',
        },
      }),
    },
    defensive_artifacts: {
      suricata_rule: isIP
        ? `alert ip any any -> ${value} any (msg:"VOTI IOC Detected - ${label}"; reference:url,voti.local; classtype:trojan-activity; sid:9000001; rev:1;)`
        : `# Demo mode: start the Go engine for full ${typeLabel(type)} signatures.`,
      iptables_command: isIP
        ? `${bin} -A INPUT -s ${value} -j DROP\n${bin} -A OUTPUT -d ${value} -j DROP`
        : '# Demo mode: firewall rules are generated for IP indicators only.',
      incident_summary_md: [
        '### VOTI Threat Triage Report',
        `- **Indicator:** \`${defanged}\` (${typeLabel(type)})`,
        `- **Verdict:** ${verdict}${verdict === 'UNKNOWN' ? '' : ` (Risk Score: ${score}/100)`}`,
        `- **Threat Family:** ${families.join(', ') || 'None identified'}`,
        `- **Feeds:** ${[...feeds].map(feedName).join(', ') || 'No feed matches'}`,
        ...(first ? [`- **First Seen:** ${first}`] : []),
        '',
        '_Generated in demo mode from the embedded sample dataset._',
      ].join('\n'),
    },
  };
}
