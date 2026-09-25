// Data contracts shared with the Go backend engine (see milestones/CONTRACTS.md).

export type IndicatorType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'sha256' | 'md5' | 'cve';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FeedSource =
  | 'cisa_kev'
  | 'threatfox'
  | 'urlhaus'
  | 'feodo_tracker'
  | 'alienvault_otx'
  | 'abuseipdb';

export interface Indicator {
  id: string;
  value: string;
  type: IndicatorType;
  threat_type: string;
  malware_family: string;
  confidence: number;
  severity: SeverityLevel;
  source: FeedSource;
  first_seen: string;
  last_seen: string;
  tags: string[];
  context: {
    port?: number;
    asn?: string;
    country?: string;
    org?: string;
    /** Upstream liveness ("online" / "offline") when the feed reports it. */
    status?: string;
  };
}

export interface CVEItem {
  cve_id: string;
  vendor: string;
  product: string;
  vulnerability_name: string;
  date_added: string;
  short_description: string;
  required_action: string;
  due_date: string;
  known_ransomware_campaign_use: 'Known' | 'Unknown' | string;
  notes: string;
}

/** pending = first sync in flight; offline = engine running on embedded data. */
export type FeedHealth = 'healthy' | 'degraded' | 'pending' | 'offline';

export interface FeedStatus {
  name: FeedSource;
  status: FeedHealth;
  /** null until the feed's first sync attempt completes. */
  last_sync: string | null;
  count: number;
  sync_duration_ms: number;
}

export type EngineStatus = 'operational' | 'degraded' | 'initializing' | 'offline';

export interface EngineStats {
  status: EngineStatus;
  uptime_seconds: number;
  memory_allocated_mb: number;
  goroutines_active: number;
  total_indicators_indexed: number;
  total_cves_indexed: number;
  feeds: FeedStatus[];
}

export interface MatchedFeed {
  feed: FeedSource;
  confidence: number;
  details: string;
}

export type Verdict = 'MALICIOUS' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN';

export interface TriageVerdict {
  query: string;
  detected_type: IndicatorType;
  verdict: Verdict;
  composite_score: number;
  defanged: string;
  /** null when no feed lists the IOC. */
  first_detected: string | null;
  last_detected: string | null;
  threat_categories: string[];
  associated_malware: string[];
  matched_feeds: MatchedFeed[];
  /** Sections that do not apply to the IOC type are omitted. */
  enrichment: {
    geo?: {
      country?: string;
      country_code?: string;
      asn?: string;
      org?: string;
    };
    abuseipdb?: {
      abuse_confidence_score: number;
      total_reports: number;
      last_reported_at?: string;
      /** Present when the data is synthetic demo data (no API key configured). */
      note?: string;
    };
    otx?: {
      pulse_count: number;
      pulses?: string[];
    };
  };
  defensive_artifacts: {
    suricata_rule: string;
    iptables_command: string;
    incident_summary_md: string;
  };
}

export interface IndicatorsResponse {
  total: number;
  page: number;
  limit: number;
  indicators: Indicator[];
}

export interface CVEResponse {
  total: number;
  cves: CVEItem[];
}

export interface MalwareFamiliesResponse {
  total: number;
  families: { name: string; count: number }[];
}

export interface DefangResponse {
  defanged: string[];
}

/** Standard error body (CONTRACTS.md §3). */
export interface ApiErrorBody {
  error: true;
  code: string;
  message: string;
  timestamp: string;
}
