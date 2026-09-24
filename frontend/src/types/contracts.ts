// Data contracts shared with the Go backend engine (see milestones/CONTRACTS.md)

export type IndicatorType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'sha256' | 'md5' | 'cve';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FeedSource = 'cisa_kev' | 'threatfox' | 'urlhaus' | 'feodo_tracker' | 'alienvault_otx' | 'abuseipdb';

export interface Indicator {
  id: string;
  value: string;
  type: IndicatorType;
  threat_type: string;
  malware_family: string;
  confidence: number;
  severity: SeverityLevel;
  source: FeedSource | string;
  first_seen: string;
  last_seen: string;
  tags: string[];
  context?: {
    port?: number;
    asn?: string;
    country?: string;
    [key: string]: unknown;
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
  notes?: string;
}

export interface FeedStatus {
  name: string;
  status: 'healthy' | 'degraded' | 'syncing' | 'offline';
  last_sync: string;
  count: number;
  sync_duration_ms: number;
}

export interface EngineStats {
  status: string;
  uptime_seconds: number;
  memory_allocated_mb: number;
  goroutines_active: number;
  total_indicators_indexed: number;
  total_cves_indexed: number;
  feeds: FeedStatus[];
}

export interface MatchedFeed {
  feed: string;
  confidence: number;
  details: string;
}

export interface TriageVerdict {
  query: string;
  detected_type: IndicatorType | string;
  verdict: 'MALICIOUS' | 'SUSPICIOUS' | 'SAFE' | 'UNKNOWN';
  composite_score: number;
  defanged: string;
  first_detected: string;
  last_detected: string;
  threat_categories: string[];
  associated_malware: string[];
  matched_feeds: MatchedFeed[];
  enrichment?: {
    geo?: {
      country?: string;
      country_code?: string;
      asn?: string;
      org?: string;
    };
    abuseipdb?: {
      abuse_confidence_score?: number;
      total_reports?: number;
      last_reported_at?: string;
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
