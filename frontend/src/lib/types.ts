export interface DigestConfig {
  id?: number
  frequency: string
  day_of_week: number
  hour_utc: number
  recipient_emails: string
  min_severity: string
  is_active: boolean
}

/** Workflow status values shared by the API and UI (Phase 4b.4). */
export type FindingStatus = 'open' | 'in_progress' | 'accepted_risk' | 'resolved' | 'false_positive'

export interface Finding {
  id: number
  asset_id: number
  asset_name?: string | null
  title: string
  severity: string
  category: string
  description: string
  recommendation: string
  cve_ids?: string[] | null
  cvss_score?: number | null
  created_at: string
  /** Workflow status; older payloads may omit it, so treat as optional. */
  status?: FindingStatus | string | null
  /** User id the finding is assigned to, if any. */
  assigned_to?: number | null
  /** Optimistic-concurrency version for workflow mutations. */
  version?: number
  resolved_at?: string | null
  first_seen_at?: string | null
  last_seen_at?: string | null
  /** Confidence score (0.0-1.0) for fingerprint-derived findings. */
  confidence?: number | null
  /** Stable dedupe key for rescan deduplication. */
  dedupe_key?: string | null
}

export interface Scan {
  id: number
  target: string
  status: string
  error: string | null
  started_at: string
  completed_at: string | null
  updated_at?: string
  /** Per-source truncation from discovery (e.g. {"crt_sh": 150}). */
  discovery_meta?: Record<string, number> | null
}

/** Shape of `GET /scans/{id}` (single scan status, used for SSE fallback). */
export interface ScanStatusResponse {
  scan_id: number
  target: string
  status: string
  error: string | null
  started_at: string | null
  completed_at: string | null
  unavailable_phases?: string[]
}

export interface VerifiedDomain {
  domain: string
  method: string
  status: string
  verified_at: string | null
  expires_at: string | null
  last_checked_at: string | null
}

/** Single-use, short-lived WebSocket authentication ticket. */
export interface WsTicket {
  ticket: string
  expires_in: number
}

export interface VerificationChallenge {
  domain: string
  method: string
  status: string
  challenge_token: string
  txt_record_name: string | null
  expected_txt_value: string | null
  file_path: string | null
  file_content: string | null
  instructions: string
}

export interface Asset {
  id: number
  name: string
  criticality: string
  exposure?: string
  created_at: string
  updated_at: string
  domains_count: number
  findings_count: number
  findings_count_active?: number
  findings_count_accepted_risk?: number
  findings_count_resolved?: number
  findings_count_false_positive?: number
  open_ports: number
  risk_score: number
}

export interface AssetPort {
  id: number
  port: number
  protocol: string
  service: string
  status: string
  banner: string
}

export interface AssetSsl {
  issuer: string
  tls_version: string
  cipher: string
  expires_at: string | null
  self_signed: boolean
  risk_level: string
}

export interface AssetTechnology {
  id: number
  name: string
  category: string | null
  version: string | null
  confidence: number | null
  matched_pattern: string | null
  status_code: number | null
  first_seen: string | null
  last_seen: string | null
}

export interface AssetSubdomain {
  id: number
  subdomain: string
  ip_address: string
  source: string
  ports: AssetPort[]
  ssl: AssetSsl | null
  technologies: AssetTechnology[]
}

export interface AssetDomain {
  id: number
  domain: string
  registrar: string
  asn: string
  subdomains: AssetSubdomain[]
}

export interface AssetDetailData {
  id: number
  name: string
  criticality: string
  exposure: string | null
  created_at: string
  updated_at: string
  risk_score: number
  domains_count: number
  findings_count: number
  findings_count_active?: number
  findings_count_accepted_risk?: number
  findings_count_resolved?: number
  findings_count_false_positive?: number
  open_ports: number
  domains: AssetDomain[]
}

export interface ScanPolicy {
  id: number
  name: string
  asset_id: number
  asset_name?: string
  frequency: string
  scope: string
  cron_expression?: string | null
  is_active: boolean
  last_run_at: string | null
  next_run_at: string | null
  created_at: string
  updated_at: string
}

export interface AlertIntegration {
  id: number
  name: string
  channel: string
  // The full webhook URL is never returned by the API (bearer credential).
  has_webhook_url: boolean
  webhook_url_masked: string | null
  // "ok" when every stored credential decrypts, "unreadable" otherwise.
  secret_status: string
  min_severity: string
  is_active: boolean
  last_triggered_at: string | null
  last_error: string | null
  last_error_at: string | null
  created_at: string
  jira_base_url?: string | null
  jira_project_key?: string | null
  jira_email?: string | null
  jira_issue_type?: string | null
}

export interface ChangeEvent {
  id: number
  asset_id: number | null
  asset_name: string | null
  title: string
  severity: string
  message: string | null
  read: boolean
  created_at: string
}

export interface Invitation {
  id: number
  email: string
  role: string
  status: string
  created_at: string
  expires_at: string
}

export interface APIKey {
  id: number
  name: string
  key_prefix: string
  scopes: string
  is_active: boolean
  last_used_at: string | null
  expires_at: string | null
  created_at: string
  key?: string
}

export interface PaginatedResponse<T> {
  total: number
  page: number
  page_size: number
  items: T[]
}

/** GET /scans envelope: registry state applies to every scan row equally. */
export interface ScansListResponse extends PaginatedResponse<Scan> {
  /** Pipelined scan phases with no registered scanner module (list endpoint). */
  unavailable_phases?: string[]
}

export interface AuditLogEntry {
  id: number
  actor: string | null
  action: string
  /** Details JSON, scrubbed server-side (secret-named keys never returned). */
  details: Record<string, unknown>
  ip_address: string | null
  created_at: string
}

export interface DashboardData {
  assets: number
  findings: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  /** Real exposure: open + in_progress + accepted_risk (Phase 4b.4). */
  risk_bearing_findings?: number
  /** Work still to do: open + in_progress. */
  actionable_findings?: number
  total_findings_all_time?: number
  /** All five statuses are always present, including zero counts. */
  findings_by_status?: Record<FindingStatus, number>
  scans_total?: number
  scans_completed?: number
  avg_risk_score?: number
}

export const SEVERITY_COLORS: Record<string, string> = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
  info: 'badge-info',
}

export interface EnrichmentProvider {
  name: string
  provider_type: string
  /** True when a key is configured; the key itself is never returned. */
  has_key: boolean
  is_active: boolean
  created_at: string | null
  updated_at: string | null
}

export interface EnrichmentProviderUpsert {
  provider_type: string
  api_key?: string
  is_active: boolean
  acknowledge_data_sharing: boolean
}
