// Shapes of the Bastion API (backend/app/api/schemas.py). Log-derived strings in
// here (users, commands, titles, summaries) are untrusted: render them as text only.

export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type IncidentStatus = 'new' | 'investigating' | 'resolved' | 'false_positive'
export type ProposalStatus =
  | 'proposed'
  | 'pending_second'
  | 'approved'
  | 'rejected'
  | 'executing'
  | 'done'
  | 'failed'
  | 'undone'
  | 'expired'
  | 'superseded'
export type Role = 'admin' | 'viewer'

export interface User {
  id: string
  email: string
  display_name: string | null
  role: Role
  tenant_id: string
  totp_enabled: boolean
  last_login_at: string | null
}

export interface Session {
  user: User
  csrf_token: string
  expires_at: string
  idle_minutes: number
}

export interface Page<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface Server {
  id: string
  name: string
  status: string
  hostname: string | null
  os: string | null
  last_seen_at: string | null
  cert_not_after: string | null
  role: string | null
  criticality: string
  ssh_host: string | null
  ssh_host_key_pinned: boolean
}

export interface Tenant {
  id: string
  name: string
  slug: string
  response_enabled: boolean
  dry_run: boolean
  servers: Server[]
}

export interface Triage {
  source: 'rules' | 'llm'
  triager: string
  severity: Severity
  summary: string
  details?: string[]
  next_steps?: string[]
  suggested_playbook?: string | null
  playbook_reason?: string | null
  confidence?: number | null
}

export interface Entities {
  users?: string[]
  src_ips?: string[]
  servers?: string[]
  rules?: string[]
}

export interface Incident {
  id: string
  title: string
  severity: Severity
  base_severity: Severity
  status: IncidentStatus
  stages: string[]
  first_seen: string
  last_seen: string
  alert_count: number
  entities: Entities
  triage: Triage | null
  feedback: Feedback | null
}

export interface Alert {
  id: number
  rule_id: string
  severity: Severity
  status: string
  title: string
  server_id: string | null
  first_seen: string
  last_seen: string
  event_count: number
  entities: Record<string, unknown>
  enrichment: Record<string, unknown>
  incident_id: string | null
}

export interface Proposal {
  id: string
  incident_id: string
  server_id: string
  action: string
  params: Partial<Record<string, string>>
  playbook: string | null
  reason: string
  source: string
  status: ProposalStatus
  decision: Record<string, unknown> | null
  needs_confirmation: boolean
  needs_second: boolean
  expires_at: string
  first_approver_id: string | null
  approver_id: string | null
  approved_at: string | null
  rejected_by_id: string | null
  note: string | null
  run_id: string | null
  undo_run_id: string | null
  created_at: string
  title: string
  risk: 'low' | 'medium' | 'high'
  irreversible: boolean
  undoable: boolean
}

export interface Run {
  id: string
  action: string
  params: Partial<Record<string, string>>
  status: string
  dry_run: boolean
  attempts: number
  error: string | null
  result: Record<string, unknown> | null
  started_at: string | null
  finished_at: string | null
  undo_of: string | null
}

export interface ProposalResult {
  proposal: Proposal
  runs: Run[]
}

export interface IncidentDetail {
  incident: Incident
  alerts: Alert[]
  proposals: Proposal[]
}

export interface EvidenceEvent {
  id: number
  alert_id: number
  time: string
  server: string | null
  type: string
  outcome: string
  actor_user: string | null
  src_ip: string | null
  src_country: string | null
  target: string | null
  command: string | null
}

export interface IpInfo {
  country?: string | null
  asn?: number | null
  lists?: string[]
  [key: string]: unknown
}

export interface Enrichment {
  ips?: Record<string, IpInfo>
  users?: Record<string, Record<string, unknown>>
  servers?: Record<string, Record<string, unknown>>
  flags?: string[]
}

export interface Evidence {
  incident: { id: string }
  alerts: { id: number; rule_id: string; rule_name: string; title: string; first_seen: string }[]
  events: EvidenceEvent[]
  enrichment: Enrichment
  truncated: boolean
  notice: string
}

export interface ApiErrorBody {
  error: { code: string; message: string; fields?: { field: string; problem: string }[] }
}

// --- WP-23: feedback, servers, settings, audit ------------------------------------------------
export type Verdict = 'true_positive' | 'false_positive'

export interface Feedback {
  verdict: Verdict
  note?: string
  by?: string | null
  at?: string
  severity?: Severity
  playbook?: string
}

export const PLAYBOOKS: { id: string; title: string }[] = [
  { id: 'account_takeover', title: 'Contain a taken-over account' },
  { id: 'contain_execution', title: 'Contain malicious execution' },
  { id: 'remove_persistence', title: 'Remove persistence' },
  { id: 'remove_ssh_key', title: 'Remove an SSH key' },
  { id: 'lock_user', title: 'Lock an account' },
  { id: 'block_ip', title: 'Block a source address' },
  { id: 'investigate', title: 'Investigate only' },
]

export interface ServerDetail extends Server {
  silence_threshold_s: number
  ssh_port: number
  ssh_host_key: string | null
  maintenance_windows: string[]
  admin_networks: string[]
  messages_15m: number
  unparsed_pct: number
  enrolled_at: string | null
  revoked_at: string | null
}

export interface EnrollOffer {
  command: string
  expires_at: string
  with_auditd: string
}

export type CheckResult = 'ok' | 'warn' | 'fail' | 'skip'

export interface ServerTest {
  result: CheckResult
  checks: { id: string; result: CheckResult; message: string }[]
  checked_at: string
}

export interface FieldSchema {
  type?: string
  title?: string
  description?: string
  default?: unknown
  minimum?: number
  maximum?: number
  exclusiveMinimum?: number
  items?: { type?: string }
}

export interface RuleSetting {
  id: string
  name: string
  description: string
  mitre: string[]
  default_severity: Severity
  enabled: boolean
  severity: Severity
  severity_overridden: boolean
  config: Record<string, unknown>
  defaults: Record<string, unknown>
  fields: Record<string, FieldSchema>
  customized: boolean
}

export interface ProtectedAccounts {
  always: string[]
  accounts: string[]
}

export interface Retention {
  days: number
  default: number
  min: number
  max: number
}

export interface Notifications {
  recipients: string[]
  min_severity: Severity
  mode: 'immediate' | 'daily'
  max_per_hour: number
}

export interface ResponseSettings {
  enabled: boolean
  dry_run: boolean
  protected_networks: string[]
  soc_networks: string[]
  rate_limits: { per_hour: number; per_server_per_hour: number; isolate_per_hour: number }
  proposal_ttl_minutes: number
  execute_within_minutes: number
  second_approval: boolean
}

export interface InstallInfo {
  executor_key: { public_key: string; fingerprint: string; created_at: string } | null
  command: string | null
  files: string[]
  soc_networks_set: boolean
}

export interface AuditEntry {
  seq: number
  timestamp: string
  actor_type: string
  actor_id: string | null
  event_type: string
  target: string | null
  payload: unknown
}

export interface AuditChain {
  ok: boolean
  entries: number
  broken_at_seq: number | null
  reason: string | null
  checked_at: string
}
