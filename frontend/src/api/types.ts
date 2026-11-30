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
  feedback: Record<string, unknown> | null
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
