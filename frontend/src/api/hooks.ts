import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { api } from './client'
import type {
  AuditChain,
  AuditEntry,
  Evidence,
  Incident,
  IncidentDetail,
  IncidentStatus,
  InstallInfo,
  Notifications,
  Page,
  ProposalResult,
  ProtectedAccounts,
  ResponseSettings,
  Retention,
  RuleSetting,
  ServerDetail,
  ServerTest,
  Severity,
  Tenant,
  Verdict,
} from './types'

export type IncidentSort = 'last_seen' | 'first_seen' | 'severity' | 'alerts'

export interface IncidentFilters {
  status: IncidentStatus[]
  severity: Severity[]
  user: string
  sort: IncidentSort
  offset: number
}

export const PAGE_SIZE = 25

export function useTenant() {
  return useQuery({ queryKey: ['tenant'], queryFn: () => api<Tenant>('/tenant') })
}

export function useIncidents(f: IncidentFilters) {
  return useQuery({
    queryKey: ['incidents', f],
    queryFn: () =>
      api<Page<Incident>>('/incidents', {
        query: {
          status: f.status,
          severity: f.severity,
          user: f.user.trim(),
          sort: f.sort,
          limit: PAGE_SIZE,
          offset: f.offset,
        },
      }),
    placeholderData: (prev) => prev,
  })
}

export function useIncident(id: string) {
  return useQuery({
    queryKey: ['incident', id],
    queryFn: () => api<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`),
  })
}

export function useEvidence(id: string) {
  return useQuery({
    queryKey: ['incident', id, 'evidence'],
    queryFn: () => api<Evidence>(`/incidents/${encodeURIComponent(id)}/evidence`),
  })
}

export type Decision = 'approve' | 'reject' | 'execute' | 'undo'

export interface DecisionInput {
  proposalId: string
  decision: Decision
  confirm?: boolean
  execute?: boolean
  note?: string
}

export function useDecision(incidentId: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ proposalId, decision, ...body }: DecisionInput) =>
      api<ProposalResult>(`/proposals/${encodeURIComponent(proposalId)}/${decision}`, {
        method: 'POST',
        body: decision === 'execute' ? undefined : body,
      }),
    onSettled: () => {
      void client.invalidateQueries({ queryKey: ['incident', incidentId] })
      void client.invalidateQueries({ queryKey: ['incidents'] })
    },
  })
}

// --- WP-23: feedback ---------------------------------------------------------------------------
export interface FeedbackInput {
  verdict: Verdict
  note: string
  severity?: Severity
  playbook?: string
}

export function useFeedback(incidentId: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (body: FeedbackInput) =>
      api<Incident>(`/incidents/${encodeURIComponent(incidentId)}/feedback`, { method: 'POST', body }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['incident', incidentId] })
      void client.invalidateQueries({ queryKey: ['incidents'] })
    },
  })
}

// --- WP-23: servers ----------------------------------------------------------------------------
export function useServers() {
  return useQuery({ queryKey: ['servers'], queryFn: () => api<ServerDetail[]>('/servers') })
}

/** A write that refreshes the given queries afterwards (also on failure: state may have moved). */
export function useWrite<TBody, TOut>(method: string, path: (body: TBody) => string,
                                      refresh: string[][], payload?: (body: TBody) => unknown) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (body: TBody) =>
      api<TOut>(path(body), { method, body: payload ? payload(body) : body }),
    onSettled: () => {
      for (const key of refresh) void client.invalidateQueries({ queryKey: key })
    },
  })
}

export function useServerTest() {
  return useMutation({
    mutationFn: (id: string) => api<ServerTest>(`/servers/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  })
}

// --- WP-23: settings ---------------------------------------------------------------------------
export function useRules() {
  return useQuery({ queryKey: ['settings', 'rules'], queryFn: () => api<RuleSetting[]>('/settings/rules') })
}

export function useProtected() {
  return useQuery({
    queryKey: ['settings', 'protected'],
    queryFn: () => api<ProtectedAccounts>('/settings/protected-accounts'),
  })
}

export function useRetention() {
  return useQuery({ queryKey: ['settings', 'retention'], queryFn: () => api<Retention>('/settings/retention') })
}

export function useNotifications() {
  return useQuery({
    queryKey: ['settings', 'notifications'],
    queryFn: () => api<Notifications>('/settings/notifications'),
  })
}

export function useResponseSettings() {
  return useQuery({
    queryKey: ['settings', 'response'],
    queryFn: () => api<ResponseSettings>('/settings/response'),
  })
}

export function useInstallInfo() {
  return useQuery({
    queryKey: ['settings', 'install'],
    queryFn: () => api<InstallInfo>('/settings/response/install'),
  })
}

// --- WP-23: audit ------------------------------------------------------------------------------
export interface AuditFilters {
  event: string
  actor: string
  since: string
  until: string
  offset: number
}

export function useAudit(f: AuditFilters) {
  return useQuery({
    queryKey: ['audit', f],
    queryFn: () =>
      api<Page<AuditEntry>>('/audit', {
        query: {
          event: f.event,
          actor: f.actor.trim(),
          since: f.since ? new Date(f.since).toISOString() : undefined,
          until: f.until ? new Date(f.until).toISOString() : undefined,
          limit: PAGE_SIZE,
          offset: f.offset,
        },
      }),
    placeholderData: (prev) => prev,
  })
}

export function useVerifyChain() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => api<AuditChain>('/audit/verify', { method: 'POST' }),
    onSettled: () => void client.invalidateQueries({ queryKey: ['audit'] }),
  })
}
