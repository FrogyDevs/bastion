import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { api } from './client'
import type {
  Evidence,
  Incident,
  IncidentDetail,
  IncidentStatus,
  Page,
  ProposalResult,
  Severity,
  Tenant,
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
