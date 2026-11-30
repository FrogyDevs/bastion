import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../api/client'
import { useDecision, type Decision } from '../api/hooks'
import type { Proposal, ProposalResult } from '../api/types'
import { ConfirmDialog } from './ConfirmDialog'
import { formatTime, label, targetOf } from '../format'
import { Badge, ErrorBox } from './ui'

interface Props {
  proposal: Proposal
  serverName: string
  canDecide: boolean
  dryRun: boolean
}

type Pending = { decision: Decision; execute?: boolean } | null

const OPEN = new Set(['proposed', 'pending_second'])

function RunLine({ proposal }: { proposal: Proposal }) {
  const runs = useQuery({
    queryKey: ['proposal', proposal.id, proposal.status],
    queryFn: () => api<ProposalResult>(`/proposals/${encodeURIComponent(proposal.id)}`),
    enabled: proposal.run_id !== null,
  })
  if (!runs.data?.runs.length) return null
  return (
    <ul className="runs">
      {runs.data.runs.map((r) => (
        <li key={r.id}>
          {r.undo_of ? 'Undo' : 'Run'}: <Badge kind="status" value={r.status} />
          {r.dry_run && <span className="badge dry">Dry run, nothing changed</span>}
          <span className="muted"> {formatTime(r.finished_at ?? r.started_at)}</span>
          {r.error && <span className="run-error"> {r.error}</span>}
        </li>
      ))}
    </ul>
  )
}

export function ProposalCard({ proposal: p, serverName, canDecide, dryRun }: Props) {
  const [pending, setPending] = useState<Pending>(null)
  const decide = useDecision(p.incident_id)
  const target = targetOf(p)
  const risky = p.needs_confirmation

  function submit(note: string) {
    if (!pending) return
    decide.mutate(
      {
        proposalId: p.id,
        decision: pending.decision,
        // The dialog itself is the explicit confirmation the server asks for.
        confirm: pending.decision === 'approve' ? risky : pending.decision === 'undo',
        execute: pending.execute,
        note: note || undefined,
      },
      { onSettled: () => { setPending(null) } },
    )
  }

  const buttons: { text: string; next: Pending; style?: string }[] = []
  if (canDecide) {
    if (OPEN.has(p.status)) {
      buttons.push({ text: 'Approve', next: { decision: 'approve' } })
      if (!p.needs_second)
        buttons.push({ text: 'Approve and run', next: { decision: 'approve', execute: true }, style: 'primary' })
      buttons.push({ text: 'Reject', next: { decision: 'reject' } })
    } else if (p.status === 'approved') {
      buttons.push({ text: 'Run now', next: { decision: 'execute' }, style: 'primary' })
      buttons.push({ text: 'Reject', next: { decision: 'reject' } })
    } else if (p.status === 'failed') {
      buttons.push({ text: 'Retry', next: { decision: 'execute' }, style: 'primary' })
    } else if (p.status === 'done' && p.undoable) {
      buttons.push({ text: 'Undo', next: { decision: 'undo' } })
    }
  }

  return (
    <article className={`proposal risk-${p.risk}`} aria-label={`${p.title}: ${target}`}>
      <header>
        <h3>
          {p.title} <code className="target">{target}</code>
        </h3>
        <div className="badges">
          <Badge kind="risk" value={p.risk} />
          {p.irreversible && <span className="badge irreversible">Irreversible</span>}
          <Badge kind="status" value={p.status} />
        </div>
      </header>
      <p className="muted">
        on <strong>{serverName}</strong> · {p.reason}
      </p>
      {OPEN.has(p.status) && (
        <p className="muted small">
          Expires {formatTime(p.expires_at)}
          {p.needs_second && (p.status === 'pending_second'
            ? ' · approved once, needs a second admin'
            : ' · needs two admins')}
        </p>
      )}
      {p.note && <p className="note">Note: {p.note}</p>}
      <RunLine proposal={p} />
      {decide.isError && <ErrorBox error={decide.error} />}
      {buttons.length > 0 && (
        <div className="actions">
          {buttons.map((b) => (
            <button
              key={b.text}
              type="button"
              className={`btn ${b.style ?? ''}`}
              disabled={decide.isPending}
              onClick={() => { decide.reset(); setPending(b.next) }}
            >
              {b.text}
            </button>
          ))}
        </div>
      )}
      {pending && (
        <ConfirmDialog
          title={dialogTitle(pending, p)}
          confirmLabel={dialogTitle(pending, p)}
          typeToConfirm={pending.decision === 'approve' && risky ? target : undefined}
          withNote={pending.decision === 'approve' || pending.decision === 'reject'}
          danger={(pending.decision === 'approve' && risky) || pending.decision === 'undo'}
          busy={decide.isPending}
          onConfirm={submit}
          onCancel={() => { setPending(null) }}
        >
          <p>
            <strong>{p.title}</strong> <code>{target}</code> on <strong>{serverName}</strong>.
          </p>
          {pending.decision === 'approve' && p.irreversible && (
            <p className="warn">This action cannot be undone by Bastion.</p>
          )}
          {pending.decision === 'approve' && risky && !p.irreversible && (
            <p className="warn">High-risk action: check the target before you confirm.</p>
          )}
          {pending.decision === 'undo' && <p>Bastion runs the reverse action on the server.</p>}
          {(pending.execute || pending.decision === 'execute' || pending.decision === 'undo') &&
            (dryRun ? (
              <p className="badge dry">Dry run is on: the server will not be changed.</p>
            ) : (
              <p className="warn">This changes the server now.</p>
            ))}
          {pending.decision === 'approve' && !pending.execute && (
            <p className="muted">It will not run until someone clicks Run now.</p>
          )}
        </ConfirmDialog>
      )}
    </article>
  )
}

function dialogTitle(pending: NonNullable<Pending>, p: Proposal): string {
  if (pending.decision === 'approve') return pending.execute ? 'Approve and run' : 'Approve'
  if (pending.decision === 'execute') return p.status === 'failed' ? 'Retry' : 'Run now'
  return label(pending.decision)
}
