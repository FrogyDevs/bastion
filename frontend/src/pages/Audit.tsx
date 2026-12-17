import { useState } from 'react'

import { PAGE_SIZE, useAudit, useVerifyChain, type AuditFilters } from '../api/hooks'
import type { AuditEntry } from '../api/types'
import { useSession } from '../auth/session'
import { Empty, ErrorBox, Loading } from '../components/ui'
import { formatTime } from '../format'
import { useI18n } from '../i18n/messages'

const GROUPS: { value: string; text: string }[] = [
  { value: '', text: 'All events' },
  { value: 'auth.', text: 'Logins' },
  { value: 'settings.', text: 'Settings changes' },
  { value: 'user.', text: 'Accounts' },
  { value: 'server.', text: 'Servers' },
  { value: 'incident.', text: 'Incidents and verdicts' },
  { value: 'detection.', text: 'Detections' },
  { value: 'response.', text: 'Response actions' },
  { value: 'policy.', text: 'Policy decisions' },
  { value: 'audit.', text: 'Chain checks' },
  { value: 'eval.', text: 'Exports' },
  { value: 'retention.', text: 'Retention' },
]

const EMPTY: AuditFilters = { event: '', actor: '', since: '', until: '', offset: 0 }

function actorText(e: AuditEntry, me: string | undefined): string {
  if (e.actor_type === 'system') return `system${e.actor_id ? ` (${e.actor_id})` : ''}`
  if (e.actor_id && e.actor_id === me) return 'you'
  return e.actor_id ? `user ${e.actor_id.slice(0, 8)}` : 'user'
}

function Details({ payload }: { payload: unknown }) {
  if (payload === null || payload === undefined) return <span className="muted">–</span>
  const text = JSON.stringify(payload, null, 1)
  if (text.length <= 80) return <code className="payload-inline">{text}</code>
  return (
    <details>
      <summary>Details</summary>
      <pre className="payload">{text}</pre>
    </details>
  )
}

function ChainStatus() {
  const verify = useVerifyChain()
  const r = verify.data
  return (
    <div className="chain">
      <button type="button" className="btn" disabled={verify.isPending} onClick={() => { verify.mutate() }}>
        {verify.isPending ? 'Checking…' : 'Verify chain'}
      </button>
      {r?.ok && (
        <span className="ok-text" role="status">
          Chain intact: {r.entries} entries checked {formatTime(r.checked_at)}
        </span>
      )}
      {r && !r.ok && (
        <span className="error" role="alert">
          Chain broken at entry {r.broken_at_seq ?? '?'}: {r.reason ?? 'unknown'}. Someone changed
          the audit log outside Bastion.
        </span>
      )}
      {verify.isError && <ErrorBox error={verify.error} />}
    </div>
  )
}

function AuditView({ me }: { me: string }) {
  const { t } = useI18n()
  const [filters, setFilters] = useState<AuditFilters>(EMPTY)
  const [actor, setActor] = useState('')
  const audit = useAudit(filters)
  const update = (patch: Partial<AuditFilters>) => { setFilters({ ...filters, offset: 0, ...patch }) }
  const data = audit.data


  return (
    <section aria-labelledby="audit-title">
      <div className="page-head">
        <div>
          <h1 id="audit-title">{t('audit.title')}</h1>
          <p className="page-sub">{t('audit.sub')}</p>
        </div>
        <ChainStatus />
      </div>
      <div className="toolbar" role="search">
        <label className="field inline">
          <span>Event</span>
          <select value={filters.event} onChange={(e) => { update({ event: e.target.value }) }}>
            {GROUPS.map((g) => <option key={g.value} value={g.value}>{g.text}</option>)}
          </select>
        </label>
        <form className="user-filter" onSubmit={(e) => { e.preventDefault(); update({ actor }) }}>
          <label className="field inline">
            <span>Actor id</span>
            <input type="search" value={actor} maxLength={100} placeholder="user id" onChange={(e) => { setActor(e.target.value) }} />
          </label>
          <button type="button" className="btn" onClick={() => { setActor(me); update({ actor: me }) }}>
            Mine
          </button>
          <button type="submit" className="btn">Filter</button>
        </form>
        <label className="field inline">
          <span>From</span>
          <input type="datetime-local" value={filters.since} onChange={(e) => { update({ since: e.target.value }) }} />
        </label>
        <label className="field inline">
          <span>Until</span>
          <input type="datetime-local" value={filters.until} onChange={(e) => { update({ until: e.target.value }) }} />
        </label>
        {(filters.event || filters.actor || filters.since || filters.until) && (
          <button type="button" className="btn ghost" onClick={() => { setActor(''); setFilters(EMPTY) }}>Clear</button>
        )}
      </div>

      {audit.isPending && <Loading what="audit log" />}
      {audit.isError && <ErrorBox error={audit.error} retry={() => void audit.refetch()} />}
      {data?.items.length === 0 && <Empty>No entries match these filters.</Empty>}
      {data && data.items.length > 0 && (
        <>
          <div className="table-wrap panel">
            <table className="data-table audit" aria-busy={audit.isFetching}>
              <caption className="sr-only">Audit entries</caption>
              <thead>
                <tr>
                  <th scope="col" className="col-num">#</th>
                  <th scope="col" className="col-time">Time</th>
                  <th scope="col">Event</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Target</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.seq}>
                    <td className="col-num">{e.seq}</td>
                    <td className="col-time">{formatTime(e.timestamp)}</td>
                    <td><code>{e.event_type}</code></td>
                    <td>{actorText(e, me)}</td>
                    <td className="wrap">{e.target ?? '–'}</td>
                    <td className="wrap"><Details payload={e.payload} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <nav className="pager" aria-label="Pages">
            <span className="muted">
              {filters.offset + 1}–{Math.min(filters.offset + PAGE_SIZE, data.total)} of {data.total}
            </span>
            <button type="button" className="btn small" disabled={filters.offset === 0}
                    onClick={() => { setFilters({ ...filters, offset: Math.max(0, filters.offset - PAGE_SIZE) }) }}>
              Newer
            </button>
            <button type="button" className="btn small" disabled={filters.offset + PAGE_SIZE >= data.total}
                    onClick={() => { setFilters({ ...filters, offset: filters.offset + PAGE_SIZE }) }}>
              Older
            </button>
          </nav>
        </>
      )}
    </section>
  )
}

export function Audit() {
  const { session } = useSession()
  if (session?.user.role !== 'admin') {
    return <Empty>The audit log is for admins: it holds addresses and account ids.</Empty>
  }
  return <AuditView me={session.user.id} />
}
