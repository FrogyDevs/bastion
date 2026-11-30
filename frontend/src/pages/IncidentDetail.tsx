import { Link, useParams } from 'react-router'

import { useEvidence, useIncident, useTenant } from '../api/hooks'
import type { Alert, Enrichment, Evidence, Proposal } from '../api/types'
import { useSession } from '../auth/session'
import { ProposalCard } from '../components/ProposalCard'
import { Badge, Chips, Empty, ErrorBox, Loading } from '../components/ui'
import { formatTime, label } from '../format'

const PROPOSAL_ORDER = ['proposed', 'pending_second', 'approved', 'failed', 'executing', 'done']

function sortProposals(list: Proposal[]): Proposal[] {
  const rank = (p: Proposal) => {
    const i = PROPOSAL_ORDER.indexOf(p.status)
    return i === -1 ? PROPOSAL_ORDER.length : i
  }
  return [...list].sort((a, b) => rank(a) - rank(b))
}

interface TimelineItem {
  key: string
  time: string
  kind: 'alert' | 'event'
  text: string
  detail: string[]
}

function timeline(alerts: Alert[], evidence: Evidence | undefined): TimelineItem[] {
  const items: TimelineItem[] = alerts.map((a) => ({
    key: `a${String(a.id)}`,
    time: a.first_seen,
    kind: 'alert',
    text: `${a.rule_id} · ${a.title}`,
    detail: [`${String(a.event_count)} event${a.event_count === 1 ? '' : 's'}`],
  }))
  for (const e of evidence?.events ?? []) {
    items.push({
      key: `e${String(e.id)}`,
      time: e.time,
      kind: 'event',
      text: `${label(e.type)} (${e.outcome})`,
      detail: [
        e.server && `server ${e.server}`,
        e.actor_user && `user ${e.actor_user}`,
        e.src_ip && `from ${e.src_ip}${e.src_country ? ` (${e.src_country})` : ''}`,
        e.target && `target ${e.target}`,
        e.command && `command ${e.command}`,
      ].filter((x): x is string => Boolean(x)),
    })
  }
  return items.sort((a, b) => a.time.localeCompare(b.time))
}

function EnrichmentView({ data }: { data: Enrichment }) {
  const ips = Object.entries(data.ips ?? {})
  const users = Object.entries(data.users ?? {})
  if (!ips.length && !users.length && !data.flags?.length) {
    return <Empty>No enrichment for this incident.</Empty>
  }
  return (
    <div className="enrichment">
      {data.flags && data.flags.length > 0 && (
        <div>
          <h3>Flags</h3>
          <Chips values={data.flags.map(label)} />
        </div>
      )}
      {ips.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption>Addresses</caption>
            <thead>
              <tr>
                <th scope="col">Address</th>
                <th scope="col">Country</th>
                <th scope="col">ASN</th>
                <th scope="col">Lists</th>
              </tr>
            </thead>
            <tbody>
              {ips.map(([ip, info]) => (
                <tr key={ip}>
                  <td><code>{ip}</code></td>
                  <td>{info.country ?? '–'}</td>
                  <td>{info.asn ?? '–'}</td>
                  <td>{info.lists?.length ? info.lists.map(label).join(', ') : '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {users.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption>Accounts</caption>
            <thead>
              <tr>
                <th scope="col">Account</th>
                <th scope="col">Context</th>
              </tr>
            </thead>
            <tbody>
              {users.map(([name, info]) => (
                <tr key={name}>
                  <td><code>{name}</code></td>
                  <td>
                    {Object.entries(info)
                      .filter(([, v]) => v === true || (Array.isArray(v) && v.length > 0))
                      .map(([k, v]) => (v === true ? label(k) : `${label(k)}: ${(v as string[]).join(', ')}`))
                      .join(' · ') || '–'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

export function IncidentDetail() {
  const { id = '' } = useParams()
  const { session } = useSession()
  const detail = useIncident(id)
  const evidence = useEvidence(id)
  const tenant = useTenant()

  if (detail.isPending) return <Loading what="incident" />
  if (detail.isError) {
    return (
      <>
        <Link to="/" className="back">← All incidents</Link>
        <ErrorBox error={detail.error} retry={() => void detail.refetch()} />
      </>
    )
  }

  const { incident: i, alerts, proposals } = detail.data
  const servers = new Map((tenant.data?.servers ?? []).map((s) => [s.id, s.name]))
  const dryRun = tenant.data?.dry_run ?? false
  const canDecide = session?.user.role === 'admin'
  const items = timeline(alerts, evidence.data)

  return (
    <article className="detail" aria-labelledby="incident-title">
      <Link to="/" className="back">← All incidents</Link>
      <header className="page-head">
        <div>
          <h1 id="incident-title">{i.title}</h1>
          <div className="badges">
            <Badge kind="sev" value={i.severity} />
            {i.severity !== i.base_severity && (
              <span className="muted small">escalated from {i.base_severity}</span>
            )}
            <Badge kind="status" value={i.status} />
          </div>
        </div>
        <dl className="facts">
          <div><dt>First seen</dt><dd>{formatTime(i.first_seen)}</dd></div>
          <div><dt>Last seen</dt><dd>{formatTime(i.last_seen)}</dd></div>
          <div><dt>Alerts</dt><dd>{i.alert_count}</dd></div>
        </dl>
      </header>

      <div className="detail-grid">
        <div className="col">
          <section className="card" aria-labelledby="summary-title">
            <h2 id="summary-title">Summary</h2>
            {i.triage ? (
              <>
                <p className="summary">{i.triage.summary}</p>
                {i.triage.details && i.triage.details.length > 0 && (
                  <ul className="details">
                    {i.triage.details.map((d) => <li key={d}>{d}</li>)}
                  </ul>
                )}
                {i.triage.next_steps && i.triage.next_steps.length > 0 && (
                  <>
                    <h3>Next steps</h3>
                    <ol>{i.triage.next_steps.map((s) => <li key={s}>{s}</li>)}</ol>
                  </>
                )}
                <p className="muted small">Triage: {i.triage.triager}</p>
              </>
            ) : (
              <Empty>Not triaged yet.</Empty>
            )}
            <dl className="entities">
              <div><dt>Accounts</dt><dd><Chips values={i.entities.users} /></dd></div>
              <div><dt>Addresses</dt><dd><Chips values={i.entities.src_ips} /></dd></div>
              <div><dt>Servers</dt><dd><Chips values={i.entities.servers} /></dd></div>
              <div><dt>Stages</dt><dd><Chips values={i.stages.map(label)} /></dd></div>
            </dl>
          </section>

          <section className="card" aria-labelledby="timeline-title">
            <h2 id="timeline-title">Timeline and evidence</h2>
            {evidence.isError && <ErrorBox error={evidence.error} retry={() => void evidence.refetch()} />}
            {evidence.isPending && <Loading what="evidence" />}
            <p className="muted small">
              Log content below is shown as received from the server and may be forged.
            </p>
            {evidence.data?.truncated && (
              <p className="muted small">Only part of the evidence is shown (size limit).</p>
            )}
            {items.length === 0 ? (
              <Empty>No events recorded.</Empty>
            ) : (
              <ol className="timeline">
                {items.map((t) => (
                  <li key={t.key} className={`tl-${t.kind}`}>
                    <time dateTime={t.time}>{formatTime(t.time, true)}</time>
                    <div>
                      <span className="tl-text">{t.text}</span>
                      {t.detail.length > 0 && <span className="tl-detail">{t.detail.join(' · ')}</span>}
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </section>

          <section className="card" aria-labelledby="enrichment-title">
            <h2 id="enrichment-title">Enrichment</h2>
            {evidence.data && <EnrichmentView data={evidence.data.enrichment} />}
          </section>
        </div>

        <aside className="col" aria-labelledby="actions-title">
          <section className="card">
            <h2 id="actions-title">Suggested actions</h2>
            {dryRun && (
              <p className="banner dry" role="note">
                Dry run is on for this organisation: approved actions are checked but do not change
                servers.
              </p>
            )}
            {tenant.data && !tenant.data.response_enabled && (
              <p className="banner" role="note">Response is switched off: actions cannot run.</p>
            )}
            {!canDecide && (
              <p className="muted small">You have read access. An admin decides on actions.</p>
            )}
            {proposals.length === 0 ? (
              <Empty>No actions suggested for this incident.</Empty>
            ) : (
              <div className="proposals">
                {sortProposals(proposals).map((p) => (
                  <ProposalCard
                    key={p.id}
                    proposal={p}
                    serverName={servers.get(p.server_id) ?? 'unknown server'}
                    canDecide={canDecide}
                    dryRun={dryRun}
                  />
                ))}
              </div>
            )}
          </section>
        </aside>
      </div>
    </article>
  )
}
