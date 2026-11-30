import { useState, type SubmitEvent } from 'react'
import { Link, useSearchParams } from 'react-router'

import { PAGE_SIZE, useIncidents, type IncidentFilters, type IncidentSort } from '../api/hooks'
import type { IncidentStatus, Severity } from '../api/types'
import { Badge, Chips, Empty, ErrorBox, Loading } from '../components/ui'
import { formatTime, label } from '../format'

const STATUSES: IncidentStatus[] = ['new', 'investigating', 'resolved', 'false_positive']
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']
const SORTS: { value: IncidentSort; text: string }[] = [
  { value: 'last_seen', text: 'Latest activity' },
  { value: 'severity', text: 'Severity' },
  { value: 'alerts', text: 'Most alerts' },
  { value: 'first_seen', text: 'Newest' },
]

function pick<T extends string>(values: string[], allowed: readonly T[]): T[] {
  return values.filter((v): v is T => (allowed as readonly string[]).includes(v))
}

/** Filters live in the URL so back/forward and shared links keep them. */
function useFilters(): [IncidentFilters, (next: Partial<IncidentFilters>) => void] {
  const [params, setParams] = useSearchParams()
  const sort = params.get('sort')
  const filters: IncidentFilters = {
    status: params.has('status') ? pick(params.getAll('status'), STATUSES) : ['new', 'investigating'],
    severity: pick(params.getAll('severity'), SEVERITIES),
    user: params.get('user') ?? '',
    sort: SORTS.some((s) => s.value === sort) ? (sort as IncidentSort) : 'last_seen',
    offset: Math.max(0, Number(params.get('offset')) || 0),
  }
  function update(next: Partial<IncidentFilters>) {
    const merged = { ...filters, offset: 0, ...next }
    const out = new URLSearchParams()
    merged.status.forEach((s) => { out.append('status', s) })
    if (!merged.status.length) out.append('status', '')
    merged.severity.forEach((s) => { out.append('severity', s) })
    if (merged.user) out.set('user', merged.user)
    if (merged.sort !== 'last_seen') out.set('sort', merged.sort)
    if (merged.offset) out.set('offset', String(merged.offset))
    setParams(out, { replace: true })
  }
  return [filters, update]
}

function toggle<T>(list: T[], value: T): T[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value]
}

export function IncidentList() {
  const [filters, update] = useFilters()
  const [user, setUser] = useState(filters.user)
  const incidents = useIncidents(filters)
  const data = incidents.data

  function searchUser(e: SubmitEvent) {
    e.preventDefault()
    update({ user: user.trim() })
  }

  return (
    <section aria-labelledby="incidents-title">
      <div className="page-head">
        <h1 id="incidents-title">Incidents</h1>
        {data && <span className="muted">{data.total} total</span>}
      </div>

      <div className="filters" role="search">
        <fieldset>
          <legend>Status</legend>
          {STATUSES.map((s) => (
            <label key={s} className="check">
              <input
                type="checkbox"
                checked={filters.status.includes(s)}
                onChange={() => { update({ status: toggle(filters.status, s) }) }}
              />
              {label(s)}
            </label>
          ))}
        </fieldset>
        <fieldset>
          <legend>Severity</legend>
          {SEVERITIES.map((s) => (
            <label key={s} className="check">
              <input
                type="checkbox"
                checked={filters.severity.includes(s)}
                onChange={() => { update({ severity: toggle(filters.severity, s) }) }}
              />
              {label(s)}
            </label>
          ))}
        </fieldset>
        <form className="user-filter" onSubmit={searchUser}>
          <label className="field inline">
            <span>Account</span>
            <input
              type="search"
              value={user}
              placeholder="e.g. deploy"
              maxLength={256}
              onChange={(e) => { setUser(e.target.value) }}
            />
          </label>
          <button type="submit" className="btn small">Filter</button>
        </form>
        <label className="field inline">
          <span>Sort by</span>
          <select
            value={filters.sort}
            onChange={(e) => { update({ sort: e.target.value as IncidentSort }) }}
          >
            {SORTS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.text}
              </option>
            ))}
          </select>
        </label>
      </div>

      {incidents.isPending && <Loading what="incidents" />}
      {incidents.isError && <ErrorBox error={incidents.error} retry={() => void incidents.refetch()} />}
      {data && data.items.length === 0 && (
        <Empty>No incidents match these filters. That is good news, or try widening them.</Empty>
      )}
      {data && data.items.length > 0 && (
        <>
          <ul className="incident-list" aria-busy={incidents.isFetching}>
            {data.items.map((i) => (
              <li key={i.id}>
                <Link to={`/incidents/${i.id}`} className={`incident-row sev-edge-${i.severity}`}>
                  <div className="row-main">
                    <Badge kind="sev" value={i.severity} />
                    <span className="row-title">{i.title}</span>
                  </div>
                  <div className="row-meta">
                    <Badge kind="status" value={i.status} />
                    <span>{i.alert_count} alert{i.alert_count === 1 ? '' : 's'}</span>
                    <span title="Latest activity">{formatTime(i.last_seen)}</span>
                  </div>
                  <div className="row-entities">
                    <Chips values={i.entities.users} empty="" />
                    <Chips values={i.entities.src_ips} empty="" />
                  </div>
                </Link>
              </li>
            ))}
          </ul>
          <nav className="pager" aria-label="Pages">
            <button
              type="button"
              className="btn small"
              disabled={filters.offset === 0}
              onClick={() => { update({ offset: Math.max(0, filters.offset - PAGE_SIZE) }) }}
            >
              Previous
            </button>
            <span className="muted">
              {filters.offset + 1}–{Math.min(filters.offset + PAGE_SIZE, data.total)} of {data.total}
            </span>
            <button
              type="button"
              className="btn small"
              disabled={filters.offset + PAGE_SIZE >= data.total}
              onClick={() => { update({ offset: filters.offset + PAGE_SIZE }) }}
            >
              Next
            </button>
          </nav>
        </>
      )}
    </section>
  )
}
