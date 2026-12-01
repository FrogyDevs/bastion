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
        <div>
          <h1 id="incidents-title">Incidents</h1>
          <p className="page-sub">Correlated detections across your monitored servers.</p>
        </div>
        {data && (
          <span className="count" aria-label={`${String(data.total)} total`}>
            {data.total} <span>total</span>
          </span>
        )}
      </div>

      <div className="toolbar" role="search">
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
          <button type="submit" className="btn">Filter</button>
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
        <Empty>No incidents match these filters.</Empty>
      )}
      {data && data.items.length > 0 && (
        <>
          <div className="table-wrap panel">
            <table className="data-table incidents" aria-busy={incidents.isFetching}>
              <caption className="sr-only">Incidents</caption>
              <thead>
                <tr>
                  <th scope="col" className="col-sev">Severity</th>
                  <th scope="col">Incident</th>
                  <th scope="col" className="col-status">Status</th>
                  <th scope="col" className="col-num">Alerts</th>
                  <th scope="col" className="col-time">Last activity</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((i) => (
                  <tr key={i.id}>
                    <td className="col-sev"><Badge kind="sev" value={i.severity} /></td>
                    <td>
                      <Link to={`/incidents/${i.id}`} className="row-link">{i.title}</Link>
                      <div className="row-entities">
                        <Chips values={i.entities.users} empty="" />
                        <Chips values={i.entities.src_ips} empty="" />
                      </div>
                    </td>
                    <td className="col-status"><Badge kind="status" value={i.status} /></td>
                    <td className="col-num">{i.alert_count}</td>
                    <td className="col-time">{formatTime(i.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <nav className="pager" aria-label="Pages">
            <span className="muted">
              {filters.offset + 1}–{Math.min(filters.offset + PAGE_SIZE, data.total)} of {data.total}
            </span>
            <button
              type="button"
              className="btn small"
              disabled={filters.offset === 0}
              onClick={() => { update({ offset: Math.max(0, filters.offset - PAGE_SIZE) }) }}
            >
              Previous
            </button>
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
