import { useState } from 'react'

import { useServers, useServerTest, useWrite } from '../api/hooks'
import type { EnrollOffer, ServerDetail, ServerTest } from '../api/types'
import { useSession } from '../auth/session'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Badge, Empty, ErrorBox, Loading, Panel } from '../components/ui'
import { ago, downloadText, formatTime } from '../format'
import { useI18n } from '../i18n/messages'

const REFRESH = [['servers'], ['tenant']]

function InstallCommand({ server, offer, onClose }: { server: string; offer: EnrollOffer; onClose: () => void }) {
  const [copied, setCopied] = useState(false)
  const script = `#!/bin/sh\n# Bastion enrollment for ${server}. Single use, valid until ${offer.expires_at} (UTC).\n# Run once on the server as a user who can use sudo.\nset -e\n${offer.command}\n`
  return (
    <Panel
      id="install-title"
      title={`Install command for ${server}`}
      actions={<button type="button" className="btn small ghost" onClick={onClose}>Close</button>}
    >
      <p>
        Run this once on <strong>{server}</strong> as a user who can use sudo. It works once and
        until {formatTime(offer.expires_at)}. It is shown only now: Bastion keeps no readable copy.
      </p>
      <pre className="command" aria-label="Install command"><code>{offer.command}</code></pre>
      <div className="form-actions">
        <button
          type="button"
          className="btn"
          onClick={() => {
            try {
              navigator.clipboard.writeText(offer.command).then(() => { setCopied(true) }, () => undefined)
            } catch {
              // no clipboard (plain HTTP): the command is selectable above
            }
          }}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button type="button" className="btn" onClick={() => { downloadText(`bastion-enroll-${server}.sh`, script, 'text/x-shellscript') }}>
          Download script
        </button>
      </div>
      <p className="muted small">
        For exec and file-change visibility add <code>--with-auditd</code> at the end. The script
        checks the Bastion CA fingerprint and its own checksum before it changes anything.
      </p>
    </Panel>
  )
}

const RESULT_TEXT = { ok: 'OK', warn: 'Check', fail: 'Problem', skip: 'Not set up' }

function TestResult({ result }: { result: ServerTest }) {
  return (
    <ul className="checks" aria-label="Test results">
      {result.checks.map((c) => (
        <li key={c.id} className={`check-${c.result}`}>
          <span className="check-mark">{RESULT_TEXT[c.result]}</span>
          <span>{c.message}</span>
        </li>
      ))}
    </ul>
  )
}

function ServerRow({ s, admin, onEnroll, onRevoke }: {
  s: ServerDetail
  admin: boolean
  onEnroll: (s: ServerDetail) => void
  onRevoke: (s: ServerDetail) => void
}) {
  const test = useServerTest()
  const revoked = s.status === 'revoked'
  return (
    <>
      <tr>
        <th scope="row">
          <span className="row-link">{s.name}</span>
          <div className="muted small">{[s.hostname, s.os].filter(Boolean).join(' · ') || 'Not enrolled yet'}</div>
        </th>
        <td className="col-status"><Badge kind="status" value={s.status} /></td>
        <td className="col-time" title={formatTime(s.last_seen_at)}>{ago(s.last_seen_at)}</td>
        <td className="col-num">{s.messages_15m}</td>
        <td className="col-num">{s.unparsed_pct}%</td>
        <td className="col-time">{s.cert_not_after ? formatTime(s.cert_not_after) : '–'}</td>
        <td className="row-actions">
          {!revoked && (
            <button type="button" className="btn small" disabled={test.isPending} onClick={() => { test.mutate(s.id) }}>
              Test
            </button>
          )}
          {admin && !revoked && (
            <button type="button" className="btn small" onClick={() => { onEnroll(s) }}>
              {s.status === 'pending' ? 'Install command' : 'Re-enroll'}
            </button>
          )}
          {admin && !revoked && (
            <button type="button" className="btn small danger" onClick={() => { onRevoke(s) }}>
              Revoke
            </button>
          )}
        </td>
      </tr>
      {test.isError && (
        <tr className="row-detail"><td colSpan={7}><ErrorBox error={test.error} /></td></tr>
      )}
      {test.data && (
        <tr className="row-detail">
          <td colSpan={7}>
            <TestResult result={test.data} />
          </td>
        </tr>
      )}
    </>
  )
}

export function Servers() {
  const { t } = useI18n()
  const { session } = useSession()
  const admin = session?.user.role === 'admin'
  const servers = useServers()
  const [name, setName] = useState('')
  const [offer, setOffer] = useState<{ server: string; offer: EnrollOffer } | null>(null)
  const [revoking, setRevoking] = useState<ServerDetail | null>(null)

  const add = useWrite<{ name: string }, ServerDetail>('POST', () => '/servers', REFRESH)
  const enroll = useWrite<ServerDetail, EnrollOffer>('POST', (s) => `/servers/${s.id}/enroll`, REFRESH, () => ({}))
  const revoke = useWrite<{ s: ServerDetail; reason: string }, ServerDetail>(
    'POST', ({ s }) => `/servers/${s.id}/revoke`, REFRESH, ({ reason }) => ({ reason }))

  const startEnroll = (s: ServerDetail) => {
    enroll.mutate(s, { onSuccess: (o) => { setOffer({ server: s.name, offer: o }) } })
  }

  return (
    <section aria-labelledby="servers-title">
      <div className="page-head">
        <div>
          <h1 id="servers-title">{t('servers.title')}</h1>
          <p className="page-sub">{t('servers.sub')}</p>
        </div>
        {admin && (
          <form
            className="user-filter"
            onSubmit={(e) => {
              e.preventDefault()
              const n = name.trim()
              if (!n) return
              add.mutate({ name: n }, {
                onSuccess: (s) => { setName(''); startEnroll(s) },
              })
            }}
          >
            <label className="field inline">
              <span>New server name</span>
              <input value={name} maxLength={100} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" placeholder="e.g. web1"
                     onChange={(e) => { setName(e.target.value) }} />
            </label>
            <button type="submit" className="btn primary" disabled={add.isPending}>Add server</button>
          </form>
        )}
      </div>
      {add.isError && <ErrorBox error={add.error} />}
      {enroll.isError && <ErrorBox error={enroll.error} />}
      {revoke.isError && <ErrorBox error={revoke.error} />}
      {offer && <InstallCommand server={offer.server} offer={offer.offer} onClose={() => { setOffer(null) }} />}

      {servers.isPending && <Loading what="servers" />}
      {servers.isError && <ErrorBox error={servers.error} retry={() => void servers.refetch()} />}
      {servers.data?.length === 0 && <Empty>No servers yet. Add one to get its install command.</Empty>}
      {servers.data && servers.data.length > 0 && (
        <div className="table-wrap panel">
          <table className="data-table servers">
            <caption className="sr-only">Servers</caption>
            <thead>
              <tr>
                <th scope="col">Server</th>
                <th scope="col" className="col-status">Status</th>
                <th scope="col" className="col-time">Last seen</th>
                <th scope="col" className="col-num" title="Log lines in the last 15 minutes">Lines (15 min)</th>
                <th scope="col" className="col-num" title="Lines Bastion could not parse">Unparsed</th>
                <th scope="col" className="col-time">Certificate until</th>
                <th scope="col"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {servers.data.map((s) => (
                <ServerRow key={s.id} s={s} admin={admin} onEnroll={startEnroll} onRevoke={setRevoking} />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {revoking && (
        <ConfirmDialog
          title={`Revoke ${revoking.name}?`}
          confirmLabel="Revoke"
          danger
          withNote
          noteRequired
          typeToConfirm={revoking.name}
          busy={revoke.isPending}
          onCancel={() => { setRevoking(null) }}
          onConfirm={(reason) => {
            revoke.mutate({ s: revoking, reason }, { onSettled: () => { setRevoking(null) } })
          }}
        >
          <p>
            Its certificate stops working at once and its logs are refused. This cannot be undone:
            to monitor it again, add it as a new server. Data already received is kept.
          </p>
        </ConfirmDialog>
      )}
    </section>
  )
}
