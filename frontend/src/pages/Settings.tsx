import { useState, type ReactNode } from 'react'

import { api } from '../api/client'
import {
  useInstallInfo,
  useNotifications,
  useProtected,
  useResponseSettings,
  useRetention,
  useRules,
  useWrite,
} from '../api/hooks'
import type {
  FieldSchema,
  InstallInfo,
  Notifications,
  ProtectedAccounts,
  ResponseSettings,
  Retention,
  RuleSetting,
  Severity,
} from '../api/types'
import { useSession } from '../auth/session'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { Badge, ErrorBox, Loading, Panel } from '../components/ui'
import { downloadText, label } from '../format'
import { useI18n } from '../i18n/messages'

const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical']

function lines(text: string): string[] {
  return text.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
}

function Saved({ show }: { show: boolean }) {
  return show ? <span className="ok-text" role="status">Saved</span> : null
}

function SaveRow({ busy, disabled, saved, children }: {
  busy: boolean
  disabled?: boolean
  saved: boolean
  children?: ReactNode
}) {
  return (
    <div className="form-actions">
      <button type="submit" className="btn primary" disabled={busy || disabled}>Save</button>
      {children}
      <Saved show={saved} />
    </div>
  )
}

// --- rules -------------------------------------------------------------------------------------
function FieldInput({ name, schema, value, disabled, onChange }: {
  name: string
  schema: FieldSchema
  value: unknown
  disabled: boolean
  onChange: (v: unknown) => void
}) {
  const title = schema.title ?? label(name)
  if (schema.type === 'boolean') {
    return (
      <label className="check">
        <input type="checkbox" checked={Boolean(value)} disabled={disabled} onChange={(e) => { onChange(e.target.checked) }} />
        {title}
      </label>
    )
  }
  if (schema.type === 'integer' || schema.type === 'number') {
    return (
      <label className="field">
        <span>{title}</span>
        <input
          type="number"
          value={typeof value === 'number' ? value : ''}
          min={schema.minimum ?? schema.exclusiveMinimum}
          max={schema.maximum}
          step={schema.type === 'integer' ? 1 : 'any'}
          disabled={disabled}
          onChange={(e) => { onChange(e.target.value === '' ? undefined : Number(e.target.value)) }}
        />
        {schema.description && <small className="muted">{schema.description}</small>}
      </label>
    )
  }
  if (schema.type === 'array') {
    return (
      <label className="field">
        <span>{title} (one per line)</span>
        <textarea
          rows={3}
          value={Array.isArray(value) ? value.join('\n') : ''}
          disabled={disabled}
          onChange={(e) => { onChange(lines(e.target.value)) }}
        />
        {schema.description && <small className="muted">{schema.description}</small>}
      </label>
    )
  }
  return (
    <label className="field">
      <span>{title}</span>
      <input value={typeof value === 'string' ? value : ''} disabled={disabled} onChange={(e) => { onChange(e.target.value) }} />
    </label>
  )
}

function RuleRow({ rule, admin }: { rule: RuleSetting; admin: boolean }) {
  const [open, setOpen] = useState(false)
  const [enabled, setEnabled] = useState(rule.enabled)
  const [severity, setSeverity] = useState<Severity>(rule.severity)
  const [config, setConfig] = useState<Record<string, unknown>>(rule.config)
  const [saved, setSaved] = useState(false)
  const save = useWrite<Record<string, unknown>, RuleSetting>('PUT', () => `/settings/rules/${rule.id}`, [['settings', 'rules'], ['audit']],
                                                               (override) => ({ override }))
  const dirty = enabled !== rule.enabled || severity !== rule.severity ||
    JSON.stringify(config) !== JSON.stringify(rule.config)

  const submit = (override: Record<string, unknown>) => {
    setSaved(false)
    save.mutate(override, { onSuccess: () => { setSaved(true) } })
  }
  const override = () => {
    const out: Record<string, unknown> = {}
    if (!enabled) out.enabled = false
    if (severity !== rule.default_severity) out.severity = severity
    for (const [k, v] of Object.entries(config)) {
      if (JSON.stringify(v) !== JSON.stringify(rule.defaults[k]) && v !== undefined) out[k] = v
    }
    return out
  }
  const fields = Object.entries(rule.fields)

  return (
    <li className="rule">
      <form onSubmit={(e) => { e.preventDefault(); submit(override()) }} aria-label={`${rule.id} ${rule.name}`}>
        <div className="rule-head">
          <label className="check rule-toggle">
            <input type="checkbox" checked={enabled} disabled={!admin} onChange={(e) => { setEnabled(e.target.checked) }} />
            <span><strong>{rule.id}</strong> {rule.name}</span>
          </label>
          <label className="field inline rule-sev">
            <span className="sr-only">Severity of {rule.id}</span>
            <select value={severity} disabled={!admin} onChange={(e) => { setSeverity(e.target.value as Severity) }}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}{s === rule.default_severity ? ' (default)' : ''}</option>)}
            </select>
          </label>
          {rule.customized && <span className="badge">Customised</span>}
          {fields.length > 0 && (
            <button type="button" className="btn small ghost" aria-expanded={open} onClick={() => { setOpen(!open) }}>
              {open ? 'Hide thresholds' : 'Thresholds'}
            </button>
          )}
          {admin && dirty && <button type="submit" className="btn small primary" disabled={save.isPending}>Save</button>}
          <Saved show={saved && !dirty} />
        </div>
        <p className="muted small rule-desc">{rule.description}</p>
        {open && (
          <div className="rule-fields">
            {fields.map(([name, schema]) => (
              <FieldInput key={name} name={name} schema={schema} value={config[name]} disabled={!admin}
                          onChange={(v) => { setConfig({ ...config, [name]: v }) }} />
            ))}
            {admin && rule.customized && (
              <button type="button" className="btn small" onClick={() => {
                setEnabled(true); setSeverity(rule.default_severity); setConfig(rule.defaults); submit({})
              }}>
                Reset to defaults
              </button>
            )}
          </div>
        )}
        {save.isError && <ErrorBox error={save.error} />}
      </form>
    </li>
  )
}

function RulesPanel({ admin }: { admin: boolean }) {
  const rules = useRules()
  return (
    <Panel id="rules-title" title="Detection rules">
      {rules.isPending && <Loading what="rules" />}
      {rules.isError && <ErrorBox error={rules.error} retry={() => void rules.refetch()} />}
      {rules.data && (
        <ul className="rules">
          {rules.data.map((r) => <RuleRow key={r.id} rule={r} admin={admin} />)}
        </ul>
      )}
    </Panel>
  )
}

// --- protected accounts, retention, notifications ------------------------------------------------
function ProtectedForm({ data, admin }: { data: ProtectedAccounts; admin: boolean }) {
  const [text, setText] = useState(data.accounts.join('\n'))
  const [saved, setSaved] = useState(false)
  const save = useWrite<string[], ProtectedAccounts>('PUT', () => '/settings/protected-accounts', [['settings', 'protected'], ['audit']],
                                                     (accounts) => ({ accounts }))
  return (
    <form onSubmit={(e) => { e.preventDefault(); setSaved(false); save.mutate(lines(text), { onSuccess: () => { setSaved(true) } }) }}>
      <p className="muted small">
        Response actions never lock, end the sessions of or remove keys from these accounts.
        Always protected: {data.always.map((a) => <code key={a}>{a} </code>)}
      </p>
      <label className="field">
        <span>Protected accounts (one per line)</span>
        <textarea rows={4} value={text} disabled={!admin} onChange={(e) => { setText(e.target.value) }} />
      </label>
      {save.isError && <ErrorBox error={save.error} />}
      {admin && <SaveRow busy={save.isPending} saved={saved} />}
    </form>
  )
}

function RetentionForm({ data, admin }: { data: Retention; admin: boolean }) {
  const [days, setDays] = useState(String(data.days))
  const [saved, setSaved] = useState(false)
  const save = useWrite<number, Retention>('PUT', () => '/settings/retention', [['settings', 'retention'], ['audit']], (d) => ({ days: d }))
  return (
    <form onSubmit={(e) => { e.preventDefault(); setSaved(false); save.mutate(Number(days), { onSuccess: () => { setSaved(true) } }) }}>
      <label className="field narrow">
        <span>Keep log events for (days)</span>
        <input type="number" min={data.min} max={data.max} value={days} disabled={!admin} onChange={(e) => { setDays(e.target.value) }} />
      </label>
      <p className="muted small">
        Older raw lines and events are deleted every night (default {data.default} days). Incidents,
        alerts and the audit log are kept.
      </p>
      {save.isError && <ErrorBox error={save.error} />}
      {admin && <SaveRow busy={save.isPending} saved={saved} />}
    </form>
  )
}

function NotificationsForm({ data, admin }: { data: Notifications; admin: boolean }) {
  const [recipients, setRecipients] = useState(data.recipients.join('\n'))
  const [minSeverity, setMinSeverity] = useState<Severity>(data.min_severity)
  const [mode, setMode] = useState(data.mode)
  const [saved, setSaved] = useState(false)
  const save = useWrite<Partial<Notifications>, Notifications>('PUT', () => '/settings/notifications',
                                                               [['settings', 'notifications'], ['audit']])
  const submit = (e: { preventDefault: () => void }) => {
    e.preventDefault()
    setSaved(false)
    save.mutate({ recipients: lines(recipients), min_severity: minSeverity, mode }, { onSuccess: () => { setSaved(true) } })
  }
  return (
    <form onSubmit={submit}>
      <label className="field">
        <span>Recipients (one e-mail address per line)</span>
        <textarea rows={3} value={recipients} disabled={!admin} onChange={(e) => { setRecipients(e.target.value) }} />
      </label>
      <div className="grid-2">
        <label className="field">
          <span>Notify from severity</span>
          <select value={minSeverity} disabled={!admin} onChange={(e) => { setMinSeverity(e.target.value as Severity) }}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{label(s)} and above</option>)}
          </select>
        </label>
        <label className="field">
          <span>When</span>
          <select value={mode} disabled={!admin} onChange={(e) => { setMode(e.target.value as Notifications['mode']) }}>
            <option value="immediate">Right away (at most {data.max_per_hour} per hour)</option>
            <option value="daily">One summary a day</option>
          </select>
        </label>
      </div>
      {save.isError && <ErrorBox error={save.error} />}
      {admin && <SaveRow busy={save.isPending} saved={saved} />}
    </form>
  )
}

// --- response ----------------------------------------------------------------------------------
function InstallSteps({ info, admin }: { info: InstallInfo; admin: boolean }) {
  const create = useWrite<{ rotate: boolean }, InstallInfo>('POST', () => '/settings/response/executor-key',
                                                            [['settings', 'install'], ['audit']])
  const [rotating, setRotating] = useState(false)
  return (
    <div className="install-steps">
      <h3 className="sub-title">Install the response helper on a server</h3>
      {!info.executor_key ? (
        <>
          <p>Response actions log in with a key that belongs to this organisation. Create it first.</p>
          {admin && <button type="button" className="btn" onClick={() => { create.mutate({ rotate: false }) }}>Create executor key</button>}
        </>
      ) : (
        <ol>
          <li>Copy {info.files.map((f, n) => <span key={f}>{n > 0 && ' and '}<code>{f}</code></span>)} from the Bastion package to the server.</li>
          <li>
            Run as root in that folder:
            <pre className="command"><code>{info.command}</code></pre>
            {!info.soc_networks_set && (
              <p className="warn small">Set the SOC networks below, or replace the address placeholder with Bastion&apos;s address.</p>
            )}
          </li>
          <li>Set the server&apos;s SSH address and host key (CLI: <code>server ssh</code>).</li>
        </ol>
      )}
      {info.executor_key && (
        <p className="muted small">
          Key fingerprint <code>{info.executor_key.fingerprint}</code>.{' '}
          {admin && <button type="button" className="link-btn" onClick={() => { setRotating(true) }}>Replace key</button>}
        </p>
      )}
      {create.isError && <ErrorBox error={create.error} />}
      {rotating && (
        <ConfirmDialog
          title="Replace the executor key?"
          confirmLabel="Replace key"
          danger
          busy={create.isPending}
          onCancel={() => { setRotating(false) }}
          onConfirm={() => { create.mutate({ rotate: true }, { onSettled: () => { setRotating(false) } }) }}
        >
          <p>Response actions stop working on every server until the new key is installed there.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}

function ResponseForm({ data, admin }: { data: ResponseSettings; admin: boolean }) {
  const [enabled, setEnabled] = useState(data.enabled)
  const [dryRun, setDryRun] = useState(data.dry_run)
  const [protectedNets, setProtectedNets] = useState(data.protected_networks.join('\n'))
  const [socNets, setSocNets] = useState(data.soc_networks.join('\n'))
  const [confirming, setConfirming] = useState(false)
  const [saved, setSaved] = useState(false)
  const save = useWrite<Partial<ResponseSettings>, ResponseSettings>('PUT', () => '/settings/response',
                                                                     [['settings', 'response'], ['settings', 'install'], ['tenant'], ['audit']])
  const body = () => ({ enabled, dry_run: dryRun, protected_networks: lines(protectedNets), soc_networks: lines(socNets) })
  const send = () => { setSaved(false); save.mutate(body(), { onSuccess: () => { setSaved(true) } }) }
  const goingLive = enabled && !dryRun && !(data.enabled && !data.dry_run)
  return (
    <>
    <form onSubmit={(e) => { e.preventDefault(); if (goingLive) setConfirming(true); else send() }}>
      <label className="check">
        <input type="checkbox" checked={enabled} disabled={!admin} onChange={(e) => { setEnabled(e.target.checked) }} />
        Response actions switched on
      </label>
      <label className="check">
        <input type="checkbox" checked={dryRun} disabled={!admin || !enabled} onChange={(e) => { setDryRun(e.target.checked) }} />
        Dry run: approved actions are checked and logged, servers are not changed
      </label>
      <div className="grid-2">
        <label className="field">
          <span>Protected networks (never blocked)</span>
          <textarea rows={3} value={protectedNets} placeholder="e.g. 198.51.100.0/24" disabled={!admin} onChange={(e) => { setProtectedNets(e.target.value) }} />
        </label>
        <label className="field">
          <span>SOC networks (where Bastion connects from)</span>
          <textarea rows={3} value={socNets} placeholder="e.g. 192.0.2.10/32" disabled={!admin} onChange={(e) => { setSocNets(e.target.value) }} />
        </label>
      </div>
      {save.isError && <ErrorBox error={save.error} />}
      {admin && <SaveRow busy={save.isPending} saved={saved} />}
    </form>
      {confirming && (
        <ConfirmDialog
          title="Let approved actions change servers?"
          confirmLabel="Switch on"
          danger
          typeToConfirm="change servers"
          busy={save.isPending}
          onCancel={() => { setConfirming(false) }}
          onConfirm={() => { setConfirming(false); send() }}
        >
          <p>
            With dry run off, an approved action runs on the server over SSH. Every action still
            needs an admin&apos;s approval, and every run is audited.
          </p>
        </ConfirmDialog>
      )}
    </>
  )
}

// --- labeled data ------------------------------------------------------------------------------
function ExportPanel() {
  const [state, setState] = useState<{ busy: boolean; error: unknown; done: string | null }>({ busy: false, error: null, done: null })
  const run = async () => {
    setState({ busy: true, error: null, done: null })
    try {
      const body = await api<{ scenarios: unknown[]; skipped: unknown[] }>('/eval/export')
      const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '')
      downloadText(`bastion-labels-${stamp}.json`, JSON.stringify(body, null, 1), 'application/json')
      setState({ busy: false, error: null,
                 done: `${String(body.scenarios.length)} incident(s) exported, ${String(body.skipped.length)} skipped.` })
    } catch (error) {
      setState({ busy: false, error, done: null })
    }
  }
  return (
    <Panel id="export-title" title="Labeled incidents">
      <p>
        Incidents with a true/false-positive verdict, as scenarios in the <code>/eval</code> format.
        Addresses, account and server names are replaced; check the file before sharing it.
      </p>
      <div className="form-actions">
        <button type="button" className="btn" disabled={state.busy} onClick={() => void run()}>Download labeled incidents</button>
        {state.done && <span className="ok-text" role="status">{state.done}</span>}
      </div>
      {state.error !== null && <ErrorBox error={state.error} />}
    </Panel>
  )
}

// --- page --------------------------------------------------------------------------------------
export function Settings() {
  const { t } = useI18n()
  const { session } = useSession()
  const admin = session?.user.role === 'admin'
  const protectedQ = useProtected()
  const retention = useRetention()
  const notifications = useNotifications()
  const response = useResponseSettings()
  const install = useInstallInfo()

  return (
    <section aria-labelledby="settings-title">
      <div className="page-head">
        <div>
          <h1 id="settings-title">{t('settings.title')}</h1>
          <p className="page-sub">{t('settings.sub')}</p>
        </div>
        {!admin && <Badge kind="status" value="read_only" />}
      </div>
      {!admin && <p className="banner" role="note">You have read access. An admin changes settings.</p>}
      <div className="settings-grid">
        <div className="col">
          <RulesPanel admin={admin} />
        </div>
        <div className="col">
          <Panel id="response-title" title="Response">
            {response.data ? <ResponseForm data={response.data} admin={admin} /> : <Loading what="response settings" />}
            {install.data && <InstallSteps info={install.data} admin={admin} />}
          </Panel>
          <Panel id="protected-title" title="Protected accounts">
            {protectedQ.data ? <ProtectedForm data={protectedQ.data} admin={admin} /> : <Loading what="accounts" />}
          </Panel>
          <Panel id="notify-title" title="Notifications">
            {notifications.data ? <NotificationsForm data={notifications.data} admin={admin} /> : <Loading what="notifications" />}
          </Panel>
          <Panel id="retention-title" title="Retention">
            {retention.data ? <RetentionForm data={retention.data} admin={admin} /> : <Loading what="retention" />}
          </Panel>
          {admin && <ExportPanel />}
        </div>
      </div>
    </section>
  )
}
