// A small stateful fake of the Bastion API for UI smoke tests. It enforces the
// parts of the contract the UI depends on: the session cookie, the CSRF header on
// writes, the confirmation flag on risky actions and the proposal state machine.

import type { Page, Route } from '@playwright/test'

export const CSRF = 'csrf-token-that-must-never-be-shown'
export const SESSION = 'session-token-that-must-never-be-shown'
export const INCIDENT_ID = '11111111-1111-4111-8111-111111111111'
const SERVER_ID = '22222222-2222-4222-8222-222222222222'
const NOW = '2026-11-30T10:00:00Z'

type Json = Record<string, unknown>

interface FakeProposal extends Json {
  id: string
  action: string
  status: string
  needs_confirmation: boolean
  undoable: boolean
  run_id: string | null
  undo_run_id: string | null
}

function proposal(id: string, action: string, title: string, params: Json, risk: string,
                  extra: Partial<FakeProposal> = {}): FakeProposal {
  return {
    id, incident_id: INCIDENT_ID, server_id: SERVER_ID, action, params, playbook: 'account_takeover',
    reason: 'R02: login after repeated failures', source: 'rules', status: 'proposed', decision: null,
    needs_confirmation: risk === 'high', needs_second: false, expires_at: '2026-12-01T10:00:00Z',
    first_approver_id: null, approver_id: null, approved_at: null, rejected_by_id: null, note: null,
    run_id: null, undo_run_id: null, created_at: NOW, title, risk, irreversible: false,
    undoable: true, ...extra,
  }
}

export class MockApi {
  loggedIn = false
  writes: { path: string; body: Json }[] = []
  proposals: FakeProposal[] = [
    proposal('p-block', 'block_ip', 'Block an address', { ip: '203.0.113.66' }, 'low'),
    proposal('p-lock', 'lock_user', 'Lock an account', { user: 'deploy' }, 'medium'),
    proposal('p-kill', 'kill_sessions', 'End all sessions of an account', { user: 'deploy' }, 'high', {
      irreversible: true, undoable: false,
    }),
  ]
  runs = new Map<string, Json[]>()
  role: 'admin' | 'viewer' = 'admin'
  // --- WP-23 state ---
  feedback: Json | null = null
  audit: Json[] = [
    { seq: 1, timestamp: NOW, actor_type: 'system', actor_id: 'cli', event_type: 'tenant.created', target: 'tenant:t1', payload: { name: 'Lab' } },
  ]
  rules: Json[] = [
    { id: 'R01', name: 'SSH brute force', description: 'Many failed SSH logins from one address.', mitre: ['T1110'],
      default_severity: 'medium', enabled: true, severity: 'medium', severity_overridden: false,
      config: { attempts: 20, window_minutes: 10 }, defaults: { attempts: 20, window_minutes: 10 },
      fields: { attempts: { type: 'integer', minimum: 2, title: 'Attempts' }, window_minutes: { type: 'integer', minimum: 1, title: 'Window Minutes' } },
      customized: false },
    { id: 'R02', name: 'Login after failures', description: 'A successful login right after failures.', mitre: ['T1110'],
      default_severity: 'high', enabled: true, severity: 'high', severity_overridden: false, config: {}, defaults: {},
      fields: {}, customized: false },
  ]
  protectedAccounts: string[] = []
  retentionDays = 90
  notifications: Json = { recipients: [], min_severity: 'high', mode: 'immediate', max_per_hour: 10 }
  response: Json = { enabled: true, dry_run: false, protected_networks: [], soc_networks: ['192.0.2.10/32'],
                     rate_limits: { per_hour: 10, per_server_per_hour: 5, isolate_per_hour: 1 },
                     proposal_ttl_minutes: 1440, execute_within_minutes: 60, second_approval: false }
  servers: Json[] = [{
    id: SERVER_ID, name: 'web1', status: 'active', hostname: 'web1', os: 'Debian 12', last_seen_at: NOW,
    cert_not_after: '2027-11-30T10:00:00Z', role: 'web', criticality: 'high', ssh_host: '198.51.100.10',
    ssh_host_key_pinned: true, silence_threshold_s: 900, ssh_port: 22, ssh_host_key: 'SHA256:abc', maintenance_windows: [],
    admin_networks: [], messages_15m: 412, unparsed_pct: 0.5, enrolled_at: NOW, revoked_at: null,
  }]

  private log(event: string, target: string, payload: Json): void {
    this.audit.unshift({ seq: this.audit.length + 1, timestamp: NOW, actor_type: 'user', actor_id: 'u1',
                         event_type: event, target, payload })
  }

  async install(page: Page): Promise<void> {
    await page.route('**/api/**', (route) => this.handle(route))
  }

  private user(): Json {
    return { id: 'u1', email: `${this.role}@lab.example`, display_name: null, role: this.role,
             tenant_id: 't1', totp_enabled: true, last_login_at: NOW }
  }

  private incident(): Json {
    return {
      id: INCIDENT_ID, title: 'Account takeover: deploy', severity: 'critical', base_severity: 'high',
      status: 'new', stages: ['credential_access', 'initial_access'], first_seen: NOW, last_seen: NOW,
      alert_count: 2, entities: { users: ['deploy'], src_ips: ['203.0.113.66'], servers: ['web1'] },
      triage: { source: 'rules', triager: 'rules/1', severity: 'critical',
                summary: 'deploy logged in from 203.0.113.66 after 14 failed attempts. <b>not bold</b>',
                details: ['Address is a Tor exit node'], next_steps: ['Check the account'] },
      feedback: this.feedback,
    }
  }

  private async handle(route: Route): Promise<void> {
    const req = route.request()
    const url = new URL(req.url())
    const path = url.pathname.replace(/^\/api/, '')
    const method = req.method()
    const json = (status: number, body: unknown) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })
    const fail = (status: number, code: string, message: string) =>
      json(status, { error: { code, message } })

    if (path === '/auth/login' && method === 'POST') {
      const body = req.postDataJSON() as Json
      if (body.password !== 'correct horse battery' || body.totp !== '123456') {
        return fail(401, 'login_failed', 'login failed: check tenant, e-mail, password and code, or try again later')
      }
      this.loggedIn = true
      return route.fulfill({
        status: 200, contentType: 'application/json',
        headers: { 'set-cookie': `bastion_session=${SESSION}; HttpOnly; SameSite=Strict; Path=/` },
        body: JSON.stringify({ user: this.user(), csrf_token: CSRF, expires_at: NOW, idle_minutes: 30 }),
      })
    }
    if (!this.loggedIn) return fail(401, 'unauthenticated', 'please log in')
    if (method !== 'GET' && req.headers()['x-csrf-token'] !== CSRF) {
      return fail(403, 'csrf', 'missing or wrong CSRF token')
    }

    if (path === '/auth/me') return json(200, { user: this.user(), csrf_token: CSRF, expires_at: NOW, idle_minutes: 30 })
    if (path === '/auth/logout') {
      this.loggedIn = false
      return json(200, { ok: true })
    }
    if (path === '/tenant') {
      return json(200, { id: 't1', name: 'Lab', slug: 'lab', response_enabled: true, dry_run: false,
        servers: [{ id: SERVER_ID, name: 'web1', status: 'active', hostname: 'web1', os: 'Debian 12',
          last_seen_at: NOW, cert_not_after: null, role: 'web', criticality: 'high', ssh_host: '198.51.100.10',
          ssh_host_key_pinned: true }] })
    }
    if (path === '/incidents') {
      const sev = url.searchParams.getAll('severity')
      const items = sev.length && !sev.includes('critical') ? [] : [this.incident()]
      return json(200, { items, total: items.length, limit: 25, offset: 0 })
    }
    if (path === `/incidents/${INCIDENT_ID}`) {
      return json(200, {
        incident: this.incident(),
        alerts: [{ id: 1, rule_id: 'R02', severity: 'high', status: 'open', title: 'Login after failures',
          server_id: SERVER_ID, first_seen: NOW, last_seen: NOW, event_count: 15,
          entities: {}, enrichment: {}, incident_id: INCIDENT_ID }],
        proposals: this.proposals,
      })
    }
    if (path === `/incidents/${INCIDENT_ID}/evidence`) {
      return json(200, {
        incident: { id: INCIDENT_ID }, alerts: [], truncated: false, notice: 'untrusted log content',
        events: [{ id: 9, alert_id: 1, time: NOW, server: 'web1', type: 'ssh_login', outcome: 'success',
          actor_user: 'deploy', src_ip: '203.0.113.66', src_country: 'NL', target: null,
          command: '<script>alert(1)</script>' }],
        enrichment: { ips: { '203.0.113.66': { country: 'NL', asn: 64500, lists: ['tor_exit'] } },
                      flags: ['tor_exit'] },
      })
    }
    // --- WP-23 ---------------------------------------------------------------------------------
    const wp23 = /^\/(settings|servers|audit|eval|incidents\/[^/]+\/feedback)/.test(path)
    const isWrite = wp23 && method !== 'GET'
    const data = isWrite ? ((req.postDataJSON() ?? {}) as Json) : {}
    if (isWrite && path !== '/audit/verify' && !/\/servers\/[^/]+\/test$/.test(path)) {
      if (this.role !== 'admin') return fail(403, 'forbidden', 'admins only')
      this.writes.push({ path, body: data })
    }
    if (path === `/incidents/${INCIDENT_ID}/feedback`) {
      this.feedback = { ...data, by: 'u1', at: NOW }
      this.log('incident.feedback', `incident:${INCIDENT_ID}`, data)
      return json(200, { ...this.incident(), feedback: this.feedback })
    }
    if (path === '/settings/rules') return json(200, this.rules)
    const rule = /^\/settings\/rules\/(R\d\d)$/.exec(path)
    if (rule && method === 'PUT') {
      const r = this.rules.find((x) => x.id === rule[1])
      if (!r) return fail(404, 'not_found', 'not found')
      const o = data.override as Json
      const config = { ...(r.defaults as Json) }
      for (const k of Object.keys(config)) if (k in o) config[k] = o[k]
      Object.assign(r, { enabled: o.enabled !== false, severity: o.severity ?? r.default_severity, config,
                         customized: Object.keys(o).length > 0 })
      this.log('settings.changed', 'tenant:t1', { key: `rules.${rule[1]}`, new: o })
      return json(200, r)
    }
    if (path === '/settings/protected-accounts') {
      if (method === 'PUT') {
        this.protectedAccounts = (data.accounts as string[]).filter((a) => !['root', 'bastion'].includes(a))
        this.log('settings.changed', 'tenant:t1', { key: 'protected_accounts', new: this.protectedAccounts })
      }
      return json(200, { always: ['root', 'bastion'], accounts: this.protectedAccounts })
    }
    if (path === '/settings/retention') {
      if (method === 'PUT') {
        const days = data.days as number
        if (days < 1 || days > 3650) return fail(400, 'bad_request', 'retention must be between 1 and 3650 days')
        this.log('settings.changed', 'tenant:t1', { key: 'retention_days', old: this.retentionDays, new: days })
        this.retentionDays = days
      }
      return json(200, { days: this.retentionDays, default: 90, min: 1, max: 3650 })
    }
    if (path === '/settings/notifications') {
      if (method === 'PUT') {
        this.notifications = { ...this.notifications, ...data }
        this.log('settings.changed', 'tenant:t1', { key: 'notifications', new: this.notifications })
      }
      return json(200, this.notifications)
    }
    if (path === '/settings/response') {
      if (method === 'PUT') {
        this.response = { ...this.response, ...data }
        this.log('settings.changed', 'tenant:t1', { key: 'response', new: this.response })
      }
      return json(200, this.response)
    }
    if (path === '/settings/response/install' || path === '/settings/response/executor-key') {
      return json(200, {
        executor_key: { public_key: 'ssh-ed25519 AAAATEST bastion-executor', fingerprint: 'SHA256:exec', created_at: NOW },
        command: 'sudo sh install-response.sh --public-key "ssh-ed25519 AAAATEST bastion-executor" --allow 192.0.2.10/32',
        files: ['server-kit/bastion-action', 'server-kit/install-response.sh'], soc_networks_set: true,
      })
    }
    if (path === '/servers') {
      if (method === 'POST') {
        const s = { ...this.servers[0], id: `s-${String(data.name)}`, name: data.name, status: 'pending', hostname: null,
                    os: null, last_seen_at: null, cert_not_after: null, messages_15m: 0, unparsed_pct: 0, enrolled_at: null }
        this.servers.push(s)
        this.log('server.created', `server:${s.id}`, { name: data.name })
        return json(201, s)
      }
      return json(200, this.servers)
    }
    const srv = /^\/servers\/([^/]+)\/(enroll|test|revoke)$/.exec(path)
    if (srv) {
      const s = this.servers.find((x) => x.id === srv[1])
      if (!s) return fail(404, 'not_found', 'not found')
      if (srv[2] === 'enroll') {
        return json(200, { command: `f=$(mktemp) && curl -fsSo "$f" https://soc.example/enroll/install.sh && sudo sh "$f" --token tok-${String(s.name)}`,
                           expires_at: '2026-11-30T11:00:00Z', with_auditd: 'x --with-auditd' })
      }
      if (srv[2] === 'test') {
        return json(200, { result: 'ok', checked_at: NOW, checks: [
          { id: 'enrolled', result: 'ok', message: 'Enrolled with a client certificate.' },
          { id: 'logs', result: 'ok', message: 'Last line 12 s ago.' },
          { id: 'heartbeat', result: 'warn', message: 'No heartbeat in two days: re-run the install command to add it.' },
        ] })
      }
      s.status = 'revoked'
      this.log('server.revoked', `server:${String(s.id)}`, { reason: data.reason })
      return json(200, s)
    }
    if (path === '/audit') {
      if (this.role !== 'admin') return fail(403, 'forbidden', 'admins only')
      const prefix = url.searchParams.get('event') ?? ''
      const items = this.audit.filter((e) => String(e.event_type).startsWith(prefix))
      return json(200, { items, total: items.length, limit: 25, offset: 0 })
    }
    if (path === '/audit/verify') {
      this.log('audit.chain_verified', 'tenant:t1', { ok: true })
      return json(200, { ok: true, entries: this.audit.length, broken_at_seq: null, reason: null, checked_at: NOW })
    }
    if (path === '/eval/export') return json(200, { scenarios: [{ id: 'atk-001-pilot-11111111' }], skipped: [] })

    const m = /^\/proposals\/([^/]+)(?:\/(approve|reject|execute|undo))?$/.exec(path)
    const p = m ? this.proposals.find((x) => x.id === m[1]) : undefined
    if (!m || !p) return fail(404, 'not_found', 'not found')
    const result = () => json(200, { proposal: p, runs: this.runs.get(p.id) ?? [] })
    if (!m[2]) return result()
    if (this.role !== 'admin') return fail(403, 'forbidden', 'admins only')

    const body = (req.postDataJSON() ?? {}) as Json
    this.writes.push({ path, body })
    const run = (undo: boolean) => {
      const r = { id: `${p.id}-${undo ? 'undo' : 'run'}`, action: p.action, params: {}, status: 'done', dry_run: false,
                  attempts: 1, error: null, result: null, started_at: NOW, finished_at: NOW, undo_of: undo ? p.run_id : null }
      this.runs.set(p.id, [...(this.runs.get(p.id) ?? []), r])
      return r.id
    }
    switch (m[2]) {
      case 'approve':
        if (!['proposed', 'pending_second'].includes(p.status)) return fail(409, 'conflict', `cannot approve a ${p.status} proposal`)
        if (p.needs_confirmation && body.confirm !== true) return fail(409, 'conflict', 'this action needs explicit confirmation')
        p.status = 'approved'
        if (body.execute) { p.run_id = run(false); p.status = 'done' }
        return result()
      case 'reject':
        if (!['proposed', 'pending_second', 'approved'].includes(p.status)) return fail(409, 'conflict', 'cannot reject')
        p.status = 'rejected'
        p.note = typeof body.note === 'string' ? body.note : null
        return result()
      case 'execute':
        if (!['approved', 'failed'].includes(p.status)) return fail(409, 'conflict', 'not approved')
        p.run_id = run(false)
        p.status = 'done'
        return result()
      default:
        if (p.status !== 'done' || body.confirm !== true) return fail(409, 'conflict', 'cannot undo')
        p.undo_run_id = run(true)
        p.status = 'undone'
        return result()
    }
  }
}
