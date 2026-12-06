/**
 * Messages from `blueflow serve` (backend/src/blueflow/service.py).
 *
 * Event payloads carry attacker-influenced text (alert fields, tool results).
 * They are validated for shape here and must only ever be rendered as plain
 * text (React escapes it); never as HTML.
 */

export interface BlueFlowEvent {
  seq: number
  at: string
  kind: string
  run_id: string | null
  incident_id: string | null
  phase: string | null
  data: Record<string, unknown>
}

export type ReportKind = 'evidence' | 'notification' | 'lessons' | 'eval'
const REPORT_KINDS: readonly string[] = ['evidence', 'notification', 'lessons', 'eval']

/** One listed report; `path` is the virtual path the server accepts back (never a disk path). */
export interface ReportEntry {
  path: string
  kind: ReportKind
  size: number
  modified: string
  run?: string
  incident?: string
}

export interface ReportDoc {
  path: string
  kind: ReportKind
  size: number
  truncated: boolean
  /** File text: model-written or log-derived, so only ever rendered as safe markdown or plain text. */
  content: string
}

/** Read-only snapshot built by the server (backend/src/blueflow/dashboard.py). Strings may come from logs: text only. */
export interface DashboardHost {
  name: string
  ip: string | null
  role: string
  alerts: number
  as_source: number
  vulnerabilities: number
}

export interface DashboardLink {
  source: string
  target: string
  port: number | null
  service: string | null
  count: number
}

export interface DashboardVulnerability {
  cve: string
  severity: string
  cvss: number | null
  agent: string
  package: string
  epss: number | null
  in_kev: boolean
}

export interface DashboardContainment {
  id: string
  action: string
  target: string
  applied_at: string
  expires_at: string
  status: string
}

export interface DashboardData {
  generated_at: string
  since_minutes: number
  hosts: DashboardHost[]
  hosts_hidden: number
  links: DashboardLink[]
  alerts: {
    total: number
    truncated: boolean
    by_level: { low: number; medium: number; high: number }
    by_rule: { rule_id: string; description: string; level: number; count: number }[]
    by_source: { src_ip: string; count: number }[]
    by_agent: { agent: string; count: number }[]
    ports: { port: number; service: string | null; count: number }[]
  }
  vulnerabilities: {
    total: number
    by_severity: { critical: number; high: number; medium: number; low: number }
    top: DashboardVulnerability[]
    kev_count: number
    max_epss: number | null
    enrichment: 'ok' | 'unavailable'
  }
  containments: DashboardContainment[]
  errors: Record<string, string>
}

export type ServerMessage =
  | { type: 'snapshot'; events: BlueFlowEvent[] }
  | { type: 'event'; event: BlueFlowEvent }
  | { type: 'ack'; run?: string; request_id?: string }
  | { type: 'error'; error: string }
  | { type: 'reports'; items: ReportEntry[] }
  | { type: 'report'; doc: ReportDoc }
  | { type: 'report_error'; path: string; error: string }
  | { type: 'dashboard'; data: DashboardData }
  | { type: 'dashboard_error'; error: string }

export type ClientMessage =
  | { type: 'run'; since_minutes: number; model?: string }
  | { type: 'approval'; request_id: string; approved: boolean }
  | { type: 'reports' }
  | { type: 'report'; path: string }
  | { type: 'chat'; message: string; model?: string; approval_request_id?: string }
  | { type: 'dashboard'; since_minutes?: number }

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const optionalString = (value: unknown): value is string | null | undefined =>
  value === null || value === undefined || typeof value === 'string'

export function asEvent(value: unknown): BlueFlowEvent | null {
  if (!isRecord(value)) return null
  const { seq, at, kind, run_id, incident_id, phase, data } = value
  if (typeof seq !== 'number' || !Number.isInteger(seq) || typeof kind !== 'string' || !isRecord(data)) return null
  if (!optionalString(run_id) || !optionalString(incident_id) || !optionalString(phase)) return null
  return {
    seq,
    at: typeof at === 'string' ? at : '',
    kind,
    run_id: run_id ?? null,
    incident_id: incident_id ?? null,
    phase: phase ?? null,
    data,
  }
}

const isKind = (value: unknown): value is ReportKind => typeof value === 'string' && REPORT_KINDS.includes(value)

function asReportEntry(value: unknown): ReportEntry | null {
  if (!isRecord(value)) return null
  const { path, kind, size, modified, run, incident } = value
  if (typeof path !== 'string' || !isKind(kind) || typeof size !== 'number' || typeof modified !== 'string') return null
  const entry: ReportEntry = { path, kind, size, modified }
  if (typeof run === 'string') entry.run = run
  if (typeof incident === 'string') entry.incident = incident
  return entry
}

function asReportDoc(value: Record<string, unknown>): ReportDoc | null {
  const { path, kind, size, truncated, content } = value
  if (typeof path !== 'string' || !isKind(kind) || typeof size !== 'number') return null
  if (typeof truncated !== 'boolean' || typeof content !== 'string') return null
  return { path, kind, size, truncated, content }
}

const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isStr = (v: unknown): v is string => typeof v === 'string'
const numOrNull = (v: unknown): v is number | null => v === null || isNum(v)
const strOrNull = (v: unknown): v is string | null => v === null || isStr(v)

/** Keeps the well-formed rows of a list; a value that is not a list makes the whole snapshot invalid. */
function rows<T>(value: unknown, row: (item: Record<string, unknown>) => T | null): T[] | null {
  if (!Array.isArray(value)) return null
  return value.map((item) => (isRecord(item) ? row(item) : null)).filter((item): item is T => item !== null)
}

function counts<K extends string>(value: unknown, keys: readonly K[]): Record<K, number> | null {
  if (!isRecord(value)) return null
  const out = {} as Record<K, number>
  for (const key of keys) {
    const n = value[key]
    if (!isNum(n)) return null
    out[key] = n
  }
  return out
}

function asDashboard(value: unknown): DashboardData | null {
  if (!isRecord(value)) return null
  const { generated_at, since_minutes, alerts, vulnerabilities, errors } = value
  if (!isStr(generated_at) || !isNum(since_minutes) || !isNum(value.hosts_hidden) || !isRecord(alerts) || !isRecord(vulnerabilities) || !isRecord(errors)) return null

  const hosts = rows(value.hosts, (r) =>
    isStr(r.name) && strOrNull(r.ip) && isStr(r.role) && isNum(r.alerts) && isNum(r.as_source) && isNum(r.vulnerabilities)
      ? { name: r.name, ip: r.ip, role: r.role, alerts: r.alerts, as_source: r.as_source, vulnerabilities: r.vulnerabilities }
      : null,
  )
  const links = rows(value.links, (r) =>
    isStr(r.source) && isStr(r.target) && numOrNull(r.port) && strOrNull(r.service) && isNum(r.count)
      ? { source: r.source, target: r.target, port: r.port, service: r.service, count: r.count }
      : null,
  )
  const containments = rows(value.containments, (r) =>
    isStr(r.id) && isStr(r.action) && isStr(r.target) && isStr(r.applied_at) && isStr(r.expires_at) && isStr(r.status)
      ? { id: r.id, action: r.action, target: r.target, applied_at: r.applied_at, expires_at: r.expires_at, status: r.status }
      : null,
  )
  const byLevel = counts(alerts.by_level, ['low', 'medium', 'high'] as const)
  const byRule = rows(alerts.by_rule, (r) =>
    isStr(r.rule_id) && isStr(r.description) && isNum(r.level) && isNum(r.count)
      ? { rule_id: r.rule_id, description: r.description, level: r.level, count: r.count }
      : null,
  )
  const bySource = rows(alerts.by_source, (r) => (isStr(r.src_ip) && isNum(r.count) ? { src_ip: r.src_ip, count: r.count } : null))
  const byAgent = rows(alerts.by_agent, (r) => (isStr(r.agent) && isNum(r.count) ? { agent: r.agent, count: r.count } : null))
  const ports = rows(alerts.ports, (r) =>
    isNum(r.port) && strOrNull(r.service) && isNum(r.count) ? { port: r.port, service: r.service, count: r.count } : null,
  )
  const bySeverity = counts(vulnerabilities.by_severity, ['critical', 'high', 'medium', 'low'] as const)
  const top = rows(vulnerabilities.top, (r) =>
    isStr(r.cve) && isStr(r.severity) && numOrNull(r.cvss) && isStr(r.agent) && isStr(r.package) && numOrNull(r.epss) && typeof r.in_kev === 'boolean'
      ? { cve: r.cve, severity: r.severity, cvss: r.cvss, agent: r.agent, package: r.package, epss: r.epss, in_kev: r.in_kev }
      : null,
  )
  const enrichment = vulnerabilities.enrichment
  if (!hosts || !links || !containments || !byLevel || !byRule || !bySource || !byAgent || !ports || !bySeverity || !top) return null
  if (!isNum(alerts.total) || typeof alerts.truncated !== 'boolean') return null
  if (!isNum(vulnerabilities.total) || !isNum(vulnerabilities.kev_count) || !numOrNull(vulnerabilities.max_epss)) return null
  if (enrichment !== 'ok' && enrichment !== 'unavailable') return null
  const notes: Record<string, string> = {}
  for (const [key, note] of Object.entries(errors)) {
    if (!isStr(note)) return null
    notes[key] = note
  }
  return {
    generated_at,
    since_minutes,
    hosts,
    hosts_hidden: value.hosts_hidden,
    links,
    alerts: { total: alerts.total, truncated: alerts.truncated, by_level: byLevel, by_rule: byRule, by_source: bySource, by_agent: byAgent, ports },
    vulnerabilities: {
      total: vulnerabilities.total,
      by_severity: bySeverity,
      top,
      kev_count: vulnerabilities.kev_count,
      max_epss: vulnerabilities.max_epss,
      enrichment,
    },
    containments,
    errors: notes,
  }
}

export function parseServerMessage(raw: string): ServerMessage | null {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (!isRecord(value)) return null
  switch (value.type) {
    case 'snapshot': {
      if (!Array.isArray(value.events)) return null
      const events = value.events.map(asEvent).filter((e): e is BlueFlowEvent => e !== null)
      return { type: 'snapshot', events }
    }
    case 'event': {
      const event = asEvent(value.event)
      return event ? { type: 'event', event } : null
    }
    case 'ack': {
      const ack: ServerMessage = { type: 'ack' }
      if (typeof value.run === 'string') ack.run = value.run
      if (typeof value.request_id === 'string') ack.request_id = value.request_id
      return ack
    }
    case 'error':
      return typeof value.error === 'string' ? { type: 'error', error: value.error } : null
    case 'reports': {
      if (!Array.isArray(value.items)) return null
      return { type: 'reports', items: value.items.map(asReportEntry).filter((e): e is ReportEntry => e !== null) }
    }
    case 'report': {
      const doc = asReportDoc(value)
      return doc ? { type: 'report', doc } : null
    }
    case 'report_error':
      return typeof value.path === 'string' && typeof value.error === 'string'
        ? { type: 'report_error', path: value.path, error: value.error }
        : null
    case 'dashboard': {
      const data = asDashboard(value.data)
      return data ? { type: 'dashboard', data } : null
    }
    case 'dashboard_error':
      return typeof value.error === 'string' ? { type: 'dashboard_error', error: value.error } : null
    default:
      return null
  }
}
