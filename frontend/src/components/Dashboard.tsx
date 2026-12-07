import type { DashboardData, DashboardHost, DashboardLink, ReportEntry } from '../flow/events'
import type { RunState } from '../flow/state'
import type { DashboardView } from '../flow/useEventStream'
import { useI18n } from '../i18n/useI18n'
import type { TranslationKey } from '../i18n/translations'
import { GlyphIcon } from './icons'
import { ReportsCard } from './Reports'
import { Sheet } from './Sheet'

type T = (key: TranslationKey, vars?: Record<string, string | number>) => string

/** Windows of alerts the server accepts (it takes 1 to 1440 minutes). */
const WINDOWS: { minutes: number; key: TranslationKey }[] = [
  { minutes: 15, key: 'dashboard.window15' },
  { minutes: 60, key: 'dashboard.window60' },
  { minutes: 240, key: 'dashboard.window240' },
  { minutes: 1440, key: 'dashboard.window1440' },
]

// --- helpers -----------------------------------------------------------------------------

function timeLeft(expiresAt: string, from: string, t: T): string {
  const minutes = Math.ceil((new Date(expiresAt).getTime() - new Date(from).getTime()) / 60000)
  if (Number.isNaN(minutes)) return t('containments.expiryUnknown')
  if (minutes <= 0) return t('containments.expired')
  if (minutes < 60) return t('containments.expiresInMin', { n: minutes })
  return t('containments.expiresInHourMin', { h: Math.floor(minutes / 60), m: minutes % 60 })
}

function clock(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function epssLabel(epss: number | null): string {
  if (epss === null) return '—'
  const percent = epss * 100
  return percent > 0 && percent < 1 ? '<1%' : `${Math.round(percent)}%`
}

const ROLE_KEYS: Record<string, TranslationKey> = { monitored: 'role.monitored', internal: 'role.internal', external: 'role.external' }
const roleLabel = (role: string, t: T): string => (ROLE_KEYS[role] ? t(ROLE_KEYS[role]) : role)

// --- network diagram ----------------------------------------------------------------------

interface Spot {
  x: number
  y: number
  label: string
  detail: string
  role: string
}

const CENTRE = { x: 320, y: 150 }
const RADIUS = { x: 235, y: 100 }

/** Puts the hosts on an ellipse (one host sits in the middle); nothing about the network is assumed. */
function layout(hosts: DashboardHost[]): Map<string, Spot> {
  const byKey = new Map<string, Spot>()
  hosts.forEach((host, i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / hosts.length
    const at = hosts.length === 1 ? CENTRE : { x: CENTRE.x + RADIUS.x * Math.cos(angle), y: CENTRE.y + RADIUS.y * Math.sin(angle) }
    const spot: Spot = { ...at, label: host.name, detail: host.ip && host.ip !== host.name ? host.ip : '', role: host.role }
    byKey.set(host.name, spot)
    if (host.ip && !byKey.has(host.ip)) byKey.set(host.ip, spot)
  })
  return byKey
}

interface Pair {
  from: Spot
  to: Spot
  count: number
  ports: Map<string, number>
}

const portLabel = (link: DashboardLink): string | null => (link.port ? `${link.port}${link.service ? ` ${link.service}` : ''}` : null)

/** One line per pair of hosts, labelled with its busiest ports, so a scan does not bury the picture. */
function pairsOf(links: DashboardLink[], spots: Map<string, Spot>): Pair[] {
  const pairs = new Map<string, Pair>()
  for (const link of links) {
    const from = spots.get(link.source)
    const to = spots.get(link.target)
    if (!from || !to || from === to) continue
    const key = `${from.x},${from.y}>${to.x},${to.y}`
    const pair = pairs.get(key) ?? { from, to, count: 0, ports: new Map<string, number>() }
    pair.count += link.count
    const port = portLabel(link)
    if (port) pair.ports.set(port, (pair.ports.get(port) ?? 0) + link.count)
    pairs.set(key, pair)
  }
  return [...pairs.values()]
}

function pairLabel(pair: Pair, flowWord: string): string {
  const ranked = [...pair.ports.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
  const shown = ranked.slice(0, 2).map(([port]) => port)
  const more = ranked.length - shown.length
  return `${shown.length ? shown.join(' · ') : flowWord}${more > 0 ? ` +${more}` : ''} ×${pair.count}`
}

export function NetworkDiagram({ hosts, links }: { hosts: DashboardHost[]; links: DashboardLink[] }) {
  const { t } = useI18n()
  const spots = layout(hosts)
  const nodes = [...new Set(spots.values())]
  const pairs = pairsOf(links, spots)
  const peak = Math.max(1, ...pairs.map((p) => p.count))
  return (
    <svg className="netmap" viewBox="0 0 640 300" role="img" aria-label={t('network.diagramAria', { n: nodes.length, m: pairs.length })}>
      <defs>
        <marker id="netmap-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0 0L10 5L0 10z" className="netmap__arrow" />
        </marker>
      </defs>
      {pairs.map((pair) => {
        const { from, to } = pair
        const dx = to.x - from.x
        const dy = to.y - from.y
        const length = Math.hypot(dx, dy) || 1
        // Bend each direction to its own side so a→b and b→a do not overlap.
        const nx = -dy / length
        const ny = dx / length
        const cx = (from.x + to.x) / 2 + nx * 28
        const cy = (from.y + to.y) / 2 + ny * 28
        return (
          <g key={`${from.x},${from.y}>${to.x},${to.y}`}>
            <path
              d={`M${from.x} ${from.y} Q${cx} ${cy} ${to.x} ${to.y}`}
              className="netmap__flow"
              strokeWidth={1.5 + (3.5 * pair.count) / peak}
              markerEnd="url(#netmap-arrow)"
            />
            <text x={(from.x + to.x) / 2 + nx * 40} y={(from.y + to.y) / 2 + ny * 40 + 4} className="netmap__flow-label" textAnchor="middle">
              {pairLabel(pair, t('network.flowWord'))}
            </text>
          </g>
        )
      })}
      {nodes.map((node) => (
        <g key={`${node.label}:${node.detail}`} className={`netmap__node netmap__node--${node.role}`}>
          <circle cx={node.x} cy={node.y} r={26} />
          <text x={node.x} y={node.y + 4} textAnchor="middle" className="netmap__role">
            {node.role.slice(0, 1).toUpperCase()}
          </text>
          <text x={node.x} y={node.y + 46} textAnchor="middle" className="netmap__name">
            {node.label}
          </text>
          {node.detail && (
            <text x={node.x} y={node.y + 60} textAnchor="middle" className="netmap__ip">
              {node.detail}
            </text>
          )}
        </g>
      ))}
    </svg>
  )
}

// --- sections ------------------------------------------------------------------------------

function Kpi({ id, label, value, tone }: { id: string; label: string; value: string; tone?: 'alert' | 'ok' }) {
  return (
    <div className={tone ? `kpi kpi--${tone}` : 'kpi'} data-testid={`kpi-${id}`}>
      <span className="kpi__label">{label}</span>
      <span className="kpi__value">{value}</span>
    </div>
  )
}

function Panel({ title, icon, children }: { title: string; icon: 'pulse' | 'tool' | 'incident' | 'orchestrator'; children: React.ReactNode }) {
  return (
    <section className="card dash__panel" aria-label={title}>
      <header className="card__header">
        <h2>
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name={icon} size={16} />
          </span>
          {title}
        </h2>
      </header>
      {children}
    </section>
  )
}

function NetworkPanel({ data, t }: { data: DashboardData; t: T }) {
  return (
    <Panel title={t('network.title')} icon="orchestrator">
      {data.hosts.length === 0 ? (
        <p className="card__empty">{t('network.empty')}</p>
      ) : (
        <>
          <NetworkDiagram hosts={data.hosts} links={data.links} />
          {data.hosts_hidden > 0 && <p className="model-note">{t('network.hidden', { n: data.hosts_hidden })}</p>}
          <ul className="hostlist">
            {data.hosts.map((host) => (
              <li key={host.name}>
                <strong>{host.name}</strong>
                <span className="hostlist__ip">{host.ip ?? t('network.noIp')}</span>
                <span className="hostlist__meta">
                  {t('network.hostMeta', { role: roleLabel(host.role, t), alerts: host.alerts, source: host.as_source, vuln: host.vulnerabilities })}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
      {data.links.length === 0 ? (
        <p className="card__empty">{t('network.noTraffic')}</p>
      ) : (
        <div className="traffic">
          {data.links.map((link) => (
            <div key={`${link.source}>${link.target}:${link.port}`} className="traffic__row">
              <span>
                {link.source} → {link.target}
              </span>
              <span>{link.port ? `${link.port}${link.service ? ` ${link.service}` : ''}` : '—'}</span>
              <span>×{link.count}</span>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}

function Bar({ label, count, total, tone }: { label: string; count: number; total: number; tone: string }) {
  return (
    <div className="bar">
      <span className="bar__label">{label}</span>
      <span className="bar__track">
        <span className={`bar__fill bar__fill--${tone}`} style={{ width: `${total ? Math.max(2, (100 * count) / total) : 0}%` }} />
      </span>
      <span className="bar__count">{count}</span>
    </div>
  )
}

function AlertsPanel({ data, t }: { data: DashboardData; t: T }) {
  const { alerts } = data
  const levels = [
    [t('alerts.low'), alerts.by_level.low, 'low'],
    [t('alerts.medium'), alerts.by_level.medium, 'medium'],
    [t('alerts.high'), alerts.by_level.high, 'high'],
  ] as const
  return (
    <Panel title={t('alerts.title')} icon="pulse">
      {alerts.truncated && <p className="model-note">{t('alerts.truncated')}</p>}
      <div className="bars">
        {levels.map(([label, count, tone]) => (
          <Bar key={label} label={label} count={count} total={alerts.total} tone={tone} />
        ))}
      </div>
      <div className="dash__cols">
        <div>
          <h3>{t('alerts.topRules')}</h3>
          {alerts.by_rule.length === 0 ? (
            <p className="card__empty">{t('alerts.noAlerts')}</p>
          ) : (
            <ul className="ranking">
              {alerts.by_rule.map((rule) => (
                <li key={rule.rule_id}>
                  <span className="ranking__text">{rule.description || rule.rule_id}</span>
                  <span className="ranking__meta">
                    rule {rule.rule_id} · level {rule.level}
                  </span>
                  <span className="ranking__count">{rule.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h3>{t('alerts.topSources')}</h3>
          <ul className="ranking">
            {alerts.by_source.map((source) => (
              <li key={source.src_ip}>
                <span className="ranking__text">{source.src_ip}</span>
                <span className="ranking__count">{source.count}</span>
              </li>
            ))}
          </ul>
          <h3>{t('alerts.agents')}</h3>
          <ul className="ranking">
            {alerts.by_agent.map((agent) => (
              <li key={agent.agent}>
                <span className="ranking__text">{agent.agent}</span>
                <span className="ranking__count">{agent.count}</span>
              </li>
            ))}
          </ul>
          <h3>{t('alerts.portsServices')}</h3>
          <ul className="ranking">
            {alerts.ports.map((port) => (
              <li key={port.port}>
                <span className="ranking__text">{port.service ? `${port.port} ${port.service}` : String(port.port)}</span>
                <span className="ranking__count">{port.count}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Panel>
  )
}

const SEVERITY_KEYS = { critical: 'vuln.critical', high: 'vuln.high', medium: 'vuln.medium', low: 'vuln.low' } as const

function VulnerabilitiesPanel({ data, t }: { data: DashboardData; t: T }) {
  const { vulnerabilities: v } = data
  return (
    <Panel title={t('vuln.title')} icon="tool">
      <div className="chips">
        {(['critical', 'high', 'medium', 'low'] as const).map((level) => (
          <span key={level} className={`chip chip--sev-${level}`}>
            {t(SEVERITY_KEYS[level])} {v.by_severity[level]}
          </span>
        ))}
      </div>
      {v.enrichment === 'unavailable' && <p className="model-note">{t('vuln.unavailable')}</p>}
      {v.top.length === 0 ? (
        <p className="card__empty">{t('vuln.none')}</p>
      ) : (
        <div className="table-wrap">
          <table className="dash__table">
            <thead>
              <tr>
                <th>{t('vuln.col.cve')}</th>
                <th>{t('vuln.col.severity')}</th>
                <th>{t('vuln.col.cvss')}</th>
                <th>{t('vuln.col.epss')}</th>
                <th>{t('vuln.col.kev')}</th>
                <th>{t('vuln.col.host')}</th>
                <th>{t('vuln.col.package')}</th>
              </tr>
            </thead>
            <tbody>
              {v.top.map((row) => (
                <tr key={`${row.cve}:${row.agent}:${row.package}`}>
                  <td>{row.cve}</td>
                  <td>{row.severity}</td>
                  <td>{row.cvss ?? '—'}</td>
                  <td>{epssLabel(row.epss)}</td>
                  <td>{row.in_kev ? <span className="chip chip--failed">KEV</span> : ''}</td>
                  <td>{row.agent}</td>
                  <td>{row.package}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}

function ContainmentsPanel({ data, t }: { data: DashboardData; t: T }) {
  return (
    <Panel title={t('containments.title')} icon="incident">
      {data.containments.length === 0 ? (
        <p className="card__empty">{t('containments.none')}</p>
      ) : (
        <ul className="ranking">
          {data.containments.map((c) => (
            <li key={c.id}>
              <strong className="ranking__text">
                {c.action} {c.target}
              </strong>
              <span className="ranking__meta">
                {timeLeft(c.expires_at, data.generated_at, t)} ({clock(c.expires_at)})
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

// --- window ----------------------------------------------------------------------------------

interface DashboardWindowProps {
  open: boolean
  view: DashboardView | null
  run: RunState | null
  reports: ReportEntry[] | null
  onClose: () => void
  onRefresh: (since: number) => void
  onOpenReport: (path: string) => void
  onRefreshReports: () => void
}

/** Second window over the app: the hosts the sources report, what the sources report and what is in force. Read-only. */
export function DashboardWindow({ open, view, run, reports, onClose, onRefresh, onOpenReport, onRefreshReports }: DashboardWindowProps) {
  const { t } = useI18n()
  const since = view?.since ?? 60
  const data = view?.data ?? null
  return (
    <Sheet open={open} onClose={onClose} label={t('topbar.dashboard')} variant="window" className="dash">
      <header className="dash__bar">
        <div>
          <h2 className="dash__title">{t('dashboard.title')}</h2>
          <p className="dash__sub">{data ? t('dashboard.subtitleUpdated', { time: clock(data.generated_at) }) : t('dashboard.subtitleDefault')}</p>
        </div>
        <div className="dash__tools">
          <select className="model-select" aria-label={t('dashboard.windowAria')} value={since} onChange={(e) => onRefresh(Number(e.target.value))}>
            {WINDOWS.map((w) => (
              <option key={w.minutes} value={w.minutes}>
                {t(w.key)}
              </option>
            ))}
          </select>
          <button type="button" className="btn-ghost" aria-label={t('dashboard.refreshAria')} disabled={view?.loading === true} onClick={() => onRefresh(since)}>
            {view?.loading ? t('dashboard.loading') : t('dashboard.refresh')}
          </button>
          <button type="button" className="icon-button" aria-label={t('dashboard.closeAria')} onClick={onClose}>
            <GlyphIcon name="close" size={16} />
          </button>
        </div>
      </header>
      <div className="dash__body">
        {view?.error && (
          <p className="run-error" role="alert">
            {view.error}
          </p>
        )}
        {data === null ? (
          <p className="card__empty">{view?.error ? t('dashboard.noSnapshot') : t('dashboard.loadingDashboard')}</p>
        ) : (
          <>
            {Object.entries(data.errors).map(([source, note]) => (
              <p key={source} className="model-note" role="note">
                {source}: {note}
              </p>
            ))}
            <div className="kpis">
              <Kpi id="alerts" label={t('dashboard.kpi.alerts')} value={String(data.alerts.total)} />
              <Kpi id="high" label={t('dashboard.kpi.high')} value={String(data.alerts.by_level.high)} tone={data.alerts.by_level.high ? 'alert' : undefined} />
              <Kpi id="vulnerabilities" label={t('dashboard.kpi.vulnerabilities')} value={String(data.vulnerabilities.total)} />
              <Kpi id="kev" label={t('dashboard.kpi.kev')} value={String(data.vulnerabilities.kev_count)} tone={data.vulnerabilities.kev_count ? 'alert' : undefined} />
              <Kpi id="containments" label={t('dashboard.kpi.containments')} value={String(data.containments.length)} />
              <Kpi id="cost" label={t('dashboard.kpi.cost')} value={`$${(run?.costUsd ?? 0).toFixed(3)}`} />
            </div>
            <div className="dash__grid">
              <NetworkPanel data={data} t={t} />
              <AlertsPanel data={data} t={t} />
              <VulnerabilitiesPanel data={data} t={t} />
              <ContainmentsPanel data={data} t={t} />
            </div>
          </>
        )}
        <ReportsCard reports={reports} onOpen={onOpenReport} onRefresh={onRefreshReports} />
      </div>
    </Sheet>
  )
}
