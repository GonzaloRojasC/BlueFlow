import type { DashboardData, DashboardHost, DashboardLink, ReportEntry } from '../flow/events'
import type { RunState } from '../flow/state'
import type { DashboardView } from '../flow/useEventStream'
import { GlyphIcon } from './icons'
import { ReportsCard } from './Reports'
import { Sheet } from './Sheet'

/** Windows of alerts the server accepts (it takes 1 to 1440 minutes). */
const WINDOWS = [
  { minutes: 15, label: 'Last 15 min' },
  { minutes: 60, label: 'Last hour' },
  { minutes: 240, label: 'Last 4 hours' },
  { minutes: 1440, label: 'Last 24 hours' },
]

const MAX_EXTERNAL = 4

// --- helpers -----------------------------------------------------------------------------

function timeLeft(expiresAt: string, from: string): string {
  const minutes = Math.ceil((new Date(expiresAt).getTime() - new Date(from).getTime()) / 60000)
  if (Number.isNaN(minutes)) return 'expiry unknown'
  if (minutes <= 0) return 'expired'
  if (minutes < 60) return `expires in ${minutes} min`
  return `expires in ${Math.floor(minutes / 60)} h ${minutes % 60} min`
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

// --- network diagram ----------------------------------------------------------------------

interface Spot {
  x: number
  y: number
  label: string
  detail: string
  role: string
}

const LAB_SPOTS: Record<string, { x: number; y: number }> = {
  attacker: { x: 100, y: 150 },
  victim: { x: 540, y: 150 },
  gateway: { x: 320, y: 60 },
  'wazuh-manager': { x: 320, y: 245 },
}
const EXTERNAL_SPOTS = [
  { x: 100, y: 35 },
  { x: 100, y: 265 },
  { x: 540, y: 35 },
  { x: 540, y: 265 },
]

/** Node for each lab host, plus the outside addresses that appear in the traffic (a few). */
function layout(hosts: DashboardHost[], links: DashboardLink[]): { spots: Map<string, Spot>; hidden: number } {
  const spots = new Map<string, Spot>()
  const byKey = new Map<string, string>()
  for (const host of hosts) {
    const at = LAB_SPOTS[host.name] ?? { x: 320, y: 150 }
    spots.set(host.name, { ...at, label: host.name, detail: host.ip ?? '', role: host.role })
    byKey.set(host.name, host.name)
    if (host.ip) byKey.set(host.ip, host.name)
  }
  let external = 0
  const skipped = new Set<string>()
  for (const link of links) {
    for (const end of [link.source, link.target]) {
      if (byKey.has(end)) continue
      if (external >= MAX_EXTERNAL) {
        skipped.add(end)
        continue
      }
      const at = EXTERNAL_SPOTS[external]
      external += 1
      spots.set(end, { ...at, label: 'outside', detail: end, role: 'external' })
      byKey.set(end, end)
    }
  }
  // Resolve every address (or name) to its node key.
  const resolved = new Map<string, Spot>()
  for (const [key, node] of byKey) {
    const spot = spots.get(node)
    if (spot) resolved.set(key, spot)
  }
  return { spots: resolved, hidden: skipped.size }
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

function pairLabel(pair: Pair): string {
  const ranked = [...pair.ports.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
  const shown = ranked.slice(0, 2).map(([port]) => port)
  const more = ranked.length - shown.length
  return `${shown.length ? shown.join(' · ') : 'flow'}${more > 0 ? ` +${more}` : ''} ×${pair.count}`
}

export function NetworkDiagram({ hosts, links }: { hosts: DashboardHost[]; links: DashboardLink[] }) {
  const { spots, hidden } = layout(hosts, links)
  const nodes = [...new Set(spots.values())]
  const pairs = pairsOf(links, spots)
  const peak = Math.max(1, ...pairs.map((p) => p.count))
  return (
    <svg className="netmap" viewBox="0 0 640 300" role="img" aria-label={`Lab network diagram with ${pairs.length} observed flow(s)`}>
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
              {pairLabel(pair)}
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
      {hidden > 0 && (
        <text x={620} y={292} textAnchor="end" className="netmap__ip">
          +{hidden} more outside address(es)
        </text>
      )}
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

function NetworkPanel({ data }: { data: DashboardData }) {
  return (
    <Panel title="Lab network" icon="orchestrator">
      <NetworkDiagram hosts={data.hosts} links={data.links} />
      <ul className="hostlist">
        {data.hosts.map((host) => (
          <li key={host.name}>
            <strong>{host.name}</strong>
            <span className="hostlist__ip">{host.ip ?? 'no fixed IP'}</span>
            <span className="hostlist__meta">
              {host.alerts} alert(s) · {host.as_source} as source · {host.vulnerabilities} vulnerabilities
            </span>
          </li>
        ))}
      </ul>
      {data.links.length === 0 ? (
        <p className="card__empty">No traffic between hosts in this window.</p>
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

function AlertsPanel({ data }: { data: DashboardData }) {
  const { alerts } = data
  const levels = [
    ['Low', alerts.by_level.low, 'low'],
    ['Medium', alerts.by_level.medium, 'medium'],
    ['High', alerts.by_level.high, 'high'],
  ] as const
  return (
    <Panel title="Alerts" icon="pulse">
      {alerts.truncated && <p className="model-note">Showing the newest 500 alerts of this window.</p>}
      <div className="bars">
        {levels.map(([label, count, tone]) => (
          <Bar key={label} label={label} count={count} total={alerts.total} tone={tone} />
        ))}
      </div>
      <div className="dash__cols">
        <div>
          <h3>Top rules</h3>
          {alerts.by_rule.length === 0 ? (
            <p className="card__empty">No alerts.</p>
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
          <h3>Top sources</h3>
          <ul className="ranking">
            {alerts.by_source.map((source) => (
              <li key={source.src_ip}>
                <span className="ranking__text">{source.src_ip}</span>
                <span className="ranking__count">{source.count}</span>
              </li>
            ))}
          </ul>
          <h3>Agents</h3>
          <ul className="ranking">
            {alerts.by_agent.map((agent) => (
              <li key={agent.agent}>
                <span className="ranking__text">{agent.agent}</span>
                <span className="ranking__count">{agent.count}</span>
              </li>
            ))}
          </ul>
          <h3>Ports and services</h3>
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

function VulnerabilitiesPanel({ data }: { data: DashboardData }) {
  const { vulnerabilities: v } = data
  return (
    <Panel title="Vulnerabilities" icon="tool">
      <div className="chips">
        {(['critical', 'high', 'medium', 'low'] as const).map((level) => (
          <span key={level} className={`chip chip--sev-${level}`}>
            {level} {v.by_severity[level]}
          </span>
        ))}
      </div>
      {v.enrichment === 'unavailable' && <p className="model-note">EPSS/KEV unavailable right now: showing CVSS only.</p>}
      {v.top.length === 0 ? (
        <p className="card__empty">No vulnerabilities reported.</p>
      ) : (
        <div className="table-wrap">
          <table className="dash__table">
            <thead>
              <tr>
                <th>CVE</th>
                <th>Severity</th>
                <th>CVSS</th>
                <th>EPSS</th>
                <th>KEV</th>
                <th>Host</th>
                <th>Package</th>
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

function ContainmentsPanel({ data }: { data: DashboardData }) {
  return (
    <Panel title="Containments in force" icon="incident">
      {data.containments.length === 0 ? (
        <p className="card__empty">None in force.</p>
      ) : (
        <ul className="ranking">
          {data.containments.map((c) => (
            <li key={c.id}>
              <strong className="ranking__text">
                {c.action} {c.target}
              </strong>
              <span className="ranking__meta">
                {timeLeft(c.expires_at, data.generated_at)} ({clock(c.expires_at)})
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

/** Second window over the app: the lab, what the sources report and what is in force. Read-only. */
export function DashboardWindow({ open, view, run, reports, onClose, onRefresh, onOpenReport, onRefreshReports }: DashboardWindowProps) {
  const since = view?.since ?? 60
  const data = view?.data ?? null
  return (
    <Sheet open={open} onClose={onClose} label="Dashboard" variant="window" className="dash">
      <header className="dash__bar">
        <div>
          <h2 className="dash__title">Operations dashboard</h2>
          <p className="dash__sub">{data ? `Updated ${clock(data.generated_at)}` : 'Lab, alerts, vulnerabilities and containments'}</p>
        </div>
        <div className="dash__tools">
          <select className="model-select" aria-label="Window of alerts" value={since} onChange={(e) => onRefresh(Number(e.target.value))}>
            {WINDOWS.map((w) => (
              <option key={w.minutes} value={w.minutes}>
                {w.label}
              </option>
            ))}
          </select>
          <button type="button" className="btn-ghost" aria-label="Refresh dashboard" disabled={view?.loading === true} onClick={() => onRefresh(since)}>
            {view?.loading ? 'Loading…' : 'Refresh'}
          </button>
          <button type="button" className="icon-button" aria-label="Close dashboard" onClick={onClose}>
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
          <p className="card__empty">{view?.error ? 'No snapshot yet.' : 'Loading dashboard…'}</p>
        ) : (
          <>
            {Object.entries(data.errors).map(([source, note]) => (
              <p key={source} className="model-note" role="note">
                {source}: {note}
              </p>
            ))}
            <div className="kpis">
              <Kpi id="alerts" label="Alerts" value={String(data.alerts.total)} />
              <Kpi id="high" label="High level" value={String(data.alerts.by_level.high)} tone={data.alerts.by_level.high ? 'alert' : undefined} />
              <Kpi id="vulnerabilities" label="Vulnerabilities" value={String(data.vulnerabilities.total)} />
              <Kpi id="kev" label="Known exploited" value={String(data.vulnerabilities.kev_count)} tone={data.vulnerabilities.kev_count ? 'alert' : undefined} />
              <Kpi id="containments" label="Containments" value={String(data.containments.length)} />
              <Kpi id="cost" label="Last run cost" value={`$${(run?.costUsd ?? 0).toFixed(3)}`} />
            </div>
            <div className="dash__grid">
              <NetworkPanel data={data} />
              <AlertsPanel data={data} />
              <VulnerabilitiesPanel data={data} />
              <ContainmentsPanel data={data} />
            </div>
          </>
        )}
        <ReportsCard reports={reports} onOpen={onOpenReport} onRefresh={onRefreshReports} />
      </div>
    </Sheet>
  )
}
