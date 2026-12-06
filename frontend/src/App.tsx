import '@xyflow/react/dist/style.css'
import { FlowGraph } from './components/FlowGraph'
import { GlyphIcon, Logo } from './components/icons'
import { ApprovalPanel, EventLog, PhaseLane, RunControls, StatStrip } from './components/Panels'
import { ReportSheet, ReportsCard } from './components/Reports'
import { type SocketFactory, useEventStream } from './flow/useEventStream'
import './App.css'

const DEFAULT_URL = import.meta.env.VITE_BLUEFLOW_WS ?? 'ws://127.0.0.1:8765'

interface AppProps {
  url?: string
  socketFactory?: SocketFactory
}

/** Container: owns the live connection and hands plain data to the presentational parts. */
function App({ url = DEFAULT_URL, socketFactory }: AppProps) {
  const { state, status, lastError, send, reports, report, requestReports, openReport, closeReport } = useEventStream(
    url,
    socketFactory,
  )

  return (
    <div className="app">
      <div className="frame">
        <header className="topbar">
          <div className="brand">
            <Logo />
            <h1>BlueFlow</h1>
          </div>
          <RunControls
            status={status}
            run={state.run}
            lastError={lastError}
            onRun={(since, model) => send({ type: 'run', since_minutes: since, model })}
          />
        </header>

        <div className="titlebar">
          <p className="titlebar__title">Response Center</p>
          <p className="titlebar__subtitle">Wazuh alerts to contained, evidenced incidents, with a human on every high-impact step.</p>
        </div>

        <StatStrip run={state.run} tools={state.tools} approvals={state.approvals.length} />

        <div className="grid">
          <main className="card card--dark topology">
            <header className="card__header">
              <h2>
                <span className="card__icon" aria-hidden="true">
                  <GlyphIcon name="orchestrator" size={16} />
                </span>
                Agent topology
              </h2>
              <span className="legend">
                <span className="legend__item legend__item--live">Active</span>
                <span className="legend__item legend__item--fail">Failed</span>
              </span>
            </header>
            <div className="topology__canvas">
              <FlowGraph state={state} />
            </div>
          </main>
          <PhaseLane active={state.activePhase} run={state.run} />
          <EventLog events={state.log} />
          <ApprovalPanel
            approvals={state.approvals}
            onAnswer={(requestId, approved) => send({ type: 'approval', request_id: requestId, approved })}
          />
          <ReportsCard reports={reports} onOpen={openReport} onRefresh={requestReports} />
        </div>
      </div>
      <ReportSheet view={report} onClose={closeReport} />
    </div>
  )
}

export default App
