import '@xyflow/react/dist/style.css'
import { FlowGraph } from './components/FlowGraph'
import { ApprovalPanel, EventLog, PhaseLane, RunControls } from './components/Panels'
import { type SocketFactory, useEventStream } from './flow/useEventStream'
import './App.css'

const DEFAULT_URL = import.meta.env.VITE_BLUEFLOW_WS ?? 'ws://127.0.0.1:8765'

interface AppProps {
  url?: string
  socketFactory?: SocketFactory
}

/** Container: owns the live connection and hands plain data to the presentational parts. */
function App({ url = DEFAULT_URL, socketFactory }: AppProps) {
  const { state, status, lastError, send } = useEventStream(url, socketFactory)

  return (
    <div className="app">
      <header className="app__header">
        <h1>BlueFlow</h1>
        <RunControls
          status={status}
          run={state.run}
          lastError={lastError}
          onRun={(since) => send({ type: 'run', since_minutes: since })}
        />
      </header>
      <PhaseLane active={state.activePhase} />
      <div className="app__body">
        <main className="app__graph">
          <FlowGraph state={state} />
        </main>
        <aside className="app__side">
          <ApprovalPanel
            approvals={state.approvals}
            onAnswer={(requestId, approved) => send({ type: 'approval', request_id: requestId, approved })}
          />
          <EventLog events={state.log} />
        </aside>
      </div>
    </div>
  )
}

export default App
