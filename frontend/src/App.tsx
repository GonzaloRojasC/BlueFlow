import '@xyflow/react/dist/style.css'
import { useState } from 'react'
import { ChatDock } from './components/ChatDock'
import { DashboardWindow } from './components/Dashboard'
import { ThinkingSheet } from './components/Thinking'
import { ThinkingContext } from './components/thinkingContext'
import { FlowGraph } from './components/FlowGraph'
import { GlyphIcon, Logo } from './components/icons'
import { ApprovalPanel, EventLog, PhaseLane, RunControls, StatStrip } from './components/Panels'
import { ReportSheet } from './components/Reports'
import { type SocketFactory, useEventStream } from './flow/useEventStream'
import { I18nProvider } from './i18n/I18nContext'
import { useI18n } from './i18n/useI18n'
import { LanguageToggle } from './i18n/LanguageToggle'
import { DEFAULT_MODEL, type ModelName } from './models'
import './App.css'

const DEFAULT_URL = import.meta.env.VITE_BLUEFLOW_WS ?? 'ws://127.0.0.1:8765'

interface AppProps {
  url?: string
  socketFactory?: SocketFactory
}

/** Container: owns the live connection and hands plain data to the presentational parts. */
function App({ url = DEFAULT_URL, socketFactory }: AppProps) {
  return (
    <I18nProvider>
      <AppBody url={url} socketFactory={socketFactory} />
    </I18nProvider>
  )
}

function AppBody({ url = DEFAULT_URL, socketFactory }: AppProps) {
  const { t } = useI18n()
  const {
    state,
    status,
    lastError,
    send,
    reports,
    report,
    requestReports,
    openReport,
    closeReport,
    dashboard,
    requestDashboard,
    closeDashboard,
  } = useEventStream(url, socketFactory)
  const [dashboardOpen, setDashboardOpen] = useState(false)
  const [chatOpen, setChatOpen] = useState(false)
  const [chatModel, setChatModel] = useState<ModelName>(DEFAULT_MODEL)
  const chatBusy = state.chat.pendingId !== null
  const [thinkingAgent, setThinkingAgent] = useState<string | null>(null)

  const askChat = (message: string, approvalRequestId?: string) =>
    send({
      type: 'chat',
      message,
      model: chatModel,
      ...(approvalRequestId ? { approval_request_id: approvalRequestId } : {}),
    })

  // The approval itself stays a button; this only opens the chat and asks it to explain the request.
  const explainApproval = (requestId: string) => {
    setChatOpen(true)
    if (!chatBusy) askChat(t('approval.explainPrompt'), requestId)
  }

  return (
    <div className="app">
      <div className="frame">
        <header className="topbar">
          <div className="topbar__left">
            <div className="brand">
              <Logo />
              <h1>BlueFlow</h1>
            </div>
            <button
              type="button"
              className="btn-ghost topbar__dashboard"
              onClick={() => {
                setDashboardOpen(true)
                requestDashboard(dashboard?.since)
              }}
            >
              <GlyphIcon name="dashboard" size={16} />
              {t('topbar.dashboard')}
            </button>
            <LanguageToggle />
          </div>
          <RunControls
            status={status}
            run={state.run}
            lastError={lastError}
            onRun={(since, model) => send({ type: 'run', since_minutes: since, model })}
          />
        </header>

        <div className="titlebar">
          <p className="titlebar__title">{t('app.titlebarTitle')}</p>
          <p className="titlebar__subtitle">{t('app.subtitle')}</p>
        </div>

        <StatStrip run={state.run} tools={state.tools} approvals={state.approvals.length} />

        <div className="grid">
          <main className="card card--dark topology">
            <header className="card__header">
              <h2>
                <span className="card__icon" aria-hidden="true">
                  <GlyphIcon name="orchestrator" size={16} />
                </span>
                {t('topology.title')}
              </h2>
              <span className="legend">
                <span className="legend__item legend__item--live">{t('topology.active')}</span>
                <span className="legend__item legend__item--fail">{t('topology.failed')}</span>
              </span>
            </header>
            <div className="topology__canvas">
              <ThinkingContext.Provider value={setThinkingAgent}>
                <FlowGraph state={state} />
              </ThinkingContext.Provider>
            </div>
          </main>
          <PhaseLane active={state.activePhase} run={state.run} />
          <EventLog events={state.log} />
          <ApprovalPanel
            approvals={state.approvals}
            onAnswer={(requestId, approved) => send({ type: 'approval', request_id: requestId, approved })}
            onExplain={explainApproval}
          />
        </div>
      </div>
      <DashboardWindow
        open={dashboardOpen}
        view={dashboard}
        run={state.run}
        reports={reports}
        onClose={() => {
          setDashboardOpen(false)
          closeDashboard()
        }}
        onRefresh={requestDashboard}
        onOpenReport={openReport}
        onRefreshReports={requestReports}
      />
      <ReportSheet view={report} onClose={closeReport} />
      <ThinkingSheet
        agent={thinkingAgent}
        items={thinkingAgent ? (state.activity[thinkingAgent] ?? []) : []}
        running={thinkingAgent !== null && state.agents[thinkingAgent]?.status === 'running'}
        onClose={() => setThinkingAgent(null)}
      />
      <ChatDock
        open={chatOpen}
        onToggle={() => setChatOpen((open) => !open)}
        onClose={() => setChatOpen(false)}
        messages={state.chat.messages}
        pending={chatBusy}
        model={chatModel}
        onModel={setChatModel}
        onSend={(message) => askChat(message)}
      />
    </div>
  )
}

export default App
