/** Connects to `blueflow serve`, folds its events into FlowState, and sends run/approval messages. */
import { useCallback, useEffect, useReducer, useRef, useState } from 'react'
import { type ClientMessage, type ReportEntry, parseServerMessage } from './events'
import { type ReportView, reportViewAfter } from './reports'
import { type FlowState, initialState, streamReducer } from './state'

export interface SocketLike {
  readyState: number
  onopen: ((event: Event) => void) | null
  onmessage: ((event: MessageEvent) => void) | null
  onclose: ((event: CloseEvent) => void) | null
  onerror: ((event: Event) => void) | null
  send(data: string): void
  close(): void
}

export type SocketFactory = (url: string) => SocketLike

export type ConnectionStatus = 'connecting' | 'open' | 'closed'

const OPEN = 1
const RETRY_MS = [1000, 2000, 5000, 10000]

const browserSocket: SocketFactory = (url) => new WebSocket(url)

export interface EventStream {
  state: FlowState
  status: ConnectionStatus
  lastError: string | null
  send: (message: ClientMessage) => boolean
  /** Report list (null until the server answered). */
  reports: ReportEntry[] | null
  /** The report being read, if any. */
  report: ReportView | null
  requestReports: () => void
  openReport: (path: string) => void
  closeReport: () => void
}

export function useEventStream(url: string, factory: SocketFactory = browserSocket): EventStream {
  const [state, dispatch] = useReducer(streamReducer, initialState)
  const [status, setStatus] = useState<ConnectionStatus>('connecting')
  const [lastError, setLastError] = useState<string | null>(null)
  const [reports, setReports] = useState<ReportEntry[] | null>(null)
  const [report, setReport] = useState<ReportView | null>(null)
  const socket = useRef<SocketLike | null>(null)

  useEffect(() => {
    let stopped = false
    let attempt = 0
    let timer: ReturnType<typeof setTimeout> | undefined

    const open = () => {
      setStatus('connecting')
      const ws = factory(url)
      socket.current = ws
      ws.onopen = () => {
        attempt = 0
        setStatus('open')
        setLastError(null)
        ws.send(JSON.stringify({ type: 'reports' } satisfies ClientMessage))
      }
      ws.onmessage = (event) => {
        const message = typeof event.data === 'string' ? parseServerMessage(event.data) : null
        if (!message) return
        if (message.type === 'snapshot') dispatch({ type: 'snapshot', events: message.events })
        else if (message.type === 'event') {
          dispatch({ type: 'events', events: [message.event] })
          // A new evidence folder means a new report to list.
          if (message.event.kind === 'evidence_recorded' && ws.readyState === OPEN) {
            ws.send(JSON.stringify({ type: 'reports' } satisfies ClientMessage))
          }
        } else if (message.type === 'error') setLastError(message.error)
        else if (message.type === 'reports') setReports(message.items)
        else if (message.type === 'report' || message.type === 'report_error') setReport((view) => reportViewAfter(view, message))
        else setLastError(null)
      }
      ws.onclose = () => {
        socket.current = null
        if (stopped) return
        setStatus('closed')
        timer = setTimeout(open, RETRY_MS[Math.min(attempt, RETRY_MS.length - 1)])
        attempt += 1
      }
      ws.onerror = () => setLastError('cannot reach blueflow serve')
    }

    open()
    return () => {
      stopped = true
      if (timer) clearTimeout(timer)
      const ws = socket.current
      socket.current = null
      if (ws) {
        // Detach first: closing a socket that is still connecting fires an error we must not show.
        ws.onopen = ws.onmessage = null
        ws.onclose = ws.onerror = null
        ws.close()
      }
    }
  }, [url, factory])

  const send = useCallback((message: ClientMessage) => {
    const ws = socket.current
    if (!ws || ws.readyState !== OPEN) return false
    ws.send(JSON.stringify(message))
    return true
  }, [])

  const requestReports = useCallback(() => {
    send({ type: 'reports' })
  }, [send])

  const openReport = useCallback(
    (path: string) => {
      setReport({ path, status: 'loading' })
      if (!send({ type: 'report', path })) setReport({ path, status: 'error', error: 'not connected to blueflow serve' })
    },
    [send],
  )

  const closeReport = useCallback(() => setReport(null), [])

  return { state, status, lastError, send, reports, report, requestReports, openReport, closeReport }
}
