import { useState } from 'react'
import type { ReportEntry } from '../flow/events'
import { isMarkdownPath, prettyJson, reportSubtitle, reportTitle, type ReportView } from '../flow/reports'
import { useI18n } from '../i18n/useI18n'
import { Markdown } from '../markdown/Markdown'
import { GlyphIcon } from './icons'
import { Sheet } from './Sheet'

const MAX_SHOWN = 12

function formatWhen(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
}

function formatSize(bytes: number): string {
  return bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KiB` : `${bytes} B`
}

interface ReportListProps {
  reports: ReportEntry[] | null
  onOpen: (path: string) => void
  onRefresh?: () => void
}

/** Clickable list of the evidence, notification, lessons and evaluation files the server exposes. */
export function ReportList({ reports, onOpen, onRefresh }: ReportListProps) {
  const { t, lang } = useI18n()
  if (reports === null) return <p className="card__empty">{t('reports.loading')}</p>
  if (reports.length === 0) return <p className="card__empty">{t('reports.none')}</p>
  return (
    <>
      <ul className="report-list">
        {reports.slice(0, MAX_SHOWN).map((report) => (
          <li key={report.path}>
            <button type="button" className={`report-item report-item--${report.kind}`} onClick={() => onOpen(report.path)}>
              <span className="report-item__title">{reportTitle(report.path, lang)}</span>
              <span className="report-item__sub">{reportSubtitle(report)}</span>
              <span className="report-item__meta">
                {formatWhen(report.modified)} · {formatSize(report.size)}
              </span>
            </button>
          </li>
        ))}
      </ul>
      {(reports.length > MAX_SHOWN || onRefresh) && (
        <p className="report-list__more">
          {reports.length > MAX_SHOWN ? t('reports.showingNewest', { n: MAX_SHOWN, total: reports.length }) : ''}
          {onRefresh && (
            <button type="button" className="link-button" onClick={onRefresh}>
              {t('reports.refresh')}
            </button>
          )}
        </p>
      )}
    </>
  )
}

export function ReportsCard(props: ReportListProps) {
  const { t } = useI18n()
  return (
    <section className="card reports" aria-label="Reports">
      <header className="card__header">
        <h2>
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name="report" size={16} />
          </span>
          {t('reports.title')}
        </h2>
        {props.reports && <span className="card__meta">{props.reports.length}</span>}
      </header>
      <ReportList {...props} />
    </section>
  )
}

interface ReportSheetProps {
  view: ReportView | null
  onClose: () => void
}

/** A report as a small note over the page (a side peek, like a note app), not a full-screen takeover. */
export function ReportSheet({ view, onClose }: ReportSheetProps) {
  const { t, lang } = useI18n()
  // The sheet animates out after `view` is gone: keep showing the last report while it leaves.
  const [last, setLast] = useState<ReportView | null>(view)
  if (view && view !== last) setLast(view)
  const shown = view ?? last
  const title = shown ? reportTitle(shown.path, lang) : t('reports.defaultTitle')
  return (
    <Sheet open={view !== null} onClose={onClose} label={title} variant="side" className="note">
      {shown && (
        <>
          <header className="note__bar">
            <span className="chip">{shown.path.startsWith('eval/') ? t('reports.kindEvaluation') : t('reports.kindIncident')}</span>
            <button type="button" className="icon-button" aria-label={t('reports.closeAria')} onClick={onClose}>
              <GlyphIcon name="close" size={16} />
            </button>
          </header>
          <div className="note__page">
            <h2 className="note__title">{title}</h2>
            <p className="note__path">{shown.path}</p>
            {shown.status === 'loading' && <p className="card__empty">{t('dashboard.loading')}</p>}
            {shown.status === 'error' && (
              <p className="run-error" role="alert">
                {shown.error}
              </p>
            )}
            {shown.status === 'ready' && (
              <>
                {shown.doc.truncated && (
                  <p className="model-note" role="note">
                    {t('reports.cut', { size: formatSize(shown.doc.size) })}
                  </p>
                )}
                {isMarkdownPath(shown.path) ? (
                  <Markdown text={shown.doc.content} headingBase={3} />
                ) : (
                  <pre className="note__json">
                    <code>{prettyJson(shown.doc.content)}</code>
                  </pre>
                )}
              </>
            )}
          </div>
        </>
      )}
    </Sheet>
  )
}
