import { type ReactNode, useMemo } from 'react'
import { type Block, type Inline, parseMarkdown } from './parse'

function inline(nodes: Inline[]): ReactNode[] {
  return nodes.map((node, i) => {
    switch (node.t) {
      case 'text':
        return node.v
      case 'code':
        return <code key={i}>{node.v}</code>
      case 'strong':
        return <strong key={i}>{inline(node.c)}</strong>
      case 'em':
        return <em key={i}>{inline(node.c)}</em>
      case 'link':
        return (
          <a key={i} href={node.href} target="_blank" rel="noopener noreferrer nofollow" title={node.href}>
            {inline(node.c)}
          </a>
        )
    }
  })
}

function block(node: Block, i: number, headingBase: number): ReactNode {
  switch (node.t) {
    case 'p':
      return <p key={i}>{inline(node.c)}</p>
    case 'h': {
      const Tag = `h${Math.min(6, node.level + headingBase - 1)}` as 'h1'
      return (
        <Tag key={i} className={`md-h${node.level}`}>
          {inline(node.c)}
        </Tag>
      )
    }
    case 'code':
      return (
        <pre key={i}>
          <code>{node.v}</code>
        </pre>
      )
    case 'list': {
      const Tag = node.ordered ? 'ol' : 'ul'
      return (
        <Tag key={i}>
          {node.items.map((item, n) => (
            <li key={n}>{inline(item)}</li>
          ))}
        </Tag>
      )
    }
    case 'quote':
      return <blockquote key={i}>{node.c.map((child, n) => block(child, n, headingBase))}</blockquote>
    case 'hr':
      return <hr key={i} />
    case 'table':
      return (
        <div key={i} className="md-table">
          <table>
            <thead>
              <tr>
                {node.head.map((cell, n) => (
                  <th key={n} style={node.align[n] ? { textAlign: node.align[n] ?? undefined } : undefined}>
                    {inline(cell)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {node.rows.map((row, r) => (
                <tr key={r}>
                  {row.map((cell, n) => (
                    <td key={n} style={node.align[n] ? { textAlign: node.align[n] ?? undefined } : undefined}>
                      {inline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )
  }
}

interface MarkdownProps {
  text: string
  /** Tag level of a `#` heading (2 renders it as `h2`); the `md-hN` class keeps the original level. */
  headingBase?: number
  className?: string
}

/**
 * Formatted text from a string, built from React elements only: raw HTML in the text is shown
 * as text and never interpreted (see `parse.ts` for what is and is not rendered).
 */
export function Markdown({ text, headingBase = 1, className }: MarkdownProps) {
  const blocks = useMemo(() => parseMarkdown(text), [text])
  return <div className={className ? `md ${className}` : 'md'}>{blocks.map((b, i) => block(b, i, headingBase))}</div>
}
