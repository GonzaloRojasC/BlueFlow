/**
 * A small, safe markdown parser (UI v2, S10).
 *
 * Text rendered by the UI is model-written or derived from logs, so it is attacker
 * influenced. The parser therefore produces a plain tree and the renderer builds React
 * elements from it: raw HTML is never interpreted (an angle bracket is just text),
 * images are never rendered (they would load an attacker's URL), and links are kept
 * only for plain http(s) addresses. Work is bounded: oversized blocks stay plain text,
 * quotes nest at most `MAX_QUOTE_DEPTH` levels, and unmatched markers are looked up once.
 */

export type Inline =
  | { t: 'text'; v: string }
  | { t: 'code'; v: string }
  | { t: 'strong'; c: Inline[] }
  | { t: 'em'; c: Inline[] }
  | { t: 'link'; href: string; c: Inline[] }

export type Align = 'left' | 'center' | 'right' | null

export type Block =
  | { t: 'p'; c: Inline[] }
  | { t: 'h'; level: number; c: Inline[] }
  | { t: 'code'; v: string }
  | { t: 'list'; ordered: boolean; items: Inline[][] }
  | { t: 'quote'; c: Block[] }
  | { t: 'hr' }
  | { t: 'table'; head: Inline[][]; align: Align[]; rows: Inline[][][] }

export const MAX_MARKDOWN_CHARS = 300_000
/** A block longer than this is shown as plain text: inline scanning stays linear in practice. */
export const MAX_INLINE_CHARS = 20_000
export const MAX_QUOTE_DEPTH = 4
const MAX_INLINE_DEPTH = 4

const PUNCTUATION = '\\`*_{}[]()#+-.!|~<>"\'&:/'

/** An http(s) URL without credentials, or null. Anything else (javascript:, data:, relative) is not a link. */
export function safeHref(raw: string): string | null {
  // oxlint-disable-next-line no-control-regex -- refusing control characters is the point
  if (!raw || /[\u0000-\u0020\u007f-\u009f]/.test(raw)) return null
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (url.username || url.password) return null
  return url.href
}

function plain(v: string): Inline[] {
  return v ? [{ t: 'text', v }] : []
}

// --- inline ----------------------------------------------------------------------------

function isWordChar(ch: string | undefined): boolean {
  return ch !== undefined && /[\p{L}\p{N}]/u.test(ch)
}

/** Index of the `]` that closes the `[` at `open`, or -1; brackets nest, escapes are skipped. */
function closingBracket(src: string, open: number): number {
  let depth = 0
  for (let i = open; i < src.length; i += 1) {
    const ch = src[i]
    if (ch === '\\') i += 1
    else if (ch === '[') depth += 1
    else if (ch === ']') {
      depth -= 1
      if (depth === 0) return i
    }
  }
  return -1
}

export function parseInline(src: string, depth = 0): Inline[] {
  if (src.length > MAX_INLINE_CHARS || depth > MAX_INLINE_DEPTH) return plain(src)
  const out: Inline[] = []
  let text = ''
  // A marker with no closing partner after position p has none after any later position either.
  const noClose = new Set<string>()
  const flush = () => {
    if (text) out.push({ t: 'text', v: text })
    text = ''
  }
  let i = 0
  while (i < src.length) {
    const ch = src[i]
    if (ch === '\\' && i + 1 < src.length && PUNCTUATION.includes(src[i + 1])) {
      text += src[i + 1]
      i += 2
      continue
    }
    if (ch === '`') {
      let ticks = 1
      while (src[i + ticks] === '`') ticks += 1
      const fence = '`'.repeat(ticks)
      const key = `\`${ticks}`
      const end = noClose.has(key) ? -1 : src.indexOf(fence, i + ticks)
      if (end > i + ticks) {
        flush()
        out.push({ t: 'code', v: src.slice(i + ticks, end).trim() })
        i = end + ticks
        continue
      }
      noClose.add(key)
      text += fence
      i += ticks
      continue
    }
    if (ch === '[' || (ch === '!' && src[i + 1] === '[')) {
      const image = ch === '!'
      const open = image ? i + 1 : i
      const close = noClose.has('[') ? -1 : closingBracket(src, open)
      if (close > 0 && src[close + 1] === '(') {
        const end = src.indexOf(')', close + 2)
        if (end > 0) {
          const label = src.slice(open + 1, close)
          const href = safeHref(src.slice(close + 2, end).trim())
          flush()
          // Images are never rendered; their alt text stays as text. Bad links lose the link only.
          if (image || !href) out.push(...parseInline(label, depth + 1))
          else out.push({ t: 'link', href, c: parseInline(label, depth + 1) })
          i = end + 1
          continue
        }
      }
      if (close < 0) noClose.add('[')
      text += image ? '![' : '['
      i += image ? 2 : 1
      continue
    }
    if (ch === '*' || ch === '_') {
      const double = src[i + 1] === ch
      const marker = double ? ch + ch : ch
      const start = i + marker.length
      const before = src[i - 1]
      // Underscores inside words (snake_case) are not emphasis.
      const intraword = ch === '_' && (isWordChar(before) || !isWordChar(src[start]))
      const opens = !intraword && src[start] !== undefined && !/\s/.test(src[start])
      if (opens && !noClose.has(marker)) {
        let end = src.indexOf(marker, start + 1)
        while (end > 0 && ch === '_' && isWordChar(src[end + marker.length])) end = src.indexOf(marker, end + 1)
        if (end > start && !/\s/.test(src[end - 1])) {
          flush()
          const content = parseInline(src.slice(start, end), depth + 1)
          out.push(double ? { t: 'strong', c: content } : { t: 'em', c: content })
          i = end + marker.length
          continue
        }
        noClose.add(marker)
      }
      text += marker
      i += marker.length
      continue
    }
    text += ch
    i += 1
  }
  flush()
  return out
}

// --- blocks ----------------------------------------------------------------------------

const FENCE = /^ {0,3}(`{3,}|~{3,})/
const HEADING = /^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/
const HR = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/
const QUOTE = /^ {0,3}>/
const LIST = /^ {0,3}([-*+]|\d{1,9}[.)])[ \t]+(.*)$/
const TABLE_SEPARATOR = /^[ \t]*\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/

function startsBlock(line: string): boolean {
  return FENCE.test(line) || HEADING.test(line) || HR.test(line) || QUOTE.test(line) || LIST.test(line)
}

function cells(line: string): string[] {
  let body = line.trim()
  if (body.startsWith('|')) body = body.slice(1)
  if (body.endsWith('|') && !body.endsWith('\\|')) body = body.slice(0, -1)
  const out: string[] = []
  let cell = ''
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] === '\\' && body[i + 1] === '|') {
      cell += '|'
      i += 1
    } else if (body[i] === '|') {
      out.push(cell.trim())
      cell = ''
    } else cell += body[i]
  }
  out.push(cell.trim())
  return out
}

function alignOf(spec: string): Align {
  const left = spec.startsWith(':')
  const right = spec.endsWith(':')
  return left && right ? 'center' : right ? 'right' : left ? 'left' : null
}

function parseBlocks(lines: string[], quoteDepth: number): Block[] {
  const blocks: Block[] = []
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) {
      i += 1
      continue
    }

    const fence = FENCE.exec(line)
    if (fence) {
      const marker = fence[1]
      const body: string[] = []
      i += 1
      while (i < lines.length && !(lines[i].trim().startsWith(marker) && /^[`~]+\s*$/.test(lines[i].trim()))) {
        body.push(lines[i])
        i += 1
      }
      i += 1 // closing fence (or the end of the text)
      blocks.push({ t: 'code', v: body.join('\n') })
      continue
    }

    const heading = HEADING.exec(line)
    if (heading) {
      blocks.push({ t: 'h', level: heading[1].length, c: parseInline(heading[2]) })
      i += 1
      continue
    }

    if (HR.test(line)) {
      blocks.push({ t: 'hr' })
      i += 1
      continue
    }

    if (QUOTE.test(line)) {
      const inner: string[] = []
      while (i < lines.length && QUOTE.test(lines[i])) {
        inner.push(lines[i].replace(/^ {0,3}> ?/, ''))
        i += 1
      }
      // Past the depth limit the markers stay as text instead of nesting further.
      blocks.push(
        quoteDepth >= MAX_QUOTE_DEPTH
          ? { t: 'p', c: plain(inner.join(' ')) }
          : { t: 'quote', c: parseBlocks(inner, quoteDepth + 1) },
      )
      continue
    }

    if (line.includes('|') && i + 1 < lines.length && lines[i + 1].includes('|') && TABLE_SEPARATOR.test(lines[i + 1])) {
      const head = cells(line)
      const align = cells(lines[i + 1]).map(alignOf)
      const rows: Inline[][][] = []
      i += 2
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
        const row = cells(lines[i])
        rows.push(head.map((_, c) => parseInline(row[c] ?? '')))
        i += 1
      }
      blocks.push({ t: 'table', head: head.map((h) => parseInline(h)), align, rows })
      continue
    }

    const item = LIST.exec(line)
    if (item) {
      const ordered = /\d/.test(item[1])
      const items: string[] = []
      while (i < lines.length) {
        const next = LIST.exec(lines[i])
        if (next && /\d/.test(next[1]) === ordered) {
          items.push(next[2])
          i += 1
        } else if (next) {
          break
        } else if (/^[ \t]{2,}\S/.test(lines[i]) && items.length) {
          items[items.length - 1] += ` ${lines[i].trim()}`
          i += 1
        } else break
      }
      blocks.push({ t: 'list', ordered, items: items.map((text) => parseInline(text)) })
      continue
    }

    const paragraph: string[] = [line.trim()]
    i += 1
    while (i < lines.length && lines[i].trim() && !startsBlock(lines[i])) {
      paragraph.push(lines[i].trim())
      i += 1
    }
    blocks.push({ t: 'p', c: parseInline(paragraph.join(' ')) })
  }
  return blocks
}

export function parseMarkdown(text: string): Block[] {
  const capped = text.length > MAX_MARKDOWN_CHARS ? text.slice(0, MAX_MARKDOWN_CHARS) : text
  return parseBlocks(capped.replace(/\r\n?/g, '\n').split('\n'), 0)
}
