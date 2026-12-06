/** Inline stroke icons and the BlueFlow mark. Decorative only: every use is aria-hidden. */
import type { ReactNode } from 'react'
import type { FlowNodeKind } from '../flow/graph'

function Icon({ children, size = 20 }: { children: ReactNode; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  )
}

const GLYPHS: Record<string, ReactNode> = {
  orchestrator: (
    <>
      <circle cx="12" cy="12" r="3" />
      <circle cx="12" cy="3.5" r="1.6" />
      <circle cx="4.5" cy="17.5" r="1.6" />
      <circle cx="19.5" cy="17.5" r="1.6" />
      <path d="M12 5.1V9M6 16.6l3.4-2.1M18 16.6l-3.4-2.1" />
    </>
  ),
  'agent:detection': (
    <>
      <circle cx="11" cy="11" r="6" />
      <path d="M20 20l-4.6-4.6M8.5 11h5M11 8.5v5" />
    </>
  ),
  'agent:triage': <path d="M4 5h16l-6.2 7.2V18L10.2 20v-7.8z" />,
  'agent:response': <path d="M13 3L5 14h6l-1 7 8-11h-6z" />,
  'gate:policy': (
    <>
      <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z" />
      <path d="M9 12l2 2 4-4" />
    </>
  ),
  'gate:approval': (
    <>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M15.5 11l2 2 3.5-4" />
    </>
  ),
  'gate:containment': (
    <>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3M12 15v2" />
    </>
  ),
  'gate:evidence': (
    <>
      <path d="M7 3h7l4 4v14H7z" />
      <path d="M14 3v4h4M10 12h5M10 16h5" />
    </>
  ),
  'gate:lessons': (
    <>
      <path d="M4 5c3-1 5.5-.8 8 1 2.5-1.8 5-2 8-1v14c-3-1-5.5-.8-8 1-2.5-1.8-5-2-8-1z" />
      <path d="M12 6v14" />
    </>
  ),
  tool: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1" />
    </>
  ),
  incident: (
    <>
      <path d="M12 4l9 16H3z" />
      <path d="M12 10v4M12 17h.01" />
    </>
  ),
  cost: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M14.8 9.2c-.5-1-1.6-1.6-2.8-1.6-1.6 0-2.8.9-2.8 2.2 0 3 5.6 1.6 5.6 4.4 0 1.3-1.2 2.2-2.8 2.2-1.3 0-2.4-.6-2.9-1.7M12 6v1.6M12 16.4V18" />
    </>
  ),
  pulse: <path d="M3 12h4l2.5-6 5 12 2.5-6h4" />,
  report: (
    <>
      <path d="M6 3h8l4 4v14H6z" />
      <path d="M14 3v4h4M9 12h6M9 16h6M9 8h2" />
    </>
  ),
  close: <path d="M6 6l12 12M18 6L6 18" />,
  chat: (
    <>
      <path d="M4 5h16v11H11l-4.5 4v-4H4z" />
      <path d="M8 9.5h8M8 12.5h5" />
    </>
  ),
  send: <path d="M4 12l16-8-5 16-3.5-6.5z M11.5 13.5L20 4" />,
  dashboard: (
    <>
      <rect x="3.5" y="3.5" width="7" height="8" rx="1.8" />
      <rect x="13.5" y="3.5" width="7" height="5" rx="1.8" />
      <rect x="13.5" y="11.5" width="7" height="9" rx="1.8" />
      <rect x="3.5" y="14.5" width="7" height="6" rx="1.8" />
    </>
  ),
  approvalWait: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 7.5V12l3 2" />
    </>
  ),
}

export function NodeIcon({ id, kind, size }: { id: string; kind: FlowNodeKind; size?: number }) {
  return <Icon size={size}>{GLYPHS[id] ?? GLYPHS[kind]}</Icon>
}

export function GlyphIcon({ name, size }: { name: keyof typeof GLYPHS; size?: number }) {
  return <Icon size={size}>{GLYPHS[name]}</Icon>
}

/** Shield with waves: the BlueFlow mark (traced from the reference sketch, 165x180 grid). */
export function Logo({ size = 34 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="2 0 162 174" aria-hidden="true" className="logo">
      <defs>
        <linearGradient id="bf-logo-stroke" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="165" y2="174">
          <stop offset="0" stopColor="#7cf5d4" />
          <stop offset="1" stopColor="#1fb8c9" />
        </linearGradient>
      </defs>
      <path d="M15 34C45 31 68 24 81 14 94 24 117 31 151 34V100C151 128 118 152 81 166 50 152 24 130 20 108L15 78Z" fill="#0f1f2c" />
      <g fill="none" stroke="url(#bf-logo-stroke)" strokeWidth="10.5" strokeLinecap="round" strokeLinejoin="round">
        {/* Left side, pointed top, right side, tip, then up the lower left into the second wave. */}
        <path d="M15 78V34C45 31 68 24 81 14 94 24 117 31 151 34V100C151 128 118 152 81 166 50 152 24 130 20 108 18 96 28 85 44 85 56 85 66 96 76 103 88 112 98 118 112 117 128 116 142 108 151 100" />
        {/* First wave: leaves the left side and joins the right side. */}
        <path d="M15 70C17 63 30 62 44 65 60 68 74 74 84 83 90 89 96 94 106 94 122 94 140 92 151 86" />
        {/* Third wave: leaves the lower left edge and ends inside the shield. */}
        <path d="M21 113C28 107 38 107 46 110 58 114 70 128 92 137" />
      </g>
    </svg>
  )
}
