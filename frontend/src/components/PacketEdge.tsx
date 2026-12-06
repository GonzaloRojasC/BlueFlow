import { useRef } from 'react'
import { type EdgeProps, getBezierPath } from '@xyflow/react'
import gsap from 'gsap'
import { useGSAP } from '@gsap/react'
import type { FlowEdge } from '../flow/graph'

gsap.registerPlugin(useGSAP)

/** A long jump along one row (triage → evidence) would cross the nodes between: arc it below the row. */
const SKIP_MIN = 300
const SKIP_DIP = 110

function skipPath(sx: number, sy: number, tx: number, ty: number): string {
  return `M ${sx} ${sy} C ${sx + 90} ${sy + SKIP_DIP}, ${tx - 90} ${ty + SKIP_DIP}, ${tx} ${ty}`
}

/** Curved edge that sends a glowing packet along its path each time its pulse counter grows. */
export function PacketEdge(props: EdgeProps<FlowEdge>) {
  const { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, animated, data } = props
  const skip = Math.abs(sourceY - targetY) < 1 && targetX - sourceX > SKIP_MIN
  const path = skip
    ? skipPath(sourceX, sourceY, targetX, targetY)
    : getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition })[0]
  const group = useRef<SVGGElement>(null)
  const line = useRef<SVGPathElement>(null)
  const packet = useRef<SVGCircleElement>(null)
  const pulse = data?.pulse ?? 0

  useGSAP(
    () => {
      const el = line.current
      const dot = packet.current
      if (pulse === 0 || !el || !dot || typeof el.getTotalLength !== 'function') return
      const length = el.getTotalLength()
      const progress = { t: 0 }
      gsap.set(dot, { opacity: 1 })
      gsap.to(progress, {
        t: 1,
        duration: 0.9,
        ease: 'power1.inOut',
        onUpdate: () => {
          const point = el.getPointAtLength(progress.t * length)
          dot.setAttribute('cx', String(point.x))
          dot.setAttribute('cy', String(point.y))
        },
        onComplete: () => {
          gsap.to(dot, { opacity: 0, duration: 0.25 })
        },
      })
    },
    { dependencies: [pulse, path], scope: group },
  )

  const className = ['packet-edge', animated ? 'packet-edge--active' : '', skip ? 'packet-edge--skip' : '']
    .filter(Boolean)
    .join(' ')

  return (
    <g ref={group} className={className}>
      <path d={path} className="packet-edge__glow" fill="none" />
      <path ref={line} id={id} d={path} className="react-flow__edge-path" fill="none" />
      <circle ref={packet} r={4.5} className="packet-edge__packet" opacity={0} />
    </g>
  )
}
