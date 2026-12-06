import { useRef } from 'react'
import { type EdgeProps, getSmoothStepPath } from '@xyflow/react'
import gsap from 'gsap'
import { useGSAP } from '@gsap/react'
import type { FlowEdge } from '../flow/graph'

gsap.registerPlugin(useGSAP)

/** Edge that sends a small packet along its path each time its pulse counter grows. */
export function PacketEdge(props: EdgeProps<FlowEdge>) {
  const { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, animated, data } = props
  const [path] = getSmoothStepPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, borderRadius: 12 })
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
        duration: 0.8,
        ease: 'power1.inOut',
        onUpdate: () => {
          const point = el.getPointAtLength(progress.t * length)
          dot.setAttribute('cx', String(point.x))
          dot.setAttribute('cy', String(point.y))
        },
        onComplete: () => {
          gsap.to(dot, { opacity: 0, duration: 0.2 })
        },
      })
    },
    { dependencies: [pulse, path], scope: group },
  )

  return (
    <g ref={group} className={animated ? 'packet-edge packet-edge--active' : 'packet-edge'}>
      <path ref={line} id={id} d={path} className="react-flow__edge-path" fill="none" />
      <circle ref={packet} r={5} className="packet-edge__packet" opacity={0} />
    </g>
  )
}
