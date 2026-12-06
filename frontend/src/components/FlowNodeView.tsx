import { useRef } from 'react'
import { Handle, type NodeProps, Position } from '@xyflow/react'
import gsap from 'gsap'
import { useGSAP } from '@gsap/react'
import type { FlowNode } from '../flow/graph'

gsap.registerPlugin(useGSAP)

const KIND_ICON = { orchestrator: '◎', agent: '◆', gate: '■', tool: '⚙' } as const

/**
 * Graph node. GSAP animates only the inner card (scale and glow): React Flow owns
 * the node's position. A pulse replays whenever an event touches the node.
 */
export function FlowNodeView({ data }: NodeProps<FlowNode>) {
  const card = useRef<HTMLDivElement>(null)

  useGSAP(
    () => {
      if (data.pulse === 0 || !card.current) return
      gsap.fromTo(
        card.current,
        { scale: 1.12, boxShadow: '0 0 0 8px rgba(124, 92, 255, 0.45)' },
        { scale: 1, boxShadow: '0 0 0 0px rgba(124, 92, 255, 0)', duration: 0.7, ease: 'power2.out' },
      )
    },
    { dependencies: [data.pulse], scope: card },
  )

  useGSAP(
    () => {
      if (!data.current || !card.current) return
      gsap.to(card.current, { '--glow': 1, repeat: -1, yoyo: true, duration: 0.9, ease: 'sine.inOut' })
    },
    { dependencies: [data.current], scope: card, revertOnUpdate: true },
  )

  const className = [
    'flow-node',
    `flow-node--${data.kind}`,
    `flow-node--${data.status}`,
    data.current ? 'flow-node--current' : '',
  ]
    .filter(Boolean)
    .join(' ')

  return (
    <>
      <Handle id="in-left" type="target" position={Position.Left} />
      <Handle id="in-top" type="target" position={Position.Top} />
      <Handle id="in-bottom" type="target" position={Position.Bottom} />
      <div ref={card} className={className} data-testid={`node-${data.label}`}>
        <span className="flow-node__icon" aria-hidden="true">
          {KIND_ICON[data.kind]}
        </span>
        <div>
          <div className="flow-node__label">{data.label}</div>
          <div className="flow-node__detail">{data.detail}</div>
        </div>
      </div>
      <Handle id="out-right" type="source" position={Position.Right} />
      <Handle id="out-bottom" type="source" position={Position.Bottom} />
      <Handle id="out-top" type="source" position={Position.Top} />
    </>
  )
}
