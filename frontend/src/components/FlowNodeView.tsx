import { useRef } from 'react'
import { Handle, type NodeProps, Position } from '@xyflow/react'
import gsap from 'gsap'
import { useGSAP } from '@gsap/react'
import type { FlowNode } from '../flow/graph'
import { NodeIcon } from './icons'
import { ThoughtBubble } from './Thinking'

gsap.registerPlugin(useGSAP)

/**
 * Graph node: a glowing orb with its label underneath. GSAP animates only the orb
 * (scale and glow): React Flow owns the node's position. A pulse replays whenever
 * an event touches the node.
 */
export function FlowNodeView({ id, data }: NodeProps<FlowNode>) {
  const orb = useRef<HTMLDivElement>(null)

  useGSAP(
    () => {
      if (data.pulse === 0 || !orb.current) return
      gsap.fromTo(
        orb.current,
        { scale: 1.25, boxShadow: '0 0 0 10px rgba(52, 227, 192, 0.35), 0 0 28px rgba(52, 227, 192, 0.8)' },
        { scale: 1, boxShadow: '0 0 0 0px rgba(52, 227, 192, 0), 0 0 0px rgba(52, 227, 192, 0)', duration: 0.8, ease: 'power2.out', clearProps: 'boxShadow' },
      )
    },
    { dependencies: [data.pulse], scope: orb },
  )

  useGSAP(
    () => {
      if (!data.current || !orb.current) return
      gsap.to(orb.current, { '--glow': 1, repeat: -1, yoyo: true, duration: 0.9, ease: 'sine.inOut' })
    },
    { dependencies: [data.current], scope: orb, revertOnUpdate: true },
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
      {data.agent && data.thought && <ThoughtBubble agent={data.agent} label={data.label} text={data.thought} />}
      <Handle id="in-left" type="target" position={Position.Left} />
      <Handle id="in-top" type="target" position={Position.Top} />
      <Handle id="in-bottom" type="target" position={Position.Bottom} />
      <div ref={orb} className={className} data-testid={`node-${data.label}`}>
        <NodeIcon id={id} kind={data.kind} size={data.kind === 'orchestrator' ? 26 : 22} />
      </div>
      <div className="flow-node__text">
        <div className="flow-node__label">{data.label}</div>
        <div className="flow-node__detail">{data.detail}</div>
      </div>
      <Handle id="out-right" type="source" position={Position.Right} />
      <Handle id="out-bottom" type="source" position={Position.Bottom} />
      <Handle id="out-top" type="source" position={Position.Top} />
    </>
  )
}
