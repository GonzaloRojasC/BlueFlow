import { useEffect, useMemo, useRef, useState } from 'react'
import { Background, BackgroundVariant, Controls, ReactFlow, useReactFlow } from '@xyflow/react'
import { buildGraph } from '../flow/graph'
import type { FlowState } from '../flow/state'
import { useI18n } from '../i18n/useI18n'
import { FlowNodeView } from './FlowNodeView'
import { PacketEdge } from './PacketEdge'

// The pipeline is about 1100 px wide; React Flow's default minimum zoom (0.5) cannot fit it in narrow windows.
const MIN_ZOOM = 0.2
// A percentage: a plain number would be read as pixels, leaving the labels under the nodes outside the frame.
const FIT_PADDING = '8%'
const nodeTypes = { flow: FlowNodeView }
const edgeTypes = { packet: PacketEdge }

/** Re-frame the graph when nodes appear (tools show up as agents call them) or the canvas resizes. */
function AutoFit({ count, measures, size }: { count: number; measures: number; size: string }) {
  const { fitView } = useReactFlow()
  // `useNodesInitialized` never turns true with these nodes, so gating on it left the graph un-fitted for good.
  // Instead, fit shortly after each change in what the graph needs: its canvas size (at once, an animation can be
  // cut short by the next resize) and its nodes (`count` when tools appear, `measures` when React Flow reports a node's
  // size: a fit skips the nodes it has not measured yet, which cut the last tools off). The timer is dropped if
  // another change arrives first, so one fit frames the settled layout.
  useEffect(() => {
    const timer = setTimeout(() => void fitView({ padding: FIT_PADDING, duration: 0, minZoom: MIN_ZOOM }), 150)
    return () => clearTimeout(timer)
  }, [size, fitView])
  useEffect(() => {
    const timer = setTimeout(() => void fitView({ padding: FIT_PADDING, duration: 300, minZoom: MIN_ZOOM }), 150)
    return () => clearTimeout(timer)
  }, [count, measures, fitView])
  return null
}

function useSize(ref: React.RefObject<HTMLDivElement | null>): string {
  const [size, setSize] = useState('')
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect
      setSize(`${Math.round(width)}x${Math.round(height)}`)
    })
    observer.observe(el)
    return () => observer.disconnect()
  }, [ref])
  return size
}

export function FlowGraph({ state }: { state: FlowState }) {
  const { lang } = useI18n()
  const { nodes, edges } = useMemo(() => buildGraph(state, lang), [state, lang])
  const box = useRef<HTMLDivElement>(null)
  const size = useSize(box)
  const [measures, setMeasures] = useState(0)
  return (
    <div ref={box} style={{ width: '100%', height: '100%' }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        // React Flow reports each node it measures here (nothing else changes: nodes are neither dragged nor selected).
        onNodesChange={() => setMeasures((n) => n + 1)}
        elementsSelectable={false}
        edgeTypes={edgeTypes}
        nodesDraggable={false}
        nodesConnectable={false}
        // The wheel scrolls the dashboard; zoom stays on the controls.
        zoomOnScroll={false}
        preventScrolling={false}
        fitView
        minZoom={MIN_ZOOM}
        proOptions={{ hideAttribution: true }}
      >
        <AutoFit count={nodes.length} measures={measures} size={size} />
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="rgba(94, 234, 212, 0.18)" />
        <Controls showInteractive={false} position="bottom-right" />
      </ReactFlow>
    </div>
  )
}
