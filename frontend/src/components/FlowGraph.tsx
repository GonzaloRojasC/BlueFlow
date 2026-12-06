import { useEffect, useMemo, useRef, useState } from 'react'
import { Background, BackgroundVariant, Controls, ReactFlow, useNodesInitialized, useReactFlow } from '@xyflow/react'
import { buildGraph } from '../flow/graph'
import type { FlowState } from '../flow/state'
import { FlowNodeView } from './FlowNodeView'
import { PacketEdge } from './PacketEdge'

// The pipeline is about 1100 px wide; React Flow's default minimum zoom (0.5) cannot fit it in narrow windows.
const MIN_ZOOM = 0.2
const nodeTypes = { flow: FlowNodeView }
const edgeTypes = { packet: PacketEdge }

/** Re-frame the graph when nodes appear (tools show up as agents call them) or the canvas resizes. */
function AutoFit({ count, size }: { count: number; size: string }) {
  const { fitView } = useReactFlow()
  // Fitting before React Flow has measured the nodes frames nothing.
  const measured = useNodesInitialized()
  useEffect(() => {
    if (measured) void fitView({ padding: 0.05, duration: 300, minZoom: MIN_ZOOM })
  }, [measured, count, size, fitView])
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
  const { nodes, edges } = useMemo(() => buildGraph(state), [state])
  const box = useRef<HTMLDivElement>(null)
  const size = useSize(box)
  return (
    <div ref={box} style={{ width: '100%', height: '100%' }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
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
        <AutoFit count={nodes.length} size={size} />
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} color="rgba(94, 234, 212, 0.18)" />
        <Controls showInteractive={false} position="bottom-right" />
      </ReactFlow>
    </div>
  )
}
