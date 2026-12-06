import { useEffect, useMemo } from 'react'
import { Background, Controls, ReactFlow, useReactFlow } from '@xyflow/react'
import { buildGraph } from '../flow/graph'
import type { FlowState } from '../flow/state'
import { FlowNodeView } from './FlowNodeView'
import { PacketEdge } from './PacketEdge'

// The pipeline is about 1400 px wide; React Flow's default minimum zoom (0.5) cannot fit it in narrow windows.
const MIN_ZOOM = 0.2
const nodeTypes = { flow: FlowNodeView }
const edgeTypes = { packet: PacketEdge }

/** Re-frame the graph when nodes appear (tools show up as agents call them). */
function AutoFit({ count }: { count: number }) {
  const { fitView } = useReactFlow()
  useEffect(() => {
    void fitView({ padding: 0.15, duration: 300, minZoom: MIN_ZOOM })
  }, [count, fitView])
  return null
}

export function FlowGraph({ state }: { state: FlowState }) {
  const { nodes, edges } = useMemo(() => buildGraph(state), [state])
  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      nodesDraggable={false}
      nodesConnectable={false}
      fitView
      minZoom={MIN_ZOOM}
      proOptions={{ hideAttribution: true }}
    >
      <AutoFit count={nodes.length} />
      <Background gap={24} />
      <Controls showInteractive={false} />
    </ReactFlow>
  )
}
