import { useMemo } from 'react'
import { Background, Controls, ReactFlow } from '@xyflow/react'
import { buildGraph } from '../flow/graph'
import type { FlowState } from '../flow/state'
import { FlowNodeView } from './FlowNodeView'
import { PacketEdge } from './PacketEdge'

const nodeTypes = { flow: FlowNodeView }
const edgeTypes = { packet: PacketEdge }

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
      proOptions={{ hideAttribution: true }}
    >
      <Background gap={24} />
      <Controls showInteractive={false} />
    </ReactFlow>
  )
}
