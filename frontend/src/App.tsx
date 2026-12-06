import { useRef } from 'react'
import { Background, Controls, ReactFlow, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import gsap from 'gsap'
import { useGSAP } from '@gsap/react'
import { PHASES, type PhaseId } from './phases'
import './App.css'

gsap.registerPlugin(useGSAP)

// Placeholder graph: the live graph is driven by backend events in T6.
const initialNodes: Node[] = [
  { id: 'orchestrator', position: { x: 0, y: 0 }, data: { label: 'Orchestrator' } },
]

const activePhase: PhaseId = 'sources'

function App() {
  const lane = useRef<HTMLOListElement>(null)

  // GSAP animates element contents only; React Flow owns node positions.
  useGSAP(
    () => {
      gsap.to('.phase--active', {
        scale: 1.06,
        repeat: -1,
        yoyo: true,
        duration: 0.8,
        ease: 'sine.inOut',
      })
    },
    { scope: lane },
  )

  return (
    <div className="app">
      <header className="app__header">
        <h1>BlueFlow</h1>
      </header>
      <ol className="phase-lane" ref={lane}>
        {PHASES.map((phase) => (
          <li
            key={phase.id}
            className={phase.id === activePhase ? 'phase phase--active' : 'phase'}
          >
            {phase.label}
          </li>
        ))}
      </ol>
      <main className="app__graph">
        <ReactFlow nodes={initialNodes} edges={[]} fitView>
          <Background />
          <Controls />
        </ReactFlow>
      </main>
    </div>
  )
}

export default App
