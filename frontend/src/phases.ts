/** Incident-response phases 01–08 (monograph Fig. 2), fixed by the hybrid orchestrator. */
export const PHASES = [
  { id: 'sources', label: '01 Sources' },
  { id: 'detection', label: '02 Detection' },
  { id: 'triage', label: '03 Triage' },
  { id: 'policy', label: '04 Policy' },
  { id: 'approval', label: '05 Approval' },
  { id: 'containment', label: '06 Containment' },
  { id: 'evidence', label: '07 Evidence' },
  { id: 'lessons', label: '08 Lessons' },
] as const

export type PhaseId = (typeof PHASES)[number]['id']
