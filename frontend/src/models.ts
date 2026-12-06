/** The models the UI may pick: the same closed allowlist the server enforces (backend/src/blueflow/models.py). */
export const MODELS = ['haiku', 'sonnet', 'opus'] as const
export type ModelName = (typeof MODELS)[number]
export const DEFAULT_MODEL: ModelName = 'haiku'

export const MODEL_LABELS: Record<ModelName, string> = {
  haiku: 'Haiku · fastest, cheapest',
  sonnet: 'Sonnet · balanced',
  opus: 'Opus · most capable',
}

/** What the evaluation measured (odd L59): sonnet cost 6-8x haiku per run; opus is priced above sonnet. */
export const OPUS_WARNING =
  'Opus is the most expensive model. In our evaluation sonnet already cost 6 to 8 times more than haiku per run.'
