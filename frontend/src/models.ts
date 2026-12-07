/** The models the UI may pick: the same closed allowlist the server enforces (backend/src/blueflow/models.py). */
export const MODELS = ['haiku', 'sonnet', 'opus'] as const
export type ModelName = (typeof MODELS)[number]
export const DEFAULT_MODEL: ModelName = 'haiku'

/** Translation key for each model's label and for the opus cost warning; see `i18n/translations.ts`. */
export const MODEL_LABEL_KEYS: Record<ModelName, 'model.haiku' | 'model.sonnet' | 'model.opus'> = {
  haiku: 'model.haiku',
  sonnet: 'model.sonnet',
  opus: 'model.opus',
}
