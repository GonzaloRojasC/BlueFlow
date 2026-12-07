import { useI18n } from '../i18n/useI18n'
import { MODEL_LABEL_KEYS, MODELS, type ModelName } from '../models'

interface ModelSelectProps {
  label: string
  value: ModelName
  onChange: (model: ModelName) => void
}

const isModel = (value: string): value is ModelName => (MODELS as readonly string[]).includes(value)

/** Closed list of models; the server validates the choice again. */
export function ModelSelect({ label, value, onChange }: ModelSelectProps) {
  const { t } = useI18n()
  return (
    <select
      className="model-select"
      aria-label={label}
      value={value}
      onChange={(e) => {
        if (isModel(e.target.value)) onChange(e.target.value)
      }}
    >
      {MODELS.map((model) => (
        <option key={model} value={model}>
          {t(MODEL_LABEL_KEYS[model])}
        </option>
      ))}
    </select>
  )
}

/** Cost warning shown only for opus. */
export function ModelNote({ model }: { model: ModelName }) {
  const { t } = useI18n()
  if (model !== 'opus') return null
  return (
    <p className="model-note" role="note">
      {t('model.opusWarning')}
    </p>
  )
}
