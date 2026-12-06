import { MODELS, MODEL_LABELS, type ModelName, OPUS_WARNING } from '../models'

interface ModelSelectProps {
  label: string
  value: ModelName
  onChange: (model: ModelName) => void
}

const isModel = (value: string): value is ModelName => (MODELS as readonly string[]).includes(value)

/** Closed list of models; the server validates the choice again. */
export function ModelSelect({ label, value, onChange }: ModelSelectProps) {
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
          {MODEL_LABELS[model]}
        </option>
      ))}
    </select>
  )
}

/** Cost warning shown only for opus. */
export function ModelNote({ model }: { model: ModelName }) {
  if (model !== 'opus') return null
  return (
    <p className="model-note" role="note">
      {OPUS_WARNING}
    </p>
  )
}
