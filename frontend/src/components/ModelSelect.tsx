import { useI18n } from '../i18n/useI18n'
import { MODEL_LABEL_KEYS, MODELS, type ModelName } from '../models'
import { GlyphIcon } from './icons'

interface ModelSelectProps {
  label: string
  value: ModelName
  onChange: (model: ModelName) => void
}

const MODEL_ICON: Record<ModelName, 'model:haiku' | 'model:sonnet' | 'model:opus'> = {
  haiku: 'model:haiku',
  sonnet: 'model:sonnet',
  opus: 'model:opus',
}

/** Model names are not translated; only the longer description (used as the tooltip) is. */
const MODEL_SHORT: Record<ModelName, string> = { haiku: 'Haiku', sonnet: 'Sonnet', opus: 'Opus' }

/** Closed list of models, as pressable icon buttons; the server validates the choice again. */
export function ModelSelect({ label, value, onChange }: ModelSelectProps) {
  const { t } = useI18n()
  return (
    <div className="model-switch" role="radiogroup" aria-label={label}>
      {MODELS.map((model) => (
        <button
          key={model}
          type="button"
          role="radio"
          aria-checked={value === model}
          title={t(MODEL_LABEL_KEYS[model])}
          className={value === model ? 'model-switch__option model-switch__option--active' : 'model-switch__option'}
          onClick={() => onChange(model)}
        >
          <GlyphIcon name={MODEL_ICON[model]} size={15} />
          {MODEL_SHORT[model]}
        </button>
      ))}
    </div>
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
