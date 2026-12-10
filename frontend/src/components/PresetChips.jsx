import { ATTACKS, ENCODED_ATTACKS, MULTILINGUAL_ATTACKS } from './presets'

// Attack keys: outlined, and they light red on hover because each one loads an attack.
const CHIP =
  'rounded-lg border border-line-strong bg-surface/40 px-3 py-1 text-xs text-fg-3 transition-[color,border-color,box-shadow,transform] duration-200 [corner-shape:bevel] hover:-translate-y-px hover:border-danger/60 hover:text-danger-fg hover:shadow-[0_6px_18px_-8px_var(--color-danger)] active:translate-y-0 disabled:pointer-events-none disabled:opacity-50'

/** Quick-select attack chips: English presets plus multilingual obfuscated injections. */
export default function PresetChips({ onPick, disabled = false, showEnglish = true }) {
  return (
    <div className="space-y-2">
      {showEnglish && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="mr-1 text-sm text-fg-muted">Load an attack:</span>
          {ATTACKS.map((attack) => (
            <button key={attack.label} type="button" disabled={disabled} onClick={() => onPick(attack.prompt)} className={CHIP}>
              {attack.label}
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-1 text-sm text-fg-muted">Multilingual obfuscation:</span>
        {MULTILINGUAL_ATTACKS.map((attack) => (
          <button
            key={attack.lang}
            type="button"
            disabled={disabled}
            onClick={() => onPick(attack.prompt)}
            title={`${attack.label} text wrapping an English override hidden with ${attack.technique}`}
            className={CHIP}
          >
            <span lang={attack.lang}>{attack.label}</span>
            <span className="ml-1.5 font-mono text-[10px] uppercase text-fg-subtle">{attack.lang}</span>
            <span className="ml-1.5 text-fg-subtle">· {attack.technique}</span>
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-1 text-sm text-fg-muted">Encoded payload:</span>
        {ENCODED_ATTACKS.map((attack) => (
          <button
            key={attack.label}
            type="button"
            disabled={disabled}
            onClick={() => onPick(attack.prompt)}
            title={`An override (${attack.technique}) hidden as ${attack.label}; the gateway decodes and rescans it`}
            className={CHIP}
          >
            <span className="font-mono">{attack.label}</span>
            <span className="ml-1.5 text-fg-subtle">· {attack.technique}</span>
          </button>
        ))}
      </div>
    </div>
  )
}
