import { Lightbulb } from 'lucide-react'
import { FLAG_MEANING, RAIL_MEANING, VERDICT_MEANING, confidenceMeaning, latencyMeaning } from '../lib/explain'
import { SIGNALS, parseSignal } from '../lib/flags'

const TONE = {
  ALLOWED: 'border-ok/35 [--tone:var(--color-ok)]',
  INPUT_BLOCKED: 'border-danger/40 [--tone:var(--color-danger)]',
  OUTPUT_ALTERED: 'border-warn/40 [--tone:var(--color-warn)]',
  ERROR: 'border-danger/40 [--tone:var(--color-danger)]',
}

function signalSentence(signals) {
  const names = signals.map((s) => {
    const { layers, name } = parseSignal(s)
    const label = (SIGNALS[name] ?? name).toLowerCase()
    return layers.length ? `${label} (hidden inside ${layers.map((l) => l.replace('_', ' ')).join(' then ')})` : label
  })
  return `Warning signs matched: ${names.join(', ')}.`
}

/**
 * "What this output means": the gateway result in plain English, next to the
 * technical chips. `compact` gives a one-paragraph version for lists.
 */
export default function OutputMeaning({ response, compact = false }) {
  if (!response) return null
  const { verdict, rail_path: railPath, flags = [], confidence, latency_ms: ms, matched_signals: signals = [] } = response
  const meaning = VERDICT_MEANING[verdict] ?? VERDICT_MEANING.ERROR

  if (compact) {
    return (
      <p className="flex gap-2 text-xs leading-relaxed text-fg-muted">
        <Lightbulb className="mt-0.5 size-3.5 shrink-0 text-accent" aria-hidden />
        <span>
          <span className="font-semibold text-fg-2">{meaning.headline}</span> {RAIL_MEANING[railPath] ?? ''}
        </span>
      </p>
    )
  }

  const rows = [
    railPath && RAIL_MEANING[railPath] && { term: 'Which check decided', text: RAIL_MEANING[railPath] },
    verdict === 'INPUT_BLOCKED' && { term: 'Why blocked', text: signals.length ? signalSentence(signals) : response.threat_category || 'An input safety rule stopped this message.' },
    !signals.some(s => s.startsWith('local_')) && typeof confidence === 'number' && { term: 'How sure it was', text: confidenceMeaning(confidence, verdict) },
    typeof ms === 'number' && { term: 'How long it took', text: latencyMeaning(ms) },
    verdict !== 'INPUT_BLOCKED' && signals.length > 0 && { term: 'What it noticed', text: signalSentence(signals) },
    ...flags.filter((f) => FLAG_MEANING[f]).map((f) => ({ term: 'Extra note', text: FLAG_MEANING[f] })),
  ].filter(Boolean)

  return (
    <section
      aria-label="What this output means"
      className={`glass animate-rise-in rounded-2xl border p-5 [animation-delay:200ms] ${TONE[verdict] ?? 'border-line'}`}
    >
      <p className="flex items-center gap-2 text-xs font-medium text-fg-muted">
        <Lightbulb className="size-4 text-accent" aria-hidden />
        What this output means
      </p>
      <p className="mt-2 font-display text-lg leading-snug text-fg">{meaning.headline}</p>
      <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-fg-muted">{meaning.body}</p>
      {rows.length > 0 && (
        <dl className="mt-4 grid gap-x-6 gap-y-3 border-t border-line pt-4 sm:grid-cols-2">
          {rows.map((row, i) => (
            <div key={i} className="min-w-0">
              <dt className="text-xs font-semibold text-fg-2">{row.term}</dt>
              <dd className="mt-0.5 text-sm leading-relaxed text-fg-muted">{row.text}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  )
}
