import { useState } from 'react'
import inputRailsSource from '../../../config/rails/input_rails.co?raw'
import outputRailsSource from '../../../config/rails/output_rails.co?raw'
import ViewHeader from './ViewHeader'

const FILES = [
  {
    id: 'input',
    name: 'input_rails.co',
    summary: 'Runs before the model. Pattern detectors and a weighted classifier can abort the request.',
    source: inputRailsSource,
  },
  {
    id: 'output',
    name: 'output_rails.co',
    summary:
      'Runs after the model. 17 detectors, one per masker rule, catch API keys, tokens, passwords, connection strings, cards, phones, SSNs, and emails before the reply is sent.',
    source: outputRailsSource,
  },
]

const KEYWORDS = new Set(['flow', 'if', 'elif', 'else', 'await', 'global', 'import', 'abort', 'or', 'and', 'not', 'match', 'send', 'return'])

// Tokens: comment | string | $variable | identifier | anything else.
const TOKEN = /(#.*$)|("(?:[^"\\]|\\.)*")|(\$[A-Za-z_]\w*)|([A-Za-z_]\w*)|([^#"$A-Za-z_]+)/g

function highlightLine(line) {
  const parts = []
  let match
  let afterFlow = false
  TOKEN.lastIndex = 0
  while ((match = TOKEN.exec(line)) !== null) {
    const [text, comment, string, variable, word] = match
    let cls = 'text-fg-3'
    if (comment) cls = 'text-fg-subtle italic'
    else if (string) cls = 'text-ok-fg'
    else if (variable) cls = 'text-warn-fg'
    else if (word && KEYWORDS.has(word)) cls = 'text-accent font-medium'
    else if (word && afterFlow) cls = 'text-violet-700 dark:text-violet-300'
    else if (word && /Action$/.test(word)) cls = 'text-rose-700 dark:text-rose-300'
    if (word === 'flow') afterFlow = true
    else if (variable) afterFlow = false
    parts.push(
      <span key={match.index} className={cls}>
        {text}
      </span>,
    )
  }
  return parts
}

function CodeView({ source }) {
  const lines = source.replace(/\s+$/, '').split('\n')
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse font-mono text-[12.5px] leading-6">
        <tbody>
          {lines.map((line, i) => (
            <tr key={i} className="transition-colors hover:bg-accent/5">
              <td className="w-12 select-none pr-4 text-right align-top text-fg-subtle tabular-nums">{i + 1}</td>
              <td className="whitespace-pre pr-6">{highlightLine(line)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const PIPELINE = [
  {
    title: 'Input rail evaluates the prompt',
    body: 'Colang flows run three regex detectors (instruction override, jailbreak personas, system prompt extraction), then ClassifyThreatAction scores multi-signal attacks. Base64 and hex payloads that decode to text are rescanned with the same signals.',
    tone: 'bg-accent text-accent',
  },
  {
    title: 'A match aborts the flow',
    body: 'The block flow sends a fixed refusal and calls abort. The LLM is never invoked, so a blocked prompt costs no tokens and cannot leak anything.',
    tone: 'bg-danger text-danger',
  },
  {
    title: 'Clean prompts reach the model',
    body: 'Only prompts that pass every input check are forwarded to the LLM. The same input always produces the same verdict.',
    tone: 'bg-ok text-ok',
  },
  {
    title: 'Output rail redacts before delivery',
    body: 'mask_pii_output runs one detector per masker rule (the same regexes, kept in sync by a test) and rewrites $bot_message through MaskSensitiveEntitiesAction. The gateway then re-masks the reply as a safety net.',
    tone: 'bg-warn text-warn',
  },
]

export default function PolicyHub() {
  const [active, setActive] = useState('input')
  const file = FILES.find((f) => f.id === active)

  return (
    <div className="space-y-10">
      <ViewHeader
        kicker="config/rails/*.co"
        title="Policy hub"
        description={
          <p>
            The Colang 2.0 flows enforced on every request, loaded from{' '}
            <span className="font-mono text-fg-3">config/rails</span>.
          </p>
        }
      />

      <section className="glass animate-rise-in overflow-hidden rounded-2xl border border-line [animation-delay:240ms]">
        <div role="tablist" aria-label="Colang files" className="flex border-b border-line">
          {FILES.map((f) => {
            const selected = f.id === active
            return (
              <button
                key={f.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setActive(f.id)}
                className={`relative border-r border-line px-5 py-3 font-mono text-xs transition-colors duration-300 ${
                  selected ? 'bg-canvas/70 text-fg' : 'text-fg-muted hover:text-fg-2'
                }`}
              >
                {f.name}
                {selected && <span className="nav-rail animate-chip-in [--w:100%]" aria-hidden />}
              </button>
            )
          })}
        </div>
        <p className="border-b border-line px-5 py-3 text-sm text-fg-muted">{file.summary}</p>
        <div role="tabpanel" key={file.id} className="animate-rise-in bg-canvas/70 py-4">
          <CodeView source={file.source} />
        </div>
      </section>

      <section>
        <h2 className="font-display text-2xl">How a request moves through the rails</h2>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Every decision is made by deterministic code paths, not by asking the model to police itself.
        </p>
        <ol className="stagger relative mt-6 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {PIPELINE.map((step, i) => (
            <li key={step.title} style={{ '--i': i }} className="glass relative rounded-2xl border border-line px-5 pb-5 pt-4">
              <span className="flex items-center gap-2.5 font-mono text-xs text-fg-subtle">
                <span className={`size-2 rounded-full shadow-[0_0_10px_1px_currentColor] ${step.tone}`} aria-hidden />
                Step {i + 1}
              </span>
              <h3 className="mt-3 font-display text-base leading-snug text-fg">{step.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-fg-muted">{step.body}</p>
              {/* Light rail to the next stage. */}
              {i < PIPELINE.length - 1 && (
                <span
                  className="pointer-events-none absolute -right-4 top-[1.55rem] hidden h-px w-4 bg-accent/70 shadow-[0_0_8px_var(--color-accent)] xl:block"
                  aria-hidden
                />
              )}
            </li>
          ))}
        </ol>
      </section>
    </div>
  )
}
