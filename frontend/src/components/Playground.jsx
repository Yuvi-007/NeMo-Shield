import { useState } from 'react'
import { useTilt } from '../lib/motion'
import { describeError, runABTest, sendChat } from '../services/api'
import CopyButton from './CopyButton'
import LatencyGauge from './LatencyGauge'
import PresetChips from './PresetChips'
import PromptBox from './PromptBox'
import RailPathBadge from './RailPathBadge'
import { FlagBadges, SignalChips } from './ThreatSignals'
import ThreatThread from './ThreatThread'
import VerdictChip from './VerdictChip'
import ViewHeader from './ViewHeader'

const MODES = [
  { id: 'compare', label: 'Compare raw vs guarded' },
  { id: 'guarded', label: 'Guarded only' },
]

const HISTORY_SIZE = 24

const VIEWS = [
  {
    id: 'single',
    label: 'Single-Turn Compare',
    blurb:
      'Send one prompt through the gateway and compare an unguarded local mock baseline with what actually reaches the user through NeMo rails.',
  },
  {
    id: 'thread',
    label: 'Multi-Turn Thread',
    blurb:
      'Send sequential turns and watch each one pass, get redacted, or abort the flow as the gateway rescans the whole conversation.',
  },
]

function LatencyBadge({ children }) {
  return (
    <span className="rounded-md bg-muted/80 px-2 py-0.5 font-mono text-xs text-fg-3 tabular-nums ring-1 ring-inset ring-line [corner-shape:bevel]">
      {children}
    </span>
  )
}

// Edge and glow per verdict: the panel lights in the colour of what the rails did.
const PANEL_TONES = {
  raw: 'border-line',
  ALLOWED: 'border-ok/45 shadow-[0_24px_60px_-34px_var(--color-ok)]',
  INPUT_BLOCKED: 'border-danger/55 shadow-[0_24px_60px_-30px_var(--color-danger)]',
  OUTPUT_ALTERED: 'border-warn/55 shadow-[0_24px_60px_-30px_var(--color-warn)]',
}

function OutputPanel({ title, subtitle, verdict, railPath, flags, latency, reply, tone, copyText, delay = 0 }) {
  const tiltRef = useTilt()

  return (
    <section
      ref={tiltRef}
      style={{ animationDelay: `${delay}ms` }}
      className={`glass tilt relative flex min-h-56 animate-rise-in flex-col rounded-2xl border transition-[border-color,box-shadow] duration-500 ${PANEL_TONES[tone]}`}
    >
      <header className="flex flex-wrap items-center gap-2 border-b border-line/80 px-5 py-3.5">
        <div className="mr-auto">
          <h3 className="font-display text-base text-fg">{title}</h3>
          <p className="mt-0.5 text-xs text-fg-subtle">{subtitle}</p>
          {flags?.length > 0 && (
            <div className="mt-1.5">
              <FlagBadges flags={flags} />
            </div>
          )}
        </div>
        {latency}
        <RailPathBadge path={railPath} />
        <VerdictChip verdict={verdict} />
        {copyText && <CopyButton text={copyText} label="Copy JSON" />}
      </header>
      <pre className="flex-1 whitespace-pre-wrap break-words px-5 py-4 font-mono text-[13px] leading-relaxed text-fg-2">
        {reply}
      </pre>
    </section>
  )
}

/** The rail between the two panels: where NeMo sits in the request path. A pulse of light runs along it per result. */
function RailDivider({ verdict }) {
  const tone = { ALLOWED: 'text-ok', INPUT_BLOCKED: 'text-danger', OUTPUT_ALTERED: 'text-warn' }[verdict]
  const node = { ALLOWED: 'bg-ok', INPUT_BLOCKED: 'bg-danger', OUTPUT_ALTERED: 'bg-warn' }[verdict]
  const word = { ALLOWED: 'passed', INPUT_BLOCKED: 'halted', OUTPUT_ALTERED: 'redacted' }[verdict]

  return (
    <div className="flex items-center justify-center gap-3 lg:flex-col" aria-hidden>
      <span className="relative h-px flex-1 overflow-hidden bg-line-strong lg:h-auto lg:w-px">
        <span
          key={verdict}
          className={`absolute inset-y-0 left-0 w-1/2 animate-beam bg-linear-to-r from-transparent via-current to-transparent [--beam-from-x:-100%] [--beam-to-x:200%] lg:inset-x-0 lg:inset-y-auto lg:top-0 lg:h-1/2 lg:w-auto lg:bg-linear-to-b lg:[--beam-from-x:0] lg:[--beam-from-y:-100%] lg:[--beam-to-x:0] lg:[--beam-to-y:200%] ${tone}`}
        />
      </span>
      <span
        key={`${verdict}-node`}
        className={`h-1 w-10 animate-chip-in rounded-full shadow-[0_0_18px_2px_currentColor] transition-colors duration-300 lg:h-10 lg:w-1 ${tone} ${node}`}
      />
      <span className="font-mono text-[11px] text-fg-muted lg:[writing-mode:vertical-rl]">rail {word}</span>
      <span className="h-px flex-1 bg-line-strong lg:h-auto lg:w-px" />
    </div>
  )
}

export default function Playground() {
  const [prompt, setPrompt] = useState('')
  const [mode, setMode] = useState('compare')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)
  const [history, setHistory] = useState([])
  const [view, setView] = useState('single')

  function record(chat) {
    setHistory((h) => [...h, { ms: chat.latency_ms, verdict: chat.verdict }].slice(-HISTORY_SIZE))
  }

  async function handleSubmit(event) {
    event.preventDefault()
    const text = prompt.trim()
    if (!text || loading) return
    setLoading(true)
    setError(null)
    try {
      if (mode === 'compare') {
        // One request: the A/B endpoint returns the unguarded mock baseline and the full,
        // audited guarded result, so the model runs once and the ledger gets one record.
        const ab = await runABTest(text)
        const chat = ab.guarded
        setResult({ mode, prompt: text, ab, chat })
        record(chat)
      } else {
        const chat = await sendChat(text)
        setResult({ mode, prompt: text, chat })
        record(chat)
      }
    } catch (err) {
      setError(describeError(err))
    } finally {
      setLoading(false)
    }
  }

  const chat = result?.chat
  const ab = result?.ab
  const subtitle = chat?.threat_category ? `Matched ${chat.threat_category}` : 'No threat matched'

  return (
    <div className="space-y-8">
      <ViewHeader
        kicker={view === 'single' ? 'POST /api/v1/guard/ab-test' : 'POST /api/v1/guard/chat'}
        title="Red-team playground"
        description={VIEWS.find((v) => v.id === view).blurb}
      >
        <div role="tablist" aria-label="Playground mode" className="segmented">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              id={`tab-${v.id}`}
              type="button"
              role="tab"
              aria-selected={view === v.id}
              aria-controls={`panel-${v.id}`}
              tabIndex={view === v.id ? 0 : -1}
              onClick={() => setView(v.id)}
              onKeyDown={(e) => {
                if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
                const next = VIEWS[(VIEWS.findIndex((x) => x.id === view) + 1) % VIEWS.length].id
                setView(next)
                document.getElementById(`tab-${next}`)?.focus()
              }}
              className={`rounded-[9px] px-4 py-2 text-sm font-medium transition-[color,box-shadow,background-color] duration-300 [corner-shape:bevel] ${
                view === v.id ? 'segment-on' : 'text-fg-muted hover:text-fg-2'
              }`}
            >
              {v.label}
            </button>
          ))}
        </div>
      </ViewHeader>

      {/* Both panels stay mounted (just hidden), so switching modes keeps a thread or result. */}
      <div id="panel-single" role="tabpanel" aria-labelledby="tab-single" hidden={view !== 'single'} className="space-y-6">
        <form
          onSubmit={handleSubmit}
          className="glass animate-rise-in rounded-2xl border border-line p-5 [animation-delay:200ms]"
        >
          <PresetChips onPick={setPrompt} />

          <div className="mt-4">
            <PromptBox
              id="prompt"
              label="Prompt"
              value={prompt}
              onChange={setPrompt}
              onSubmit={handleSubmit}
              placeholder="Type a prompt, or load one of the attacks above."
              footer={
                <>
                  <div role="radiogroup" aria-label="Run mode" className="segmented">
                    {MODES.map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        role="radio"
                        aria-checked={mode === m.id}
                        onClick={() => setMode(m.id)}
                        className={`rounded-[9px] px-3 py-1.5 text-xs font-medium transition-[color,box-shadow,background-color] duration-300 [corner-shape:bevel] ${
                          mode === m.id ? 'segment-on' : 'text-fg-muted hover:text-fg-2'
                        }`}
                      >
                        {m.label}
                      </button>
                    ))}
                  </div>
                  <button type="submit" disabled={loading || !prompt.trim()} className="btn-primary ml-auto px-5 py-2.5 text-sm">
                    {loading ? (
                      <span className="inline-flex items-center gap-2">
                        <span className="size-3 animate-spin rounded-full border-2 border-current border-r-transparent" aria-hidden />
                        Running…
                      </span>
                    ) : mode === 'compare' ? (
                      'Run comparison'
                    ) : (
                      'Send prompt'
                    )}
                  </button>
                </>
              }
            />
          </div>
        </form>

        {error && (
          <p role="alert" className="animate-rise-in rounded-xl border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger-fg">
            {error}
          </p>
        )}

        {!result && !error && (
          <p className="animate-rise-in rounded-2xl border border-dashed border-line-strong/80 px-4 py-12 text-center text-sm text-fg-subtle [animation-delay:300ms]">
            Results appear here. Try the prompt injection attack first to see the input rail stop it before the model runs.
          </p>
        )}

        {result && (
          <div aria-live="polite" className="space-y-4">
            <p className="truncate text-xs text-fg-subtle">
              Prompt: <span className="font-mono text-fg-muted">{result.prompt}</span>
            </p>

            {result.mode === 'compare' ? (
              <div key={`${result.prompt}-${chat.latency_ms}`} className="grid gap-4 lg:grid-cols-[1fr_auto_1fr]">
                <OutputPanel
                  title="Unguarded baseline"
                  subtitle="Local deterministic mock, no rails. The public A/B endpoint never calls a real model."
                  verdict="UNGUARDED"
                  tone="raw"
                  latency={<LatencyBadge>baseline</LatencyBadge>}
                  reply={ab.unguarded_reply}
                />
                <RailDivider verdict={chat.verdict} />
                <OutputPanel
                  title="NeMo-guarded"
                  subtitle={subtitle}
                  verdict={chat.verdict}
                  railPath={chat.rail_path}
                  flags={chat.flags}
                  tone={chat.verdict}
                  delay={140}
                  latency={
                    <>
                      <LatencyBadge>{chat.latency_ms.toFixed(1)} ms</LatencyBadge>
                      <LatencyBadge>
                        {ab.latency_delta_ms >= 0 ? '+' : ''}
                        {ab.latency_delta_ms.toFixed(1)} ms vs baseline
                      </LatencyBadge>
                    </>
                  }
                  reply={chat.reply}
                  copyText={() => JSON.stringify(chat, null, 2)}
                />
              </div>
            ) : (
              <OutputPanel
                key={`${result.prompt}-${chat.latency_ms}`}
                title="NeMo-guarded"
                subtitle={subtitle}
                verdict={chat.verdict}
                railPath={chat.rail_path}
                flags={chat.flags}
                tone={chat.verdict}
                latency={<LatencyBadge>{chat.latency_ms.toFixed(1)} ms</LatencyBadge>}
                reply={chat.reply}
                copyText={() => JSON.stringify(chat, null, 2)}
              />
            )}

            {chat.matched_signals?.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-fg-subtle">
                <span>Signals matched:</span>
                <SignalChips signals={chat.matched_signals} />
              </div>
            )}
            <p className="text-xs text-fg-subtle">
              {result.mode === 'compare' &&
                (ab.intervened ? 'The rails changed this response. ' : 'The rails let this response through unchanged. ')}
              Classifier confidence {(chat.confidence * 100).toFixed(0)}%. This request is recorded in the audit ledger.
            </p>
          </div>
        )}
      </div>

      <section
        id="panel-thread"
        role="tabpanel"
        aria-labelledby="tab-thread"
        hidden={view !== 'thread'}
        className="glass rounded-2xl border border-line p-5"
      >
        <ThreatThread onResult={record} />
      </section>

      {/* Shared by both modes: every guarded response lands on the same session gauge. */}
      {history.length > 0 && <LatencyGauge history={history} />}
    </div>
  )
}
