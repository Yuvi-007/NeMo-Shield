import { useCallback, useEffect, useState } from 'react'
import { getTelemetry, onAdminKeyChange } from '../services/api'
import { useCountUp, useTilt } from '../lib/motion'
import AdminErrorBanner from './AdminErrorBanner'
import RailBreakdown from './RailBreakdown'
import { isAccessError } from '../lib/adminAccess'
import LockedState from './LockedState'
import PageIntro from './PageIntro'

// OWASP Top 10 for LLM Applications (2025). `covered` mirrors the README controls matrix:
// every category marked Partial there (LLM01, LLM02, LLM07, LLM10) has an active control.
// tests/test_api.py fails if the two disagree.
const OWASP_TOP_10 = [
  { id: 'LLM01', name: 'Prompt Injection', covered: true },
  { id: 'LLM02', name: 'Sensitive Information Disclosure', covered: true },
  { id: 'LLM03', name: 'Supply Chain', covered: false },
  { id: 'LLM04', name: 'Data and Model Poisoning', covered: false },
  { id: 'LLM05', name: 'Improper Output Handling', covered: false },
  { id: 'LLM06', name: 'Excessive Agency', covered: false },
  { id: 'LLM07', name: 'System Prompt Leakage', covered: true },
  { id: 'LLM08', name: 'Vector and Embedding Weaknesses', covered: false },
  { id: 'LLM09', name: 'Misinformation', covered: false },
  { id: 'LLM10', name: 'Unbounded Consumption', covered: true },
]

const LIVE_INTERVAL_MS = 15000

// Backend tags that do not carry an LLMxx code.
const TAG_ALIASES = { PII_LEAKAGE: 'LLM02' }

function owaspIdFor(tag) {
  return tag.match(/LLM\d{2}/)?.[0] ?? TAG_ALIASES[tag] ?? null
}

function bucketThreats(distribution = {}) {
  const counts = Object.fromEntries(OWASP_TOP_10.map((c) => [c.id, 0]))
  let other = 0
  for (const [tag, count] of Object.entries(distribution)) {
    const id = owaspIdFor(tag)
    if (id && id in counts) counts[id] += count
    else other += count
  }
  return { counts, other }
}

/** KPI slab: the number counts to its new value and the slab tilts toward the pointer. */
function Kpi({ label, value, decimals = 0, unit, detail, accent, index = 0 }) {
  const tiltRef = useTilt()
  const shown = useCountUp(value)

  return (
    <div
      ref={tiltRef}
      style={{ '--i': index }}
      className="glass tilt relative overflow-hidden rounded-2xl border border-line px-5 py-5"
    >
      <p className="text-sm text-fg-muted">{label}</p>
      <p className={`mt-3 font-display text-[2.15rem] leading-none tabular-nums ${accent ?? 'text-fg'}`}>
        {shown.toLocaleString(undefined, { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}
        {unit && <span className="ml-1.5 font-sans text-base font-normal tracking-normal text-fg-subtle">{unit}</span>}
      </p>
      {detail && <p className="mt-2 text-xs text-fg-subtle">{detail}</p>}
    </div>
  )
}

export default function Telemetry() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [updatedAt, setUpdatedAt] = useState(null)
  const [live, setLive] = useState(false)

  // State is only set in promise callbacks, so effects can call this directly.
  const load = useCallback(
    () =>
      getTelemetry()
        .then(
          (summary) => {
            setData(summary)
            setError(null)
            setUpdatedAt(new Date())
          },
          // Keep the error object: the banner picks its fallback from the status code.
          (err) => setError(err),
        )
        .finally(() => setLoading(false)),
    [],
  )

  const refresh = useCallback(() => {
    setLoading(true)
    return load()
  }, [load])

  useEffect(() => {
    load()
  }, [load])

  // Refetch as soon as an admin key is saved in the header.
  useEffect(() => onAdminKeyChange(refresh), [refresh])

  // Live mode: 4 requests/min while the tab is visible, well inside the 60/min per-IP budget.
  // The timer restarts after each load, so slow answers never pile up.
  useEffect(() => {
    if (!live || loading) return undefined
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') refresh()
    }, LIVE_INTERVAL_MS)
    return () => clearInterval(id)
  }, [live, loading, refresh])

  const total = data?.total_requests ?? 0
  const cleanPct = total ? (data.clean_requests / total) * 100 : 0
  const { counts, other } = bucketThreats(data?.threat_distribution)
  const threatTotal = Object.values(counts).reduce((a, b) => a + b, 0) + other
  const peak = Math.max(1, ...Object.values(counts), other)
  const locked = isAccessError(error)

  return (
    <div className="space-y-8">
      <PageIntro
        id="telemetry"
        kicker="GET /api/v1/telemetry"
        title="Security Telemetry"
        lead={
          <>
            A live scoreboard for your AI&rsquo;s safety: how many requests came in, how many were stopped or cleaned,
            how fast the checks are, and which kinds of attack showed up.
            {updatedAt && <span className="text-fg-subtle"> Updated {updatedAt.toLocaleTimeString()}.</span>}
          </>
        }
        what="It adds up every request in the audit ledger and turns the totals into simple numbers and bars. Switch on Live and it refreshes itself every 15 seconds."
        why="Numbers tell you whether the guardrails are working and whether they cost you speed. A sudden rise in blocked requests can mean someone is actively attacking your app."
        steps={[
          'Unlock the page with the admin key, if you have not already.',
          'Read the four cards first: total requests, share blocked, share clean, and average check time.',
          'Scroll to the OWASP list to see which known attack types were seen. Rows with “no rail” are not covered yet.',
          'Tick Live to keep the numbers updating while you test in another tab.',
        ]}
      >
        <label className="segmented cursor-pointer items-center gap-2 px-3 py-2 text-sm text-fg-muted has-[:checked]:text-fg has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-accent">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} className="accent-accent" />
          Live
          <span className="relative flex size-1.5" aria-hidden>
            {live && <span className="absolute inset-0 animate-ping rounded-full bg-ok opacity-70" />}
            <span className={`relative size-1.5 rounded-full ${live ? 'bg-ok' : 'bg-fg-faint'}`} />
          </span>
          <span className="sr-only">refresh every 15 seconds</span>
        </label>
        <button type="button" onClick={refresh} disabled={loading} className="btn-ghost px-3.5 py-2 text-sm">
          {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </PageIntro>

      {locked ? (
        <LockedState error={error} feature="Security Telemetry" onRetry={refresh} />
      ) : (
        <>

      <AdminErrorBanner error={error} onRetry={refresh} />

      <div className="stagger grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi index={0} label="Total requests" value={total} detail="Through /guard/chat" />
        <Kpi
          index={1}
          label="Block rate"
          value={data?.block_rate_pct ?? 0}
          decimals={1}
          unit="%"
          accent="text-danger-fg"
          detail={`${data?.blocked_requests ?? 0} halted at the input rail`}
        />
        <Kpi
          index={2}
          label="Clean pass"
          value={cleanPct}
          decimals={1}
          unit="%"
          accent="text-ok-fg"
          detail={`${data?.altered_requests ?? 0} passed with redaction`}
        />
        <Kpi
          index={3}
          label="Avg latency"
          value={data?.avg_latency_ms ?? 0}
          decimals={1}
          unit="ms"
          detail="End-to-end, rails included"
        />
      </div>

      {data && total > 0 && (
        <section aria-label="What these numbers mean" className="glass animate-rise-in rounded-2xl border border-accent/30 p-5 [animation-delay:360ms]">
          <p className="text-xs font-medium text-fg-muted">What these numbers mean</p>
          <p className="mt-2 max-w-3xl text-[15px] leading-relaxed text-fg-2">
            Out of <strong className="text-fg">{total}</strong> requests, <strong className="text-fg">{data.blocked_requests}</strong>{' '}
            {data.blocked_requests === 1 ? 'was an attack' : 'were attacks'} stopped before reaching the AI, and{' '}
            <strong className="text-fg">{data.altered_requests}</strong> had private data hidden from the reply. On average
            each check took <strong className="text-fg">{(data.avg_latency_ms ?? 0).toFixed(1)} ms</strong>
            {(data.avg_latency_ms ?? 0) <= 100
              ? ', quicker than a blink (about 100 ms), so users will not notice it.'
              : ', which includes the time the AI model spends writing its answer.'}
          </p>
        </section>
      )}

      <RailBreakdown data={data} />

      <section className="glass animate-rise-in rounded-2xl border border-line [animation-delay:420ms]">
        <header className="flex flex-wrap items-baseline gap-2 border-b border-line px-5 py-4">
          <h2 className="mr-auto font-display text-lg">Threats by OWASP LLM Top 10 (2025)</h2>
          <span className="text-xs text-fg-subtle tabular-nums">{threatTotal} flagged requests</span>
        </header>

        <ul className="divide-y divide-line/70">
          {OWASP_TOP_10.map((cat) => {
            const count = counts[cat.id]
            const share = threatTotal ? (count / threatTotal) * 100 : 0
            return (
              <li
                key={cat.id}
                className="grid grid-cols-[4rem_1fr] items-center gap-x-4 gap-y-1.5 px-5 py-3 transition-colors hover:bg-accent/5 sm:grid-cols-[4rem_16rem_1fr_5rem]"
              >
                <span className={`font-mono text-xs ${cat.covered ? 'text-accent' : 'text-fg-subtle'}`}>{cat.id}</span>
                <span className={`text-sm ${cat.covered ? 'text-fg-2' : 'text-fg-subtle'}`}>
                  {cat.name}
                  {!cat.covered && <span className="ml-2 text-xs text-fg-subtle">no rail</span>}
                </span>
                <div
                  className="col-span-2 h-1.5 rounded-full bg-muted sm:col-span-1"
                  role="meter"
                  aria-label={`${cat.name} share`}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={Math.round(share)}
                >
                  <div
                    className={`h-full rounded-full transition-[width] duration-700 ease-out-expo ${
                      cat.id === 'LLM02'
                        ? 'bg-warn shadow-[0_0_12px_-1px_var(--color-warn)]'
                        : 'bg-danger shadow-[0_0_12px_-1px_var(--color-danger)]'
                    }`}
                    style={{ width: `${(count / peak) * 100}%` }}
                  />
                </div>
                <span className="hidden text-right font-mono text-xs text-fg-muted tabular-nums sm:block">
                  {count} <span className="text-fg-subtle">· {share.toFixed(0)}%</span>
                </span>
              </li>
            )
          })}
        </ul>

        {other > 0 && (
          <p className="border-t border-line px-4 py-2.5 text-xs text-fg-subtle">
            {other} flagged requests carry a tag outside the OWASP list.
          </p>
        )}
        {!loading && threatTotal === 0 && !error && (
          <p className="border-t border-line px-4 py-3 text-sm text-fg-subtle">
            No attacks recorded yet. Open the Live Playground, run the Prompt Injection attack, then come back and press
            Refresh to see it counted here.
          </p>
        )}
      </section>
        </>
      )}
    </div>
  )
}
