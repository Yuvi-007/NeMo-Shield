import { useEffect, useState } from 'react'
import { describeError, getHealth, scanDocument } from '../services/api'
import { SIGNALS } from '../lib/flags'

export function Elapsed() {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    const start = performance.now()
    const timer = setInterval(() => setSeconds((performance.now() - start) / 1000), 200)
    return () => clearInterval(timer)
  }, [])
  return <>Running · {seconds.toFixed(1)} s</>
}

export function GatewayTools() {
  const [health, setHealth] = useState()
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    let closed = false
    let timer
    async function refresh() {
      const data = await getHealth().catch(() => null)
      if (!closed) {
        setHealth(data)
        timer = setTimeout(refresh, 30000)
      }
    }
    refresh()
    return () => { closed = true; clearTimeout(timer) }
  }, [])

  async function scan() {
    setBusy(true)
    setError('')
    setResult(null)
    try {
      if (file.size > 64000) return setError('Choose a file up to 64 KB.')
      let text
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      } catch {
        return setError('Could not read this file. Choose UTF-8 text.')
      }
      if (!text.trim() || text.includes('\0') || [...text].length > 16000)
        return setError('Choose a non-empty text file up to 16,000 characters.')
      setResult(await scanDocument(text))
    } catch (err) {
      setError(describeError(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="glass rounded-2xl border border-line p-5 text-sm">
      <div role="status" className="flex flex-wrap gap-x-6 gap-y-2 break-all text-fg-muted">
        {!health ? (health === null ? 'Gateway unavailable · classifier status unknown' : 'Checking gateway…') : <>
          <span>Model <strong className="text-fg">{health.local_model || (health.llm === 'mock' ? 'Simulated' : health.llm)}</strong></span>
          <span>Classifier <strong className="text-accent">{health.rails_active ? 'Active' : 'Unavailable'}</strong> {health.local_classifier}</span>
          {health.detector_version && <span>Detector {health.detector_version}</span>}
        </>}
      </div>
      <details className="mt-4 border-t border-line pt-3">
        <summary className="cursor-pointer font-medium text-accent">Scan a document</summary>
        <p className="my-3 text-fg-muted">TXT, Markdown, CSV, JSON or LOG · UTF-8 · up to 16,000 characters. Scanning sends text to the gateway only. No model reply is generated.</p>
        <div className="flex flex-wrap items-center gap-3">
          <input type="file" aria-label="Text document" className="max-w-full" accept=".txt,.md,.csv,.json,.log" disabled={busy}
            onChange={e => { setFile(e.target.files[0]); setResult(null); setError('') }} />
          <button type="button" disabled={!file || busy} onClick={scan}
            className="rounded-xl border border-line px-4 py-2 font-medium text-accent disabled:opacity-50">
            {busy ? <Elapsed /> : 'Scan text'}
          </button>
        </div>
        {error && <p role="alert" className="mt-3">{error}</p>}
        {result && <div role="status" className="mt-3 space-y-2 break-words">
          <p>{result.findings.length ? 'Review these sections' : 'No warning signals detected. This does not guarantee safety.'}</p>
          {result.findings.map(f => <p key={f.section}>
            <strong>{f.action}</strong> · Characters {f.start}–{f.end} · {f.signals.map(s => SIGNALS[s] || s).join(', ') || 'Classifier decision'}
          </p>)}
          <p className="text-xs text-fg-muted">Sections checked {result.sections} · {result.latency_ms} ms · Detector {result.detector_version}</p>
        </div>}
      </details>
    </section>
  )
}
