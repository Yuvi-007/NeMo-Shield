import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import ViewHeader from './ViewHeader'

const STORAGE_PREFIX = 'nemo-shield-guide-hidden:'

function readHidden(id) {
  try {
    return localStorage.getItem(STORAGE_PREFIX + id) === '1'
  } catch {
    return false
  }
}

/**
 * Page opening shared by every feature page: the title block, then a
 * beginner guide answering what this page does, why it matters and how to use
 * it. The guide can be folded away; the choice is remembered per page.
 */
export default function PageIntro({ id, kicker, title, lead, what, why, steps, children }) {
  const [hidden, setHidden] = useState(() => readHidden(id))

  const toggle = () => {
    const next = !hidden
    setHidden(next)
    try {
      localStorage.setItem(STORAGE_PREFIX + id, next ? '1' : '0')
    } catch {
      // Storage blocked: the choice lasts for this visit only.
    }
  }

  return (
    <div className="space-y-6">
      <ViewHeader kicker={kicker} title={title} description={<p>{lead}</p>}>
        {children}
      </ViewHeader>

      <section aria-label="Beginner guide" className="animate-rise-in [animation-delay:280ms]">
        <button
          type="button"
          onClick={toggle}
          aria-expanded={!hidden}
          aria-controls={`guide-${id}`}
          className="inline-flex items-center gap-1.5 rounded-md text-xs font-medium text-fg-muted transition-colors hover:text-fg-2"
        >
          <ChevronDown className={`size-3.5 transition-transform duration-300 ${hidden ? '-rotate-90' : ''}`} aria-hidden />
          {hidden ? 'Show the beginner guide' : 'New here? Read this first'}
        </button>
        {!hidden && (
          <div id={`guide-${id}`} className="stagger mt-3 grid gap-3 md:grid-cols-3">
            <div style={{ '--i': 0 }} className="glass rounded-2xl border border-line p-5">
              <h2 className="font-display text-sm text-fg">What this page does</h2>
              <p className="mt-2 text-sm leading-relaxed text-fg-muted">{what}</p>
            </div>
            <div style={{ '--i': 1 }} className="glass rounded-2xl border border-line p-5">
              <h2 className="font-display text-sm text-fg">Why it matters</h2>
              <p className="mt-2 text-sm leading-relaxed text-fg-muted">{why}</p>
            </div>
            <div style={{ '--i': 2 }} className="glass rounded-2xl border border-accent/30 p-5">
              <h2 className="font-display text-sm text-fg">How to use it</h2>
              <ol className="mt-2 space-y-2 text-sm leading-relaxed text-fg-muted">
                {steps.map((step, i) => (
                  <li key={i} className="flex gap-2.5">
                    <span className="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-accent/15 font-mono text-[11px] font-semibold text-accent">
                      {i + 1}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        )}
      </section>
    </div>
  )
}
