import { Monitor, Moon, Sun } from 'lucide-react'
import { useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react'
import { getAdminKey, getAuthStatus, getHealth, setAdminKey, subscribeAuthStatus } from '../services/api'
import { getThemePreference, setThemePreference, subscribeTheme } from '../theme'
import { TABS } from '../tabs'
import { ADMIN_KEY_INPUT_ID } from './Toaster'

const THEME_OPTIONS = [
  { id: 'light', label: 'Light theme', Icon: Sun },
  { id: 'dark', label: 'Dark theme', Icon: Moon },
  { id: 'system', label: 'Match system theme', Icon: Monitor },
]

function ThemeToggle() {
  const preference = useSyncExternalStore(subscribeTheme, getThemePreference)

  return (
    <div role="radiogroup" aria-label="Color theme" className="segmented">
      {THEME_OPTIONS.map(({ id, label, Icon }) => {
        const active = preference === id
        return (
          <button
            key={id}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={label}
            title={label}
            onClick={() => setThemePreference(id)}
            className={`rounded-[9px] p-1.5 transition-[color,box-shadow,background-color] duration-300 [corner-shape:bevel] ${
              active ? 'segment-on' : 'text-fg-subtle hover:text-fg-2'
            }`}
          >
            <Icon className="size-3.5" aria-hidden />
          </button>
        )
      })}
    </div>
  )
}

/** Shield with a lit horizontal rail: the gateway standing across the request path. */
function ShieldMark() {
  return (
    <span className="relative grid size-9 place-items-center rounded-[10px] bg-accent/10 ring-1 ring-inset ring-accent/40 [corner-shape:bevel]">
      <svg viewBox="0 0 24 24" className="size-5 text-accent" aria-hidden>
        <path d="M12 2.5 4 5.5v6c0 4.6 3.3 8.6 8 10 4.7-1.4 8-5.4 8-10v-6l-8-3Z" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M6.5 12h11" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        <path d="M12 7.5v9" stroke="currentColor" strokeWidth="1.5" strokeOpacity=".4" />
      </svg>
      <span className="pointer-events-none absolute inset-0 rounded-[inherit] opacity-[var(--glow)] shadow-[0_0_18px_-4px_var(--color-accent)]" />
    </span>
  )
}

// Session-only admin key entry for /telemetry and /audit/logs. Never bundled.
// Saved on Enter or blur, not per keystroke: each save triggers a refetch, and
// partial keys would only produce 401s and burn the per-IP rate-limit budget.
const KEY_STATES = {
  accepted: { dot: 'text-ok-fg', ring: 'border-line-strong', text: 'Admin key accepted' },
  rejected: { dot: 'text-danger-fg', ring: 'border-danger/70', text: 'Admin key rejected (401)' },
  missing: { dot: 'text-warn-fg', ring: 'border-warn/70', text: 'Admin key required (401)' },
  unconfigured: { dot: 'text-warn-fg', ring: 'border-line-strong', text: 'Admin API disabled on the backend (503)' },
  locked: { dot: 'text-danger-fg', ring: 'border-danger/70', text: 'Admin access locked after repeated failed keys (429)' },
}

function AdminKeyField() {
  const [value, setValue] = useState(getAdminKey)
  const status = useSyncExternalStore(subscribeAuthStatus, getAuthStatus)
  const state = KEY_STATES[status]

  const save = () => {
    setAdminKey(value)
    setValue(getAdminKey())
  }

  return (
    <label className="inline-flex items-center gap-2 text-fg-muted">
      <span className="hidden md:inline">Admin key</span>
      {state && (
        <span className={state.dot} title={state.text} aria-hidden>
          ●
        </span>
      )}
      {state && <span className="sr-only">{state.text}</span>}
      <input
        id={ADMIN_KEY_INPUT_ID}
        aria-invalid={status === 'rejected' || status === 'missing' ? true : undefined}
        type="password"
        autoComplete="off"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onBlur={save}
        onKeyDown={(e) => {
          if (e.key === 'Enter') save()
        }}
        title="Press Enter to apply"
        placeholder="X-Admin-Key"
        aria-label="Admin key"
        className={`well w-32 rounded-lg px-2.5 py-1.5 font-mono text-[11px] text-fg-2 placeholder:text-fg-faint [corner-shape:bevel] ${state?.ring ?? ''}`}
      />
    </label>
  )
}

/** Tab strip with one lit rail that glides to the active tab. */
function Tabs({ activeTab, onTabChange }) {
  const listRef = useRef(null)
  const railRef = useRef(null)

  // Position the rail from the DOM directly: no state, so no extra render.
  useLayoutEffect(() => {
    const list = listRef.current
    const rail = railRef.current
    if (!list || !rail) return undefined
    let live = true
    const place = () => {
      const active = live && list.querySelector('[aria-current="page"]')
      if (!active) return
      rail.style.setProperty('--x', `${active.offsetLeft}px`)
      rail.style.setProperty('--w', `${active.offsetWidth}px`)
    }
    place()
    const observer = new ResizeObserver(place)
    observer.observe(list)
    // Webfonts change tab widths once they load.
    document.fonts?.ready.then(place)
    return () => {
      live = false
      observer.disconnect()
    }
  }, [activeTab])

  return (
    <nav
      ref={listRef}
      className="relative flex w-full gap-1 overflow-x-auto overflow-y-hidden pb-px [scrollbar-width:none]"
      aria-label="Console views"
    >
      {TABS.map((tab) => {
        const active = tab.id === activeTab
        return (
          <button
            key={tab.id}
            type="button"
            onClick={() => onTabChange(tab.id)}
            aria-current={active ? 'page' : undefined}
            className={`whitespace-nowrap px-3.5 py-3 text-sm font-medium transition-colors duration-300 ${
              active ? 'text-fg' : 'text-fg-muted hover:text-fg-2'
            }`}
          >
            {tab.label}
          </button>
        )
      })}
      <span ref={railRef} className="nav-rail" aria-hidden />
    </nav>
  )
}

export default function Navigation({ activeTab, onTabChange }) {
  const [online, setOnline] = useState(null)

  useEffect(() => {
    let cancelled = false
    const check = () =>
      getHealth()
        .then((h) => !cancelled && setOnline(h?.status === 'healthy'))
        .catch(() => !cancelled && setOnline(false))
    check()
    const id = setInterval(check, 15000)
    return () => {
      cancelled = true
      clearInterval(id)
    }
  }, [])

  const status =
    online === null
      ? { text: 'Checking', dot: 'bg-fg-muted', ring: 'ring-fg-subtle/30 text-fg-3' }
      : online
        ? { text: 'Online', dot: 'bg-ok', ring: 'ring-ok/30 text-ok-fg' }
        : { text: 'Offline', dot: 'bg-danger', ring: 'ring-danger/30 text-danger-fg' }

  return (
    <header className="sticky top-0 z-20 px-3 pt-3 sm:px-5">
      <div className="glass mx-auto max-w-7xl animate-rise-in rounded-2xl border border-line/80 px-4 sm:px-5">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3 pt-3.5">
          <div className="flex items-center gap-3">
            <ShieldMark />
            <div className="leading-none">
              <span className="font-display text-[1.15rem] text-fg">NeMo-Shield</span>
              <span className="mt-1 hidden text-xs text-fg-subtle sm:block">Guardrails console</span>
            </div>
          </div>

          <div className="ml-auto flex flex-wrap items-center gap-2 text-xs">
            <AdminKeyField />
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 ring-1 ring-inset ${status.ring}`}
              role="status"
            >
              <span className="relative flex size-1.5" aria-hidden>
                {online && <span className={`absolute inset-0 animate-ping rounded-full opacity-60 ${status.dot}`} />}
                <span className={`relative size-1.5 rounded-full ${status.dot}`} />
              </span>
              {status.text}
            </span>
            <span className="hidden rounded-full px-2.5 py-1 font-mono text-[11px] text-fg-3 ring-1 ring-inset ring-line-strong sm:inline">
              NeMo 0.24 <span className="text-fg-subtle">/</span> Colang 2.x
            </span>
            <ThemeToggle />
          </div>
        </div>

        <Tabs activeTab={activeTab} onTabChange={onTabChange} />
      </div>
    </header>
  )
}
