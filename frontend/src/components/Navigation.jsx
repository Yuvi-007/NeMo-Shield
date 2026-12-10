import { ChevronDown, KeyRound, LockKeyhole, Menu, Monitor, Moon, Sun, X } from 'lucide-react'
import { useEffect, useId, useRef, useState, useSyncExternalStore } from 'react'
import { onOpenAdminKey } from '../lib/adminAccess'
import { Link, usePath } from '../lib/router'
import { FEATURES } from '../routes'
import { getAdminKey, getAuthStatus, getHealth, setAdminKey, subscribeAuthStatus } from '../services/api'
import { getThemePreference, setThemePreference, subscribeTheme } from '../theme'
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
export function ShieldMark({ className = 'size-9' }) {
  return (
    <span
      className={`relative grid shrink-0 place-items-center rounded-[10px] bg-accent/10 ring-1 ring-inset ring-accent/40 [corner-shape:bevel] ${className}`}
    >
      <svg viewBox="0 0 24 24" className="size-[55%] text-accent" aria-hidden>
        <path d="M12 2.5 4 5.5v6c0 4.6 3.3 8.6 8 10 4.7-1.4 8-5.4 8-10v-6l-8-3Z" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M6.5 12h11" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        <path d="M12 7.5v9" stroke="currentColor" strokeWidth="1.5" strokeOpacity=".4" />
      </svg>
      <span className="pointer-events-none absolute inset-0 rounded-[inherit] opacity-[var(--glow)] shadow-[0_0_18px_-4px_var(--color-accent)]" />
    </span>
  )
}

/** Closes a disclosure on Escape or a click outside `ref`. */
function useDismiss(open, setOpen, ref) {
  useEffect(() => {
    if (!open) return undefined
    const onKey = (e) => {
      if (e.key === 'Escape') setOpen(false)
    }
    const onPointer = (e) => {
      if (!ref.current?.contains(e.target)) setOpen(false)
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('pointerdown', onPointer)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('pointerdown', onPointer)
    }
  }, [open, setOpen, ref])
}

const PANEL = 'glass bg-surface! absolute z-30 mt-3 animate-rise-in rounded-2xl border border-line p-2 shadow-2xl [animation-duration:350ms]'

function FeaturesMenu({ path }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  const id = useId()
  useDismiss(open, setOpen, ref)
  const active = FEATURES.some((f) => f.path === path)

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        className={`relative inline-flex items-center gap-1 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
          active || open ? 'text-fg' : 'text-fg-muted hover:text-fg-2'
        }`}
      >
        Features
        <ChevronDown className={`size-3.5 transition-transform duration-300 ${open ? 'rotate-180' : ''}`} aria-hidden />
        {active && <span className="nav-rail [--w:100%]" aria-hidden />}
      </button>
      {open && (
        <div id={id} className={`${PANEL} left-0 w-[26rem]`}>
          <ul className="grid gap-1">
            {FEATURES.map(({ path: to, label, blurb, Icon, admin }) => (
              <li key={to}>
                <Link
                  to={to}
                  onClick={() => setOpen(false)}
                  aria-current={path === to ? 'page' : undefined}
                  className="group flex gap-3 rounded-xl px-3 py-2.5 transition-colors hover:bg-accent/8 aria-[current=page]:bg-accent/10"
                >
                  <span className="mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg bg-accent/10 text-accent ring-1 ring-inset ring-accent/30 [corner-shape:bevel]">
                    <Icon className="size-4" aria-hidden />
                  </span>
                  <span className="min-w-0">
                    <span className="flex items-center gap-2 text-sm font-semibold text-fg">
                      {label}
                      {admin && (
                        <span className="inline-flex items-center gap-1 rounded-full px-1.5 py-px text-[10px] font-medium text-fg-subtle ring-1 ring-inset ring-line-strong">
                          <LockKeyhole className="size-2.5" aria-hidden /> Admin key
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 block text-xs leading-relaxed text-fg-muted">{blurb}</span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

// Session-only admin key for /telemetry and /audit/logs. Never bundled.
// Saved on Enter, blur or the Save button, not per keystroke: each save triggers
// a refetch, and partial keys would only burn the per-IP rate-limit budget.
const KEY_STATES = {
  accepted: { dot: 'bg-ok', ring: 'border-line-strong', text: 'Admin key accepted', short: 'Unlocked' },
  rejected: { dot: 'bg-danger', ring: 'border-danger/70', text: 'Admin key rejected (401)', short: 'Key rejected' },
  missing: { dot: 'bg-warn', ring: 'border-warn/70', text: 'Admin key required (401)', short: 'Key needed' },
  unconfigured: { dot: 'bg-warn', ring: 'border-line-strong', text: 'Admin API disabled on the backend (503)', short: 'Admin off' },
  locked: { dot: 'bg-danger', ring: 'border-danger/70', text: 'Admin access locked after repeated failed keys (429)', short: 'Locked' },
}

function AdminAccess() {
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState(getAdminKey)
  const status = useSyncExternalStore(subscribeAuthStatus, getAuthStatus)
  const state = KEY_STATES[status]
  const ref = useRef(null)
  const inputRef = useRef(null)
  const id = useId()
  useDismiss(open, setOpen, ref)

  // Toasts and locked pages ask for the key: open the popover and focus the field.
  useEffect(
    () =>
      onOpenAdminKey(() => {
        setOpen(true)
        setTimeout(() => {
          inputRef.current?.focus()
          inputRef.current?.select()
        }, 30)
      }),
    [],
  )

  const save = () => {
    setAdminKey(value)
    setValue(getAdminKey())
  }

  const label = state?.short ?? (getAdminKey() ? 'Admin' : 'Admin access')

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        title={state?.text ?? 'Unlock Telemetry and the Audit Ledger'}
        className="btn-ghost inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs"
      >
        <KeyRound className="size-3.5" aria-hidden />
        <span className="hidden sm:inline">{label}</span>
        {state && <span className={`size-1.5 rounded-full ${state.dot}`} aria-hidden />}
        {state && <span className="sr-only">{state.text}</span>}
      </button>
      {open && (
        <div id={id} className={`${PANEL} right-0 w-80 p-4`}>
          <p className="font-display text-sm text-fg">Admin access</p>
          <p className="mt-1.5 text-xs leading-relaxed text-fg-muted">
            Telemetry and the Audit Ledger show real usage data, so they are private. Paste the{' '}
            <span className="font-mono text-fg-3">ADMIN_API_KEY</span> configured on your NeMo-Shield backend. It is kept
            only for this browser tab and never saved to disk.
          </p>
          <label htmlFor={ADMIN_KEY_INPUT_ID} className="mt-3 block text-xs font-medium text-fg-2">
            Admin key
          </label>
          <div className="mt-1.5 flex gap-2">
            <input
              ref={inputRef}
              id={ADMIN_KEY_INPUT_ID}
              aria-invalid={status === 'rejected' || status === 'missing' ? true : undefined}
              aria-describedby={`${id}-status`}
              type="password"
              autoComplete="off"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              onBlur={save}
              onKeyDown={(e) => {
                if (e.key === 'Enter') save()
              }}
              placeholder="X-Admin-Key"
              className={`well min-w-0 flex-1 rounded-lg px-2.5 py-2 font-mono text-xs text-fg-2 placeholder:text-fg-subtle [corner-shape:bevel] ${state?.ring ?? ''}`}
            />
            <button type="button" onClick={save} className="btn-primary px-3 py-2 text-xs">
              Save
            </button>
          </div>
          <p id={`${id}-status`} role="status" className="mt-2 flex items-center gap-1.5 text-xs text-fg-subtle">
            {state ? (
              <>
                <span className={`size-1.5 rounded-full ${state.dot}`} aria-hidden /> {state.text}
              </>
            ) : (
              'Press Enter or Save to apply.'
            )}
          </p>
        </div>
      )}
    </div>
  )
}

function HealthBadge() {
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
      ? { text: 'Checking', dot: 'bg-fg-muted', ring: 'ring-fg-subtle/30 text-fg-3', hint: 'Checking whether the NeMo-Shield API is reachable' }
      : online
        ? { text: 'Online', dot: 'bg-ok', ring: 'ring-ok/30 text-ok-fg', hint: 'The NeMo-Shield API is up and the guardrails are loaded' }
        : { text: 'Offline', dot: 'bg-danger', ring: 'ring-danger/30 text-danger-fg', hint: 'The NeMo-Shield API cannot be reached right now' }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs ring-1 ring-inset ${status.ring}`}
      role="status"
      title={status.hint}
    >
      <span className="relative flex size-1.5" aria-hidden>
        {online && <span className={`absolute inset-0 animate-ping rounded-full opacity-60 ${status.dot}`} />}
        <span className={`relative size-1.5 rounded-full ${status.dot}`} />
      </span>
      <span className="sr-only">API status: </span>
      {status.text}
    </span>
  )
}

const LINK = 'relative rounded-lg px-3 py-2 text-sm font-medium transition-colors'

function MobileMenu({ path, onClose }) {
  return (
    <div className="glass bg-surface! mt-3 animate-rise-in rounded-2xl border border-line p-3 shadow-2xl lg:hidden">
      <nav aria-label="Mobile">
        <ul className="grid gap-1">
          <li>
            <Link to="/" onClick={onClose} aria-current={path === '/' ? 'page' : undefined} className="block rounded-xl px-3 py-2.5 text-sm font-medium text-fg-2 aria-[current=page]:bg-accent/10 aria-[current=page]:text-fg">
              Home
            </Link>
          </li>
          {FEATURES.map(({ path: to, label, Icon }) => (
            <li key={to}>
              <Link
                to={to}
                onClick={onClose}
                aria-current={path === to ? 'page' : undefined}
                className="flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium text-fg-2 aria-[current=page]:bg-accent/10 aria-[current=page]:text-fg"
              >
                <Icon className="size-4 text-accent" aria-hidden />
                {label}
              </Link>
            </li>
          ))}
          <li>
            <Link to="/#how-it-works" onClick={onClose} className="block rounded-xl px-3 py-2.5 text-sm font-medium text-fg-2">
              How it works
            </Link>
          </li>
        </ul>
      </nav>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-3">
        <span className="text-xs text-fg-muted">Theme</span>
        <ThemeToggle />
      </div>
    </div>
  )
}

export default function Navigation() {
  const path = usePath()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [lastPath, setLastPath] = useState(path)
  // Close the mobile sheet whenever the page changes (back/forward included).
  if (lastPath !== path) {
    setLastPath(path)
    setMobileOpen(false)
  }

  return (
    <header className="sticky top-0 z-20 px-3 pt-3 sm:px-5">
      <div className="mx-auto max-w-7xl">
        <div className="glass flex animate-rise-in items-center gap-2 rounded-2xl border border-line/80 px-3 py-2.5 sm:gap-4 sm:px-4">
          <Link to="/" className="flex items-center gap-2.5 rounded-lg pr-2" aria-label="NeMo-Shield home">
            <ShieldMark className="size-8" />
            <span className="font-display text-[1.05rem] text-fg">NeMo-Shield</span>
          </Link>

          <nav aria-label="Main" className="hidden items-center gap-0.5 lg:flex">
            <Link to="/" aria-current={path === '/' ? 'page' : undefined} className={`${LINK} ${path === '/' ? 'text-fg' : 'text-fg-muted hover:text-fg-2'}`}>
              Home
              {path === '/' && <span className="nav-rail [--w:100%]" aria-hidden />}
            </Link>
            <FeaturesMenu path={path} />
            <Link to="/#how-it-works" className={`${LINK} text-fg-muted hover:text-fg-2`}>
              How it works
            </Link>
          </nav>

          <div className="ml-auto flex items-center gap-2">
            <HealthBadge />
            <AdminAccess />
            <div className="hidden sm:block">
              <ThemeToggle />
            </div>
            <Link to="/playground" className="btn-primary hidden px-3.5 py-2 text-xs md:inline-flex">
              Try it live
            </Link>
            <button
              type="button"
              onClick={() => setMobileOpen((o) => !o)}
              aria-expanded={mobileOpen}
              aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
              className="btn-ghost p-2 lg:hidden"
            >
              {mobileOpen ? <X className="size-4" aria-hidden /> : <Menu className="size-4" aria-hidden />}
            </button>
          </div>
        </div>
        {mobileOpen && <MobileMenu path={path} onClose={() => setMobileOpen(false)} />}
      </div>
    </header>
  )
}
