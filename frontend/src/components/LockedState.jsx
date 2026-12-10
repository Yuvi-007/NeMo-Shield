import { KeyRound, LockKeyhole, ShieldAlert } from 'lucide-react'
import { openAdminKey } from '../lib/adminAccess'
import { Link } from '../lib/router'
import { ADMIN_LOCKOUT_MINUTES, errorKind, getAdminKey } from '../services/api'

/**
 * Friendly lock screen for the private pages (Telemetry, Audit Ledger). It says
 * why the page is private and walks through unlocking it, instead of a bare 401.
 */
export default function LockedState({ error, feature, onRetry }) {
  const kind = errorKind(error)
  const hasKey = Boolean(getAdminKey())

  const copy = {
    unauthorized: hasKey
      ? {
          Icon: KeyRound,
          title: 'That admin key did not work',
          body: `The key you entered does not match the one set on the backend (401). Check for a typo or a missing character, then try again. After 5 wrong tries the backend locks admin access for ${ADMIN_LOCKOUT_MINUTES} minutes, so take care.`,
        }
      : {
          Icon: LockKeyhole,
          title: `${feature} is private`,
          body: 'It shows real usage data from everyone who has used this gateway, so it is protected by an admin key. Unlock it in three steps:',
          steps: [
            'Click “Admin access” in the top bar (or the button below).',
            'Paste the ADMIN_API_KEY value configured on your NeMo-Shield backend.',
            'Press Enter. This page loads on its own; the key is kept only for this tab.',
          ],
        },
    unconfigured: {
      Icon: ShieldAlert,
      title: 'Admin pages are switched off on this backend',
      body: 'The server has no ADMIN_API_KEY set, so it refuses every admin request (503). That is a safe default. Whoever runs the backend can set ADMIN_API_KEY and restart it to turn this page on.',
    },
    'locked-out': {
      Icon: LockKeyhole,
      title: 'Admin access is paused for a while',
      body: `Too many wrong keys were tried from this network, so the backend is refusing all admin requests, even correct ones, for up to ${ADMIN_LOCKOUT_MINUTES} minutes (429). This stops anyone from guessing the key. Wait, then retry.`,
    },
  }[kind]

  if (!copy) return null
  const { Icon } = copy

  return (
    <section role="alert" className="glass relative animate-rise-in overflow-hidden rounded-3xl border border-line px-6 py-10 sm:px-10">
      <div className="pointer-events-none absolute -right-16 -top-16 size-64 rounded-full bg-accent/10 blur-3xl" aria-hidden />
      <span className="relative grid size-14 place-items-center rounded-2xl bg-accent/10 text-accent ring-1 ring-inset ring-accent/40 [corner-shape:bevel]">
        <Icon className="size-6" aria-hidden />
      </span>
      <h2 className="relative mt-5 font-display text-2xl text-fg">{copy.title}</h2>
      <p className="relative mt-2 max-w-2xl text-[15px] leading-relaxed text-fg-muted">{copy.body}</p>
      {copy.steps && (
        <ol className="relative mt-4 max-w-2xl space-y-2 text-sm text-fg-muted">
          {copy.steps.map((step, i) => (
            <li key={i} className="flex gap-3">
              <span className="grid size-6 shrink-0 place-items-center rounded-full bg-accent/15 font-mono text-xs font-semibold text-accent">
                {i + 1}
              </span>
              <span className="pt-0.5">{step}</span>
            </li>
          ))}
        </ol>
      )}
      <div className="relative mt-6 flex flex-wrap gap-3">
        {kind === 'unauthorized' && (
          <button type="button" onClick={openAdminKey} className="btn-primary px-4 py-2.5 text-sm">
            {hasKey ? 'Edit admin key' : 'Enter admin key'}
          </button>
        )}
        {onRetry && kind !== 'unauthorized' && (
          <button type="button" onClick={onRetry} className="btn-primary px-4 py-2.5 text-sm">
            Try again
          </button>
        )}
        <Link to="/playground" className="btn-ghost px-4 py-2.5 text-sm">
          No key? Try the Playground instead
        </Link>
      </div>
    </section>
  )
}
