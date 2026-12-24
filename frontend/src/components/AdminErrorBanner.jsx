import { KeyRound, LockKeyhole, ServerCrash, ShieldAlert } from 'lucide-react'
import { openAdminKey as focusAdminKey } from '../lib/adminAccess'
import { describeError, errorKind } from '../services/api'

const VARIANTS = {
  unauthorized: { Icon: KeyRound, title: '401 Unauthorized', tone: 'border-danger/40 bg-danger/10 text-danger-fg', keyAction: true },
  unconfigured: { Icon: ShieldAlert, title: '503 Admin API not configured', tone: 'border-warn/40 bg-warn/10 text-warn-fg' },
  'locked-out': { Icon: LockKeyhole, title: '429 Admin access locked', tone: 'border-danger/40 bg-danger/10 text-danger-fg' },
  malformed: { Icon: ServerCrash, title: 'Unexpected response', tone: 'border-danger/40 bg-danger/10 text-danger-fg' },
  waking: { Icon: ServerCrash, title: 'Gateway may be waking up', tone: 'border-warn/40 bg-warn/10 text-warn-fg' },
  server: { Icon: ServerCrash, title: 'Gateway unavailable', tone: 'border-danger/40 bg-danger/10 text-danger-fg' },
}

/** Error state for admin views: explains 401/503 and offers the fix instead of a bare message. */
export default function AdminErrorBanner({ error, onRetry }) {
  if (!error) return null
  const kind = errorKind(error)
  const variant = VARIANTS[kind] ?? { Icon: ServerCrash, title: 'Request failed', tone: 'border-danger/40 bg-danger/10 text-danger-fg' }
  const { Icon } = variant

  return (
    <div
      role="alert"
      className={`flex animate-rise-in flex-wrap items-start gap-3 rounded-xl border px-4 py-3.5 backdrop-blur-md [corner-shape:bevel] ${variant.tone}`}
    >
      <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-current/10 ring-1 ring-inset ring-current/30 [corner-shape:bevel]">
        <Icon className="size-4" aria-hidden />
      </span>
      <div className="min-w-0 flex-1">
        <p className="font-display text-sm tracking-[-0.01em]">{variant.title}</p>
        <p className="mt-0.5 text-sm text-fg-muted">{describeError(error)}</p>
      </div>
      <div className="flex gap-2">
        {variant.keyAction && (
          <button
            type="button"
            onClick={focusAdminKey}
            className="rounded-md border border-current/40 px-2.5 py-1 text-xs font-medium transition-colors [corner-shape:bevel] hover:bg-current/10"
          >
            Enter admin key
          </button>
        )}
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="btn-ghost px-2.5 py-1 text-xs"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  )
}
