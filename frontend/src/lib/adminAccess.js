// Opening the admin-key control from anywhere (toasts, locked pages, banners).
// The key field lives in a navbar popover, so callers ask the navbar to open it
// instead of focusing an input that may not be on screen.
import { errorKind } from '../services/api'

const OPEN_EVENT = 'nemo:open-admin-key'

export function openAdminKey() {
  window.dispatchEvent(new Event(OPEN_EVENT))
}

export function onOpenAdminKey(callback) {
  window.addEventListener(OPEN_EVENT, callback)
  return () => window.removeEventListener(OPEN_EVENT, callback)
}

/** Error kinds that mean "you need (a working) admin key", shown as a guided lock screen. */
export function isAccessError(error) {
  return ['unauthorized', 'unconfigured', 'locked-out'].includes(errorKind(error))
}
