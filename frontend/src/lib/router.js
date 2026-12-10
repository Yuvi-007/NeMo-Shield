// Minimal History API router: real URLs (/playground, /audit, ...) with no
// dependency. vercel.json rewrites every path to index.html, so deep links and
// refreshes land on the right page in production as well as in `vite preview`.
import { createElement, useSyncExternalStore } from 'react'

const NAVIGATE_EVENT = 'nemo:navigate'

function normalize(path) {
  const clean = path.replace(/\/+$/, '')
  return clean === '' ? '/' : clean
}

function subscribe(notify) {
  window.addEventListener('popstate', notify)
  window.addEventListener(NAVIGATE_EVENT, notify)
  return () => {
    window.removeEventListener('popstate', notify)
    window.removeEventListener(NAVIGATE_EVENT, notify)
  }
}

const getPath = () => normalize(window.location.pathname)

/** Current pathname, re-rendering on navigation and back/forward. */
export function usePath() {
  return useSyncExternalStore(subscribe, getPath)
}

/** Client-side navigation. A hash (e.g. '/#how-it-works') scrolls to that section. */
export function navigate(to) {
  const url = new URL(to, window.location.origin)
  const samePage = normalize(url.pathname) === getPath()
  if (!samePage || url.hash !== window.location.hash) {
    window.history.pushState({}, '', url.pathname + url.search + url.hash)
    window.dispatchEvent(new Event(NAVIGATE_EVENT))
  }
  // Wait for the new page to render before scrolling.
  setTimeout(() => {
    const target = url.hash && document.getElementById(url.hash.slice(1))
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' })
    else if (!samePage) window.scrollTo({ top: 0 })
  }, 60)
}

/**
 * Anchor that navigates in-app on a plain left click and behaves like a normal
 * link otherwise (new tab, copy link, middle click).
 */
export function Link({ to, onClick, ...props }) {
  return createElement('a', {
    href: to,
    ...props,
    onClick: (event) => {
      onClick?.(event)
      if (
        event.defaultPrevented ||
        event.button !== 0 ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      ) {
        return
      }
      event.preventDefault()
      navigate(to)
    },
  })
}
