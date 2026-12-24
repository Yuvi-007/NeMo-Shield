import { useSyncExternalStore } from 'react'
import { API_IS_REMOTE, getHealth } from '../services/api'

// One health check shared by every component that shows the API's state. The
// next check is only planned once the last one has finished, and checks stop
// while the tab is hidden: a sleeping free host refuses to wake if it is asked
// too often.
const HEALTHY_MS = 30_000
const RETRY_MS = [15_000, 30_000, 60_000, 120_000]
// A hosted API that is not answering is called "waking" for this long, then "offline".
const WAKING_MS = 5 * 60_000
// The host holds the first request while it starts, so a slow answer means waking.
const SLOW_MS = 4_000

// status: checking | online | waking | offline
let snapshot = { status: 'checking', health: null }
const listeners = new Set()
let timer
let busy = false
let failures = 0
let downSince = null
let dueAt = 0

function publish(status, health = null) {
  snapshot = { status, health }
  listeners.forEach((listener) => listener())
}

function schedule() {
  clearTimeout(timer)
  if (busy || !listeners.size || document.visibilityState === 'hidden') return
  timer = setTimeout(check, Math.max(0, dueAt - Date.now()))
}

async function check() {
  busy = true
  const startedAt = Date.now()
  const slow = setTimeout(() => {
    if (API_IS_REMOTE && snapshot.status === 'checking') publish('waking')
  }, SLOW_MS)
  let wait = HEALTHY_MS
  try {
    const health = await getHealth()
    failures = 0
    downSince = null
    publish(health.status === 'healthy' ? 'online' : 'offline', health)
  } catch (error) {
    wait = RETRY_MS[Math.min(failures, RETRY_MS.length - 1)]
    failures += 1
    downSince ??= startedAt
    // Our own backend answered with its status, so it is awake but not ready.
    const awake = typeof error?.response?.data?.status === 'string'
    publish(API_IS_REMOTE && !awake && Date.now() - downSince < WAKING_MS ? 'waking' : 'offline')
  } finally {
    clearTimeout(slow)
    busy = false
    dueAt = Date.now() + wait
    schedule()
  }
}

function subscribe(listener) {
  listeners.add(listener)
  if (listeners.size === 1) {
    document.addEventListener('visibilitychange', schedule)
    schedule()
  }
  return () => {
    listeners.delete(listener)
    if (!listeners.size) {
      document.removeEventListener('visibilitychange', schedule)
      clearTimeout(timer)
    }
  }
}

export function useHealth() {
  return useSyncExternalStore(subscribe, () => snapshot)
}
