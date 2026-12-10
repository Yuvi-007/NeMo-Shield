// Small motion helpers. Every effect here is decorative and switches off when
// the user asks for reduced motion, or on touch devices where tilt makes no sense.
import { useEffect, useRef, useState } from 'react'

const reducedQuery = window.matchMedia('(prefers-reduced-motion: reduce)')
const finePointerQuery = window.matchMedia('(hover: hover) and (pointer: fine)')

const MAX_TILT_DEG = 3.5

/**
 * Pointer-tracked 3D tilt for a panel with the `tilt` utility. Returns a ref.
 * Writes CSS variables only (no React state), so moving the pointer never re-renders.
 */
export function useTilt(maxDeg = MAX_TILT_DEG) {
  const ref = useRef(null)

  useEffect(() => {
    const el = ref.current
    if (!el || !finePointerQuery.matches) return undefined
    let frame = 0

    const move = (event) => {
      if (reducedQuery.matches) return
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => {
        const rect = el.getBoundingClientRect()
        const px = (event.clientX - rect.left) / rect.width
        const py = (event.clientY - rect.top) / rect.height
        el.dataset.tilting = ''
        el.style.setProperty('--ry', `${((px - 0.5) * 2 * maxDeg).toFixed(2)}deg`)
        el.style.setProperty('--rx', `${((0.5 - py) * 2 * maxDeg).toFixed(2)}deg`)
        el.style.setProperty('--mx', `${(px * 100).toFixed(1)}%`)
        el.style.setProperty('--my', `${(py * 100).toFixed(1)}%`)
      })
    }
    const leave = () => {
      cancelAnimationFrame(frame)
      delete el.dataset.tilting
      el.style.setProperty('--rx', '0deg')
      el.style.setProperty('--ry', '0deg')
    }

    el.addEventListener('pointermove', move)
    el.addEventListener('pointerleave', leave)
    return () => {
      cancelAnimationFrame(frame)
      el.removeEventListener('pointermove', move)
      el.removeEventListener('pointerleave', leave)
    }
  }, [maxDeg])

  return ref
}

const COUNT_MS = 900

/** Animates a number from its previous value to `target` (ease-out). Jumps under reduced motion. */
export function useCountUp(target, duration = COUNT_MS) {
  const [value, setValue] = useState(target)
  // The value on screen, so an interrupted count continues from where it is.
  const shownRef = useRef(target)

  useEffect(() => {
    const from = shownRef.current
    if (from === target) return undefined
    let frame = 0
    const start = performance.now()
    const tick = (now) => {
      const t = reducedQuery.matches ? 1 : Math.min(1, (now - start) / duration)
      const eased = 1 - (1 - t) ** 4
      shownRef.current = from + (target - from) * eased
      setValue(shownRef.current)
      if (t < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [target, duration])

  return value
}
