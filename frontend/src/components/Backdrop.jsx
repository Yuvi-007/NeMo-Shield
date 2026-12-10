// Fixed, decorative 3D corridor behind the console: a perspective floor and
// ceiling grid drifting toward the viewer, edge rails converging on a vanishing
// point, and a few rising motes of light. Pure CSS/SVG; styles live in index.css.
// Hidden from assistive tech, ignores the pointer, and stops moving under
// prefers-reduced-motion.

// Deterministic so the layout is identical between renders.
const MOTES = Array.from({ length: 12 }, (_, i) => ({
  left: `${(i * 37 + 11) % 100}%`,
  duration: `${12 + ((i * 7) % 9)}s`,
  delay: `${-((i * 5) % 14)}s`,
  drift: `${((i % 5) - 2) * 1.5}rem`,
}))

// Vanishing point in the 100x100 rail viewBox (matches perspective-origin in CSS).
const VP = { x: 50, y: 34 }
const RAILS = [
  [0, 4],
  [100, 4],
  [0, 100],
  [100, 100],
  [18, 100],
  [82, 100],
]

function Hex({ x, y, r }) {
  const points = Array.from({ length: 6 }, (_, i) => {
    const a = (Math.PI / 3) * i + Math.PI / 6
    return `${(x + r * Math.cos(a)).toFixed(2)},${(y + r * Math.sin(a)).toFixed(2)}`
  }).join(' ')
  return <polygon points={points} />
}

export default function Backdrop() {
  return (
    <div className="corridor" aria-hidden>
      <div className="corridor-plane corridor-ceiling">
        <div className="corridor-grid" />
      </div>
      <div className="corridor-plane corridor-floor">
        <div className="corridor-grid" />
      </div>
      <div className="corridor-bloom" />

      <svg className="corridor-rails" viewBox="0 0 100 100" preserveAspectRatio="none">
        {RAILS.map(([x, y]) => (
          <line
            key={`${x}-${y}`}
            x1={x}
            y1={y}
            x2={VP.x}
            y2={VP.y}
            stroke="var(--color-accent)"
            strokeOpacity="0.55"
            strokeWidth="1.2"
            vectorEffect="non-scaling-stroke"
          />
        ))}
      </svg>

      {/* A loose hex cluster, the corridor's one ornament. */}
      <svg
        className="absolute right-[6%] top-[18%] hidden w-56 opacity-40 lg:block"
        viewBox="0 0 100 80"
        fill="none"
        stroke="var(--color-accent)"
        strokeWidth="0.6"
      >
        <Hex x={30} y={30} r={14} />
        <Hex x={54} y={30} r={14} />
        <Hex x={42} y={51} r={14} />
        <Hex x={66} y={51} r={14} />
        <Hex x={78} y={30} r={14} />
      </svg>

      {MOTES.map((m, i) => (
        <span
          key={i}
          className="corridor-mote"
          style={{ left: m.left, '--d': m.duration, '--delay': m.delay, '--drift': m.drift }}
        />
      ))}
    </div>
  )
}
