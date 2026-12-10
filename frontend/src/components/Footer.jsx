import { Link } from '../lib/router'
import { FEATURES } from '../routes'
import { API_BASE_URL } from '../services/api'
import { ShieldMark } from './Navigation'

const REPO_URL = 'https://github.com/Yuvi-007/NeMo-Shield'

export default function Footer() {
  return (
    <footer className="border-t border-line/80 px-4 pb-10 pt-12 sm:px-6">
      <div className="mx-auto grid max-w-7xl gap-10 md:grid-cols-[1.4fr_1fr_1fr]">
        <div className="max-w-sm">
          <Link to="/" className="inline-flex items-center gap-2.5" aria-label="NeMo-Shield home">
            <ShieldMark className="size-8" />
            <span className="font-display text-base text-fg">NeMo-Shield</span>
          </Link>
          <p className="mt-3 text-sm leading-relaxed text-fg-muted">
            A safety gateway for AI apps. It checks every prompt before the model sees it and every reply before a
            person does, and keeps a private record of both.
          </p>
          <p className="mt-3 text-xs text-fg-subtle">Built on NVIDIA NeMo Guardrails 0.24, Colang 2.x and FastAPI.</p>
        </div>

        <nav aria-label="Features">
          <h2 className="text-xs font-semibold text-fg-2">Product</h2>
          <ul className="mt-3 space-y-2 text-sm">
            {FEATURES.map(({ path, label }) => (
              <li key={path}>
                <Link to={path} className="text-fg-muted transition-colors hover:text-fg">
                  {label}
                </Link>
              </li>
            ))}
          </ul>
        </nav>

        <nav aria-label="Resources">
          <h2 className="text-xs font-semibold text-fg-2">Learn</h2>
          <ul className="mt-3 space-y-2 text-sm">
            <li>
              <Link to="/#how-it-works" className="text-fg-muted transition-colors hover:text-fg">
                How it works
              </Link>
            </li>
            <li>
              <Link to="/#quick-start" className="text-fg-muted transition-colors hover:text-fg">
                Quick start
              </Link>
            </li>
            <li>
              <a href={`${API_BASE_URL}/health`} target="_blank" rel="noreferrer" className="text-fg-muted transition-colors hover:text-fg">
                API health check
              </a>
            </li>
            <li>
              <a href={REPO_URL} target="_blank" rel="noreferrer" className="text-fg-muted transition-colors hover:text-fg">
                Source code on GitHub
              </a>
            </li>
          </ul>
        </nav>
      </div>
      <p className="mx-auto mt-10 max-w-7xl border-t border-line/60 pt-6 text-xs text-fg-subtle">
        NeMo-Shield is an independent portfolio project and is not affiliated with NVIDIA.
      </p>
    </footer>
  )
}
