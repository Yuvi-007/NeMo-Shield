import { useEffect } from 'react'
import AuditLedger from './components/AuditLedger'
import Backdrop from './components/Backdrop'
import ErrorBoundary from './components/ErrorBoundary'
import Footer from './components/Footer'
import Navigation from './components/Navigation'
import Playground from './components/Playground'
import PolicyHub from './components/PolicyHub'
import Telemetry from './components/Telemetry'
import Toaster from './components/Toaster'
import { Link, usePath } from './lib/router'
import Home from './pages/Home'
import ThreatLab from './pages/ThreatLab'
import { findRoute } from './routes'

const PAGES = {
  '/': Home,
  '/playground': Playground,
  '/threat-thread': ThreatLab,
  '/telemetry': Telemetry,
  '/audit': AuditLedger,
  '/policies': PolicyHub,
}

function NotFound() {
  return (
    <section className="glass mx-auto max-w-xl animate-rise-in rounded-3xl border border-line px-8 py-12 text-center">
      <p className="font-mono text-xs text-fg-subtle">404</p>
      <h1 className="mt-3 font-display text-3xl text-fg">This page does not exist</h1>
      <p className="mt-3 text-[15px] leading-relaxed text-fg-muted">
        The link may be old or mistyped. Everything NeMo-Shield offers is one click away from the home page.
      </p>
      <div className="mt-6 flex flex-wrap justify-center gap-3">
        <Link to="/" className="btn-primary px-4 py-2.5 text-sm">
          Go to the home page
        </Link>
        <Link to="/playground" className="btn-ghost px-4 py-2.5 text-sm">
          Open the Live Playground
        </Link>
      </div>
    </section>
  )
}

export default function App() {
  const path = usePath()
  const route = findRoute(path)
  const Page = PAGES[path] ?? NotFound

  useEffect(() => {
    document.title = !route ? 'Page not found · NeMo-Shield' : path === '/' ? route.title : `${route.label} · NeMo-Shield`
  }, [path, route])

  return (
    <div className="relative isolate flex min-h-screen flex-col text-fg">
      <a
        href="#main"
        className="sr-only z-50 rounded-lg bg-accent px-3 py-2 text-sm text-canvas focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>
      <Backdrop />
      <Navigation />
      <main id="main" className="mx-auto w-full max-w-7xl flex-1 px-4 pb-24 pt-10 sm:px-6 sm:pt-14">
        {/* Keyed by page: a crash stays inside one page, and navigating away clears it. */}
        <ErrorBoundary key={path} title={`${route?.label ?? 'This page'} hit an error`}>
          <Page />
        </ErrorBoundary>
      </main>
      <Footer />
      <Toaster />
    </div>
  )
}
