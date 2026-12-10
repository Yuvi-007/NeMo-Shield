// Every page of the site, in menu order. Shared by App (routing), the navbar
// Features menu, the footer and the home page capability grid.
import { Activity, FileCode2, FlaskConical, MessagesSquare, ScrollText } from 'lucide-react'

export const HOME = { path: '/', label: 'Home', title: 'NeMo-Shield: guardrails for AI apps' }

export const FEATURES = [
  {
    path: '/playground',
    label: 'Live Playground',
    short: 'Playground',
    Icon: FlaskConical,
    blurb: 'Send one prompt and see, side by side, what an unprotected AI says and what NeMo-Shield lets through.',
  },
  {
    path: '/threat-thread',
    label: 'Multi-Turn Threat Lab',
    short: 'Threat Lab',
    Icon: MessagesSquare,
    blurb: 'Chat over several messages and watch attacks that are split across turns get caught.',
  },
  {
    path: '/telemetry',
    label: 'Security Telemetry',
    short: 'Telemetry',
    Icon: Activity,
    blurb: 'Live counts of blocked and cleaned requests, speed, and OWASP LLM Top 10 coverage.',
    admin: true,
  },
  {
    path: '/audit',
    label: 'Audit Ledger',
    short: 'Audit Ledger',
    Icon: ScrollText,
    blurb: 'A record of every request, with private data masked, and an inspector that shows what was hidden.',
    admin: true,
  },
  {
    path: '/policies',
    label: 'Policy Hub',
    short: 'Policies',
    Icon: FileCode2,
    blurb: 'Read the exact guardrail rules the gateway enforces, explained in plain English.',
  },
]

export const ROUTES = [HOME, ...FEATURES]

export function findRoute(path) {
  return ROUTES.find((route) => route.path === path) ?? null
}
