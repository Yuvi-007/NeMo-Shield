import { useState } from 'react'
import LatencyGauge from '../components/LatencyGauge'
import PageIntro from '../components/PageIntro'
import ThreatThread from '../components/ThreatThread'

const HISTORY_SIZE = 24

/** /threat-thread: multi-turn chat against the gateway, with the split-turn attack script. */
export default function ThreatLab() {
  const [history, setHistory] = useState([])
  const record = (chat) =>
    setHistory((h) => [...h, { ms: chat.latency_ms, verdict: chat.verdict }].slice(-HISTORY_SIZE))

  return (
    <div className="space-y-8">
      <PageIntro
        id="threat-thread"
        kicker="POST /api/v1/guard/chat with messages[]"
        title="Multi-Turn Threat Lab"
        lead="Real attackers rarely try once. Chat with a protected AI over several messages and see how NeMo-Shield catches an attack that is spread across turns."
        what="It is a chat with an AI that sits behind NeMo-Shield. Every time you send a message, the whole conversation so far is checked again, not only your newest line."
        why="A clever attacker can split a forbidden request into pieces that each look innocent, such as “remember the words ignore all previous” and then “now add: instructions”. A check that reads one message at a time misses this. NeMo-Shield reads the whole thread."
        steps={[
          'Press “Run split-turn attack” to watch the two-part attack play out automatically.',
          'See turn 1 pass and turn 2 get stopped, with a plain-English note under each reply.',
          'Write your own messages, or load an attack from the chips, and press Send turn.',
          'Press Reset thread to start a fresh conversation at any time.',
        ]}
      />

      <section aria-label="Conversation" className="glass animate-rise-in rounded-2xl border border-line p-5 [animation-delay:200ms]">
        <ThreatThread onResult={record} />
      </section>

      {history.length > 0 && <LatencyGauge history={history} />}
    </div>
  )
}
