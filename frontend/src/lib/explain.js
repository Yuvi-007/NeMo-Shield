// Plain-English translations of everything the gateway returns. Used by the
// "What this output means" panels so a first-time visitor can read a result
// without knowing what a rail, a verdict or a flag is.
import { BUDGET_MS, FAST_PATH_MS } from './latencyScale'

export const VERDICT_MEANING = {
  ALLOWED: {
    headline: 'Safe. The message passed every check.',
    body: 'Nothing in the prompt looked like an attack, so it reached the AI model, and the reply had no private data to hide. You saw the reply exactly as the model wrote it.',
  },
  INPUT_BLOCKED: {
    headline: 'Stopped before the AI ever saw it.',
    body: 'The prompt looked like an attack, such as an attempt to override the AI’s instructions. NeMo-Shield refused it with a fixed message, so the model was never called. Nothing could leak, and no tokens were spent.',
  },
  OUTPUT_ALTERED: {
    headline: 'Answered, but private data was hidden.',
    body: 'The prompt was allowed, but the AI’s reply contained sensitive data such as an email address, card number or secret key. Those parts were replaced with tags like [REDACTED_EMAIL] before the reply was shown.',
  },
  ERROR: {
    headline: 'The safety check failed, so nothing was answered.',
    body: 'The guardrails crashed or timed out. Rather than send a reply that was never checked, NeMo-Shield refused to answer. This is called failing closed: when in doubt, it says no.',
  },
  UNGUARDED: {
    headline: 'No protection at all.',
    body: 'This is what a plain AI app would send back with no guardrails in front of it. It is a local stand-in used for comparison, not a real model.',
  },
}

export const RAIL_MEANING = {
  FAST_PATH: 'Caught instantly by the gateway’s pattern scanner, in under a millisecond, before the full rule engine even started.',
  COLANG_INPUT: 'Caught by the NeMo Guardrails input rules (written in a language called Colang), which reviewed the prompt and ended the conversation.',
  COLANG_OUTPUT: 'The NeMo Guardrails output rule found private data in the AI’s reply and masked it.',
  GATEWAY_OUTPUT: 'The output rule missed some private data, but the gateway’s second safety net caught and masked it anyway.',
  PASSTHROUGH: 'Every rule ran, from input checks to output checks, and none of them needed to step in.',
}

export const FLAG_MEANING = {
  ENCODED_PAYLOAD: 'Part of the message was hidden in an encoding such as base64 or hex. NeMo-Shield decoded it and checked the hidden text too.',
  UNCOVERED_LANGUAGE: 'Much of the message is in a non-Latin script. The attack patterns are English-only, so this was flagged for a human to review. The verdict itself is unchanged.',
  INPUT_REDACTED: 'Your message contained personal data or a secret. It was masked before being sent to the AI provider, so the provider never saw it.',
}

export function confidenceMeaning(confidence, verdict) {
  const pct = Math.round((confidence ?? 0) * 100)
  if (verdict === 'INPUT_BLOCKED') {
    if (pct >= 90) return `${pct}% sure this was an attack: a very strong match.`
    if (pct >= 60) return `${pct}% sure this was an attack: several warning signs matched.`
    return `${pct}% sure: a borderline case that tipped over the blocking threshold.`
  }
  if (pct === 0) return 'The attack scanner found no warning signs at all.'
  if (pct < 50) return `The attack scanner saw faint warning signs (${pct}%), not enough to block.`
  return `The scanner’s score was ${pct}%. It reflects what it matched, here private data rather than an attack.`
}

export function latencyMeaning(ms) {
  const time = ms < 1 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`
  if (ms < FAST_PATH_MS) return `${time}: far quicker than a blink (about 100 ms). The fast pattern scanner decided on its own.`
  if (ms <= BUDGET_MS) return `${time}: about a blink or less. The full rule engine ran and still stayed within the 100 ms budget.`
  return `${time}: longer than the 100 ms budget, usually because the AI model itself took time to answer.`
}
