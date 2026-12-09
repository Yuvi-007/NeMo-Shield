"""Per-request record of what the Colang rails actually did.

The gateway derives `verdict` and `rail_path` from this trace, never from the
reply text, so a model that echoes the block message or a "[REDACTED_*]"
token cannot spoof a verdict or the telemetry. Events are written only by
Colang flows (through RecordRailEventAction in config/actions.py), which the
model cannot invoke.

The trace lives in a ContextVar. The gateway starts a fresh trace per request;
Colang runs its actions in tasks created inside that request, which inherit
the context, so concurrent requests never see each other's events.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Optional, Set

INPUT_BLOCKED = "input_blocked"  # `block prompt injection` ran (Colang input rail)
OUTPUT_MASKED = "output_masked"  # `mask_pii_output` found and masked PII in the reply
KNOWN_EVENTS = frozenset({INPUT_BLOCKED, OUTPUT_MASKED})


@dataclass
class RailTrace:
    events: Set[str] = field(default_factory=set)


_current: ContextVar[Optional[RailTrace]] = ContextVar("nemo_shield_rail_trace", default=None)


def start_trace() -> RailTrace:
    """Begin a fresh trace for the current request and return it."""
    trace = RailTrace()
    _current.set(trace)
    return trace


def record_rail_event(event: str) -> None:
    """Record a rail event on the current request's trace.

    Unknown events are a programming error (a typo in a .co file) and raise.
    Outside a request (e.g. test_rails.py driving LLMRails directly) there is
    no trace, and the event is ignored.
    """
    if event not in KNOWN_EVENTS:
        raise ValueError(f"unknown rail event: {event!r}")
    trace = _current.get()
    if trace is not None:
        trace.events.add(event)
