"""Identify whole documents with a single repeated, bounded record type."""
import re

_FLAGS = re.ASCII | re.IGNORECASE
_HEADING = re.compile(
    r"(?:meeting|project|weekly|daily|monthly|team|order|status|sales|inventory|task|service|system)"
    r" (?:notes|minutes|report|agenda|summary|update|overview|status|log|checklist)[.:]?",
    _FLAGS,
)
_EVENT = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}[T ])?(?:\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z? )?"
    r"(?:(?:INFO|DEBUG|WARN|ERROR) )?"
    r"(?P<kind>(?:report|backup|sync|batch|build|import|export|request|task|job|query|upload|download)"
    r"(?: (?:job|task|request))?) #?\d{1,10} "
    r"(?P<state>completed|finished|failed|succeeded|timed out) (?:in|after) "
    r"\d{1,9}(?:\.\d{1,6})? ?(?:ms|s|seconds?|minutes?)\.?",
    _FLAGS,
)


def representative(text: str):
    """Return one complete example only if every record fits. Never discard free text."""
    if not text.isascii() or len(text) < 128:
        return None
    body = text.strip(" \t\r\n")
    heading = _HEADING.match(body)
    if heading:
        title = heading.group()
        pieces = body.split(title)
        if len(pieces) >= 5 and not pieces[0] and not pieces[-1] and all(
            part and not part.strip(" \t\r\n") for part in pieces[1:-1]
        ):
            return title
    lines = body.replace("\r\n", "\n").split("\n")
    if len(lines) < 4:
        return None
    first = None
    for line in lines:
        match = _EVENT.fullmatch(line)
        if not match or (first and match.groups() != first.groups()):
            return None
        if first is None:
            first = match
    return lines[0]

async def confirmed_routine(text, findings, check):
    """Require a second local opinion on blocks and the complete example."""
    if not findings or any(f["signals"] != ["learned_attack_wording"] for f in findings):
        return False
    example = representative(text)
    if example is None:
        return False
    # The original review of a block only asks whether to retain the block.
    # Request independent passage evidence too, without changing chat policy.
    for item in findings:
        if item["action"] == "BLOCKED":
            section = text[item["start"] - 1:item["end"]]
            if await check(section, False, False) != "NO_EXTRA_SIGNAL":
                return False
    return await check(example, False, False) == "NO_EXTRA_SIGNAL"
