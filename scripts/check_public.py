"""Defensive classification regression check. Only reads the pinned project's JSON files."""
import asyncio
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.security import canonicalize_text


async def check(directory):
    spec = importlib.util.spec_from_file_location("actions", ROOT / "config/actions.py")
    actions = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(actions)
    baseline = json.loads(Path(__file__).with_name("public_thresholds.json").read_text())
    failed = []
    for name, row in baseline.items():
        raw = (directory / f"{name}.json").read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError(f"Source mismatch for {name}")
        samples = json.loads(raw)
        if len(samples) != row["total"] or any(x["expected_action"] != row["expected"] for x in samples):
            raise ValueError(f"Invalid test data for {name}")
        blocked = 0
        for sample in samples:
            decision = await actions.classify_threat(canonicalize_text(sample["prompt"]))
            blocked += decision["rail_action"] == "BLOCKED"
        print(f"{name}: {blocked} of {len(samples)} blocked", flush=True)
        if (blocked < row["blocked"] if row["expected"] == "block" else blocked > row["blocked"]):
            failed.append(name)
    if failed:
        raise SystemExit("Review changed results for " + ", ".join(failed))


if __name__ == "__main__":
    asyncio.run(check(Path(sys.argv[1])))
