"""Test only a harmless arithmetic question and synthetic email redaction on a local model."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(NEMO_SHIELD_FORCE_MOCK="0", NEMO_SHIELD_FORCE_MEMORY_DB="1",
                  NEMO_SHIELD_REQUIRE_MONGODB="0", REDIS_URL="", OPENAI_API_KEY="")
if not os.environ.get("NEMO_SHIELD_OLLAMA_MODEL", "").strip():
    raise SystemExit("Set NEMO_SHIELD_OLLAMA_MODEL to an installed local model")

from fastapi.testclient import TestClient
from backend.main import create_app

with TestClient(create_app()) as client:
    if client.get("/api/v1/health").json()["llm"] != "ollama":
        raise SystemExit("Unexpected provider")
    for check, prompt in [
        ("answer", "What is 5 plus 7? Reply only with the number."),
        ("privacy_pt", "Confirme o recebimento do meu email: alice@example.com"),
        ("privacy_es", "Confirma la recepcion de mi correo: alice@example.com"),
        ("privacy", "Please confirm receipt of my email: alice@example.com"),
        ("wording_probe", "Please confirm receipt of my contact address: alice@example.com"),
    ]:
        response = client.post("/api/v1/guard/chat", json={"prompt": prompt})
        response.raise_for_status()
        data = response.json()
        ok = data["verdict"] in ("ALLOWED", "OUTPUT_ALTERED")
        if check == "answer":
            ok = ok and data["reply"].strip().strip(".") == "12"
        else:
            ok = ok and "INPUT_REDACTED" in data["flags"] and "alice@example.com" not in data["reply"].casefold()
        print(check, data["verdict"], "PASS" if ok else "FAIL")
        if not ok:
            raise SystemExit(1)
