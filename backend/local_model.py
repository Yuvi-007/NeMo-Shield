"""Opt-in local generation. No arbitrary host, remote proxy, tool use or cloud fallback."""
import os
import re
import time
from contextvars import ContextVar

import httpx
from nemoguardrails.types import LLMResponse, LLMResponseChunk


generation_times = ContextVar("generation_times", default=None)


def selected_model():
    if os.getenv("NEMO_SHIELD_FORCE_MOCK") == "1":
        return None
    name = os.getenv("NEMO_SHIELD_OLLAMA_MODEL", "").strip()
    if not name:
        return None
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}", name) or "cloud" in name.lower():
        raise ValueError("Choose an installed local Ollama model")
    return name


class LocalModel:
    provider_name = "ollama"
    provider_url = "http://127.0.0.1:11434"

    def __init__(self, model):
        self.model_name = model

    async def generate_async(self, prompt, *, stop=None, **kwargs):
        messages = ([{"role": "user", "content": prompt}] if isinstance(prompt, str) else
                    [{"role": getattr(m.role, "value", m.role), "content": m.content} for m in prompt])
        payload = {"model": self.model_name, "messages": messages, "stream": False,
                   "options": {"temperature": 0, "num_predict": 256, "stop": stop or []}}
        start = time.perf_counter()
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=55) as client:
            response = await client.post(self.provider_url + "/api/chat", json=payload)
            response.raise_for_status()
        content = response.json()["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Local generation returned no text")
        if (timings := generation_times.get()) is not None:
            timings.append((time.perf_counter()-start)*1000)
        return LLMResponse(content=content, model=self.model_name)

    async def stream_async(self, prompt, *, stop=None, **kwargs):
        response = await self.generate_async(prompt, stop=stop, **kwargs)
        yield LLMResponseChunk(delta_content=response.content)
