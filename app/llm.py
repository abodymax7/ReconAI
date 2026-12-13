"""LLM provider layer.

Every AI feature (reports, the testing agent) talks to `stream_chat()`; which backend answers is a setting.
Providers:
  openrouter  (default) – OpenAI-compatible chat completions at openrouter.ai, any model ID it serves
  anthropic             – Claude via the official SDK (kept for flexibility)

To add a provider: write a class with `stream()` and `test()` and register it in PROVIDERS.

API keys live only in the settings table on the server. They are never returned by the API (only a masked
hint), never written to logs, and never included in error messages.
"""
import asyncio
import json
import os
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx

from . import db
from .config import DEFAULT_AI_MODEL

OPENROUTER = os.environ.get("RECONAI_OPENROUTER_URL", "https://openrouter.ai/api/v1")  # override only for testing

OnText = Callable[[str, str], Awaitable[None] | None]  # (kind: "text" | "reasoning", chunk)


class LLMError(Exception):
    pass


@dataclass
class ChatResult:
    text: str = ""
    reasoning: str = ""
    finish: str | None = None
    model: str = ""
    usage: dict = field(default_factory=dict)


def provider_name() -> str:
    return db.get_setting("ai_provider", "openrouter") or "openrouter"


def current_model() -> str:
    if provider_name() == "anthropic":
        return db.get_setting("ai_model", DEFAULT_AI_MODEL) or DEFAULT_AI_MODEL
    return db.get_setting("openrouter_model", "") or ""


# ------------------------------------------------------------------ model routing
# Two tiers: "strong" (openrouter_model / ai_model) for Analysis and important decisions, "fast" (a cheap model such
# as DeepSeek Flash) for the Recon and Testing stages. Each stage maps to a tier; Recon/Testing can escalate a
# single turn to the strong model.
DEFAULT_FAST_MODEL = "deepseek/deepseek-v4.1-flash-1017"   # verified in OpenRouter's model list (2026-11-20)
STAGES = ("recon", "analysis", "testing")
DEFAULT_ROUTING = {"recon": "fast", "analysis": "strong", "testing": "fast"}


def fast_model() -> str:
    if provider_name() == "anthropic":
        return db.get_setting("ai_model_fast", "") or current_model()
    return db.get_setting("openrouter_model_fast", DEFAULT_FAST_MODEL) or current_model()


def routing() -> dict:
    r = {**DEFAULT_ROUTING, **(db.get_setting("model_routing", {}) or {})}
    return {k: (v if v in ("fast", "strong") else DEFAULT_ROUTING[k]) for k, v in r.items() if k in STAGES}


def escalation_enabled() -> bool:
    return bool(db.get_setting("model_escalation", True))


def model_for(stage: str, escalate: bool = False) -> tuple[str, str]:
    """(model id, tier) for an agent stage. Escalation always returns the strong model."""
    tier = "strong" if escalate else routing().get(stage, "strong")
    model = current_model() if tier == "strong" else fast_model()
    return (model or current_model()), tier


def configured() -> bool:
    p = provider_name()
    if p == "anthropic":
        return bool(db.get_setting("ai_api_key") or os.environ.get("ANTHROPIC_API_KEY"))
    return bool(db.get_setting("openrouter_api_key")) and bool(db.get_setting("openrouter_model"))


async def _emit(cb: OnText | None, kind: str, chunk: str):
    if cb and chunk:
        r = cb(kind, chunk)
        if asyncio.iscoroutine(r):
            await r


# ------------------------------------------------------------------ OpenRouter
def _or_error(status: int, body: bytes) -> str:
    msg = ""
    try:
        j = json.loads(body or b"{}")
        msg = (j.get("error") or {}).get("message") or ""
    except ValueError:
        pass
    hint = {401: "OpenRouter rejected the API key (401). Check it in Settings → AI.",
            402: "OpenRouter says the account has insufficient credits (402).",
            403: "OpenRouter refused the request (403) — the key may be restricted or the input was flagged.",
            404: "OpenRouter could not find that model (404). Check the model ID in Settings → AI.",
            408: "OpenRouter timed out (408).",
            429: "OpenRouter rate limit hit (429) — try again shortly.",
            502: "The model provider behind OpenRouter is unavailable (502).",
            503: "No provider is currently available for this model on OpenRouter (503)."}.get(status)
    out = hint or f"OpenRouter error {status}"
    if msg and msg not in out:
        out += f" — {msg[:300]}"
    return out


class OpenRouter:
    name = "openrouter"

    def _key(self) -> str:
        key = db.get_setting("openrouter_api_key") or ""
        if not key:
            raise LLMError("No OpenRouter API key configured — add one in Settings → AI.")
        return key

    def _headers(self) -> dict:
        # X-Title only labels the app in your OpenRouter dashboard; no referer/identity is sent.
        return {"Authorization": f"Bearer {self._key()}", "X-Title": "ReconAI"}

    async def stream(self, system: str, messages: list[dict], model: str, max_tokens: int,
                     on_text: OnText | None, json_mode: bool = False) -> ChatResult:
        if not model:
            raise LLMError("No OpenRouter model selected — set a model ID in Settings → AI.")
        # usage.include → OpenRouter returns token counts, cached tokens and the actual charged cost in the final chunk
        payload = {"model": model, "stream": True, "max_tokens": max_tokens, "usage": {"include": True},
                   "messages": [{"role": "system", "content": system}] + messages}
        res = ChatResult(model=model)
        timeout = httpx.Timeout(connect=20, read=300, write=60, pool=20)
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                async with client.stream("POST", f"{OPENROUTER}/chat/completions", json=payload,
                                         headers=self._headers()) as r:
                    if r.status_code != 200:
                        raise LLMError(_or_error(r.status_code, await r.aread()))
                    async for line in r.aiter_lines():
                        if not line.startswith("data:"):
                            continue  # SSE comments / keep-alives
                        data = line[5:].strip()
                        if data == "[DONE]":
                            break
                        try:
                            j = json.loads(data)
                        except ValueError:
                            continue
                        if j.get("error"):
                            raise LLMError("OpenRouter: " + str((j["error"] or {}).get("message", "stream error"))[:300])
                        if j.get("model"):
                            res.model = j["model"]
                        if j.get("usage"):
                            res.usage = j["usage"]
                        for ch in j.get("choices") or []:
                            d = ch.get("delta") or {}
                            if d.get("reasoning"):
                                res.reasoning += d["reasoning"]
                                await _emit(on_text, "reasoning", d["reasoning"])
                            if d.get("content"):
                                res.text += d["content"]
                                await _emit(on_text, "text", d["content"])
                            if ch.get("finish_reason"):
                                res.finish = ch["finish_reason"]
        except httpx.TimeoutException:
            raise LLMError("OpenRouter request timed out.")
        except httpx.HTTPError as e:
            raise LLMError(f"Could not reach OpenRouter ({e.__class__.__name__}).")
        if res.finish == "length":
            res.finish = "max_tokens"
        return res

    async def test(self) -> dict:
        key = db.get_setting("openrouter_api_key") or ""
        model = db.get_setting("openrouter_model") or ""
        if not key:
            return {"ok": False, "message": "No OpenRouter API key saved yet."}
        async with httpx.AsyncClient(timeout=20) as client:
            try:
                r = await client.get(f"{OPENROUTER}/key", headers=self._headers())
            except httpx.HTTPError as e:
                return {"ok": False, "message": f"Could not reach OpenRouter ({e.__class__.__name__})."}
            if r.status_code != 200:
                return {"ok": False, "message": _or_error(r.status_code, r.content)}
            info = (r.json() or {}).get("data") or {}
        parts = ["API key is valid"]
        if info.get("limit") is not None:
            parts.append(f"credit limit {info.get('limit')}, used {round(info.get('usage') or 0, 4)}")
        elif info.get("usage") is not None:
            parts.append(f"usage so far {round(info.get('usage') or 0, 4)}")
        if info.get("is_free_tier"):
            parts.append("free tier")
        if not model:
            return {"ok": False, "message": "; ".join(parts) + ". No model selected yet."}
        models = await list_models()
        ids = {m["id"] for m in models}
        if ids and model not in ids:
            return {"ok": False, "message": "; ".join(parts) + f". But model '{model}' is not in OpenRouter's model list."}
        m = next((x for x in models if x["id"] == model), None)
        extra = f" ({m['context_length']:,} token context)" if m and m.get("context_length") else ""
        msg = "; ".join(parts) + f". Strong model {model} is available{extra}."
        fast = fast_model()
        if fast and fast != model:
            if ids and fast not in ids:
                return {"ok": False, "message": msg + f" But the fast model '{fast}' is not in OpenRouter's model list."}
            msg += f" Fast model {fast} is available."
        r = routing()
        msg += " Routing: " + ", ".join(f"{k} → {r[k]}" for k in STAGES) + "."
        return {"ok": True, "message": msg}


_models_cache: tuple[float, list[dict]] = (0.0, [])


async def list_models() -> list[dict]:
    """Public model catalog (no key needed). Cached for an hour."""
    global _models_cache
    if time.time() - _models_cache[0] < 3600 and _models_cache[1]:
        return _models_cache[1]
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.get(f"{OPENROUTER}/models")
        r.raise_for_status()
        out = []
        for m in r.json().get("data", []):
            p = m.get("pricing") or {}
            out.append({"id": m.get("id"), "name": m.get("name"), "context_length": m.get("context_length"),
                        "prompt": p.get("prompt"), "completion": p.get("completion")})
        out.sort(key=lambda x: x["id"] or "")
        _models_cache = (time.time(), out)
        return out
    except (httpx.HTTPError, ValueError):
        return _models_cache[1]


# ------------------------------------------------------------------ Anthropic (optional)
class Anthropic:
    name = "anthropic"

    def _client(self):
        import anthropic
        key = db.get_setting("ai_api_key") or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise LLMError("No Anthropic API key configured — add one in Settings → AI.")
        return anthropic.AsyncAnthropic(api_key=key)

    async def stream(self, system, messages, model, max_tokens, on_text, json_mode=False) -> ChatResult:
        import anthropic
        res = ChatResult(model=model)
        try:
            async with self._client().beta.messages.stream(
                model=model, max_tokens=max_tokens, system=system,
                thinking={"type": "adaptive"},
                output_config={"effort": "high"},
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
                messages=messages,
            ) as stream:
                async for ev in stream:
                    if ev.type == "content_block_delta":
                        if ev.delta.type == "text_delta":
                            res.text += ev.delta.text
                            await _emit(on_text, "text", ev.delta.text)
                        elif ev.delta.type == "thinking_delta":
                            res.reasoning += ev.delta.thinking
                            await _emit(on_text, "reasoning", ev.delta.thinking)
                final = await stream.get_final_message()
        except anthropic.AuthenticationError:
            raise LLMError("Anthropic API key is missing or invalid (Settings → AI).")
        except anthropic.RateLimitError:
            raise LLMError("Anthropic rate limit hit — try again shortly.")
        except anthropic.APIStatusError as e:
            raise LLMError(f"Anthropic API error {e.status_code}: {e.message}")
        except anthropic.APIConnectionError:
            raise LLMError("Could not reach the Anthropic API.")
        if final.stop_reason == "refusal":
            raise LLMError("The model declined this request.")
        res.finish = final.stop_reason
        res.model = final.model
        try:  # token counts for the router's cost ledger (estimated from pricing; Anthropic returns no cost)
            res.usage = final.usage.model_dump()
        except Exception:  # noqa: BLE001
            pass
        return res

    async def test(self) -> dict:
        try:
            c = self._client()
            await c.models.retrieve(current_model())
            return {"ok": True, "message": f"Anthropic key is valid; model {current_model()} is available."}
        except LLMError as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:  # noqa: BLE001 – report, never leak the key
            return {"ok": False, "message": f"Anthropic check failed: {e.__class__.__name__}"}


PROVIDERS = {"openrouter": OpenRouter(), "anthropic": Anthropic()}


async def stream_chat(system: str, messages: list[dict], on_text: OnText | None = None,
                      max_tokens: int = 16000, model: str | None = None) -> ChatResult:
    p = PROVIDERS.get(provider_name())
    if not p:
        raise LLMError(f"Unknown AI provider '{provider_name()}'.")
    return await p.stream(system, messages, model or current_model(), max_tokens, on_text)


async def test_connection() -> dict:
    p = PROVIDERS.get(provider_name())
    if not p:
        return {"ok": False, "message": "Unknown provider"}
    return await p.test()
