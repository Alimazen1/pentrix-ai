"""Safe, shared LLM access layer for PENTRIX  (AI is strictly additive, never required).

EVERY LLM call in the backend (summary, analysis, and the future PoC / remediation / agent-mode phases)
must go through this module. It guarantees:

  * it NEVER raises: no key, 401/402/403/429/5xx, timeouts, network errors, malformed or empty replies,
    missing SDK, bugs -> a clean ``LLMResult(ok=False, status="unavailable", reason=...)``;
  * callers keep their non-AI fallback (template / rules) and just check ``result.ok``;
  * the API key is read from the environment at call time, held only in memory, and is never logged,
    returned, stored in a result, or included in an error detail (all details are scrubbed);
  * a hard overall timeout, no SDK-level retries, and a small in-memory circuit breaker so that a dead
    key / exhausted balance does not add a slow failing call to every scan.

Public API
----------
    llm_configured() -> bool
    llm_info() -> dict                       # model / base host / configured flag - never the key
    await chat(messages, *, purpose, ...) -> LLMResult
    await chat_json(messages, *, purpose, validate=None, ...) -> LLMResult   # .data holds parsed JSON
    ai_fields(result_or_None) -> {"ai_status": "ok"|"unavailable", "ai_reason": str}
    reset_breaker()                          # tests / ops

``LLMResult.status`` is ``"ok"`` or ``"unavailable"``; ``.reason`` is one of: ok, no_key, disabled,
auth_401, payment_402, forbidden_403, rate_limited_429, server_error, http_error, timeout, network,
bad_response, error, circuit_open.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import httpx

DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_BASE_URL = "https://api.openai.com/v1"

# Reasons that mean "AI was simply not set up" (reports should not nag about these).
QUIET_REASONS = frozenset({"no_key", "disabled"})

# Failures that will not fix themselves within seconds -> open the breaker so later calls fail fast.
_BREAKER_SECONDS = {"auth_401": 300, "payment_402": 300, "forbidden_403": 300, "rate_limited_429": 60}
_breaker: Dict[str, Any] = {}            # fingerprint(not the key) -> (monotonic deadline, original reason)
_breaker_lock = threading.Lock()

_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_\-]{6,}|Bearer\s+[A-Za-z0-9._\-]{8,})")


@dataclass
class LLMResult:
    ok: bool
    status: str                      # "ok" | "unavailable"
    reason: str                      # see module doc
    text: str = ""
    data: Any = None                 # parsed JSON for chat_json()
    detail: str = ""                 # short, scrubbed, human-readable
    model: str = ""
    purpose: str = ""
    elapsed_ms: int = 0
    usage: Dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:      # `if result:` == ok
        return self.ok

    def __repr__(self) -> str:       # never anything secret anyway; kept compact for logs
        return f"LLMResult(status={self.status}, reason={self.reason}, purpose={self.purpose})"


# ------------------------------------------------------------------ config (env read at call time)
def _key() -> str:
    return (os.getenv("PENTRIX_OPENAI_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()


def _model(override: Optional[str] = None) -> str:
    return (override or os.getenv("PENTRIX_SUMMARY_MODEL") or os.getenv("OPENAI_MODEL") or DEFAULT_MODEL).strip()


def _base_url() -> str:
    return (os.getenv("OPENAI_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")


def _enabled() -> bool:
    return os.getenv("PENTRIX_AI_ENABLED", "1") != "0"


def _timeout(override: Optional[float] = None) -> float:
    if override:
        return float(override)
    try:
        return float(os.getenv("PENTRIX_LLM_TIMEOUT") or os.getenv("PENTRIX_SUMMARY_TIMEOUT") or 30)
    except ValueError:
        return 30.0


def llm_configured() -> bool:
    return bool(_key()) and _enabled()


def llm_info() -> Dict[str, Any]:
    """Safe diagnostics: never contains the key."""
    return {"configured": llm_configured(), "enabled": _enabled(), "model": _model(),
            "base_host": urlparse(_base_url()).netloc}


def _scrub(text: str, limit: int = 200) -> str:
    t = str(text or "")
    k = _key()
    if k:
        t = t.replace(k, "[redacted]")
    t = _SECRET_RE.sub("[redacted]", t)
    return " ".join(t.split())[:limit]


def _fingerprint() -> str:
    # not derived from the key's content in a reversible way; distinguishes base+key presence only
    return f"{_base_url()}|{hash(_key()) & 0xFFFFFF:x}"


def reset_breaker() -> None:
    with _breaker_lock:
        _breaker.clear()


def _fail(reason: str, purpose: str, detail: str = "", model: str = "", t0: Optional[float] = None) -> LLMResult:
    secs = _BREAKER_SECONDS.get(reason)
    if secs:
        with _breaker_lock:
            _breaker[_fingerprint()] = (time.monotonic() + secs, reason)
    return LLMResult(False, "unavailable", reason, detail=_scrub(detail), model=model, purpose=purpose,
                     elapsed_ms=int((time.monotonic() - t0) * 1000) if t0 else 0)


def _classify_http(code: int) -> str:
    return {401: "auth_401", 402: "payment_402", 403: "forbidden_403", 429: "rate_limited_429"}.get(
        code, "server_error" if code >= 500 else "http_error")


# ------------------------------------------------------------------ core call
# Transient failures worth a bounded retry (providers such as Gemini return sporadic 500/503).
_RETRY_REASONS = frozenset({"server_error", "network", "rate_limited_429"})


def _retries() -> int:
    try:
        return max(0, min(4, int(os.getenv("PENTRIX_LLM_RETRIES", "2"))))
    except ValueError:
        return 2


async def chat(
    messages: List[Dict[str, str]], *, purpose: str = "generic", model: Optional[str] = None,
    temperature: float = 0.2, max_tokens: Optional[int] = None, json_mode: bool = False,
    timeout: Optional[float] = None, retries: Optional[int] = None,
) -> LLMResult:
    """One chat completion with a small bounded retry on transient errors. NEVER raises
    (except asyncio.CancelledError so scan stop still works)."""
    n = _retries() if retries is None else max(0, int(retries))
    res = await _chat_once(messages, purpose=purpose, model=model, temperature=temperature,
                           max_tokens=max_tokens, json_mode=json_mode, timeout=timeout)
    attempt = 0
    while not res.ok and res.reason in _RETRY_REASONS and attempt < n:
        attempt += 1
        if res.reason == "rate_limited_429":
            if attempt > 1:       # one polite retry only for 429, then let the breaker take over
                break
            delay = min(max(float(res.usage.get("retry_after") or 4), 1.0), 10.0)
        else:
            try:
                base_delay = max(0.5, min(10.0, float(os.getenv("PENTRIX_LLM_BACKOFF") or 1.5)))
            except ValueError:
                base_delay = 1.5
            delay = base_delay * (2 ** (attempt - 1))
        with _breaker_lock:            # the retry decides the breaker, not the first failure
            _breaker.pop(_fingerprint(), None)
        await asyncio.sleep(delay)
        res = await _chat_once(messages, purpose=purpose, model=model, temperature=temperature,
                               max_tokens=max_tokens, json_mode=json_mode, timeout=timeout)
    # Optional second model for provider-side overload (e.g. Gemini "503 high demand"): one extra attempt only.
    fb = (os.getenv("PENTRIX_LLM_FALLBACK_MODEL") or "").strip()
    if (not res.ok and res.reason in ("server_error", "timeout") and fb and fb != _model(model)):
        res2 = await _chat_once(messages, purpose=purpose, model=fb, temperature=temperature,
                                max_tokens=max_tokens, json_mode=json_mode, timeout=timeout)
        if res2.ok:
            return res2
    if attempt and not res.ok and res.reason in _BREAKER_SECONDS:
        with _breaker_lock:
            _breaker[_fingerprint()] = (time.monotonic() + _BREAKER_SECONDS[res.reason], res.reason)
    return res


async def _chat_once(
    messages: List[Dict[str, str]], *, purpose: str, model: Optional[str],
    temperature: float, max_tokens: Optional[int], json_mode: bool, timeout: Optional[float],
) -> LLMResult:
    t0 = time.monotonic()
    mdl = ""
    try:
        if not _enabled():
            return LLMResult(False, "unavailable", "disabled", purpose=purpose, detail="AI disabled by config")
        key = _key()
        if not key:
            return LLMResult(False, "unavailable", "no_key", purpose=purpose, detail="no API key configured")
        with _breaker_lock:
            until, why = _breaker.get(_fingerprint(), (0.0, ""))
        if until > time.monotonic():   # report the ORIGINAL cause (e.g. payment_402), not a generic one
            return LLMResult(False, "unavailable", why or "circuit_open", purpose=purpose,
                             detail="recent AI failure; skipping calls during a short cooldown")
        mdl = _model(model)
        tmo = _timeout(timeout)
        body: Dict[str, Any] = {"model": mdl, "messages": messages, "temperature": temperature}
        if max_tokens:
            body["max_tokens"] = int(max_tokens)
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        # OpenRouter: reasoning models (e.g. DeepSeek V4) think by default and the thinking tokens count
        # against max_tokens, which can truncate/empty the JSON. Disable it for DeepSeek models only
        # (additive; other providers/models get the unchanged body).
        if "deepseek" in (mdl or "").lower():
            body["reasoning"] = {"enabled": False}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(tmo, connect=min(10.0, tmo))) as client:
                resp = await asyncio.wait_for(
                    client.post(f"{_base_url()}/chat/completions", json=body,
                                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}),
                    timeout=tmo + 5,
                )
        except (asyncio.TimeoutError, httpx.TimeoutException):
            return _fail("timeout", purpose, f"no reply within {tmo:.0f}s", mdl, t0)
        except httpx.HTTPError as e:
            return _fail("network", purpose, type(e).__name__, mdl, t0)
        if resp.status_code != 200:
            snippet = ""
            try:
                _j = resp.json()
                if isinstance(_j, list) and _j and isinstance(_j[0], dict):   # Gemini wraps errors in a list
                    _j = _j[0]
                err = _j.get("error", {}) if isinstance(_j, dict) else {}
                snippet = (" ".join(str(err.get(k)) for k in ("status", "code", "type", "message") if err.get(k))
                           if isinstance(err, dict) else str(err))
            except Exception:
                pass
            reason = _classify_http(resp.status_code)
            low = f"{snippet} {resp.text[:400] if reason == 'http_error' or resp.status_code == 429 else ''}".lower()
            # Providers differ: Gemini answers a bad key with 400 API_KEY_INVALID and an exhausted
            # quota with 429 RESOURCE_EXHAUSTED; OpenAI uses 429 insufficient_quota for no credit.
            if resp.status_code in (400, 403) and ("api_key_invalid" in low or "api key not valid" in low
                                                   or "invalid api key" in low or "valid api key" in low or "permission_denied" in low):
                reason = "auth_401"
            elif ("insufficient_quota" in low or "billing" in low or "credit" in low
                  or ("resource_exhausted" in low and "per day" in low)):
                reason = "payment_402"
            r = _fail(reason, purpose, f"HTTP {resp.status_code} {snippet}", mdl, t0)
            ra = resp.headers.get("retry-after")
            if ra and ra.replace(".", "", 1).isdigit():
                r.usage = {"retry_after": float(ra)}
            return r
        try:
            payload = resp.json()
            text = (payload["choices"][0]["message"]["content"] or "").strip()
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        except Exception:
            return _fail("bad_response", purpose, "malformed completion payload", mdl, t0)
        if not text:
            return _fail("bad_response", purpose, "empty completion", mdl, t0)
        return LLMResult(True, "ok", "ok", text=text, model=mdl, purpose=purpose, usage=usage,
                         elapsed_ms=int((time.monotonic() - t0) * 1000))
    except asyncio.CancelledError:
        raise
    except BaseException as e:  # noqa: BLE001 - the whole point: nothing escapes
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        return _fail("error", purpose, type(e).__name__, mdl, t0)


def _parse_json(text: str) -> Any:
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t[:4].lower() == "json":
            t = t[4:]
    return json.loads(t)


async def chat_json(
    messages: List[Dict[str, str]], *, purpose: str = "generic",
    validate: Optional[Callable[[Any], Any]] = None, **kw: Any,
) -> LLMResult:
    """chat() + JSON parse (+ optional validator that raises/returns falsy on bad shape). Never raises.
    A reply that is not usable JSON (truncated / wrong shape) is retried once."""
    json_mode = kw.pop("json_mode", True)
    res = await _chat_json_once(messages, purpose, validate, json_mode, kw)
    if not res.ok and res.reason == "bad_response":
        res = await _chat_json_once(messages, purpose, validate, json_mode, kw)
    return res


async def _chat_json_once(messages, purpose, validate, json_mode, kw) -> LLMResult:
    res = await chat(messages, purpose=purpose, json_mode=json_mode, **kw)
    if not res.ok:
        return res
    try:
        data = _parse_json(res.text)
        if validate is not None:
            out = validate(data)
            if out is False:
                raise ValueError("validation failed")
            if out is not None and out is not True:
                data = out
        res.data = data
        return res
    except Exception as e:  # noqa: BLE001
        return LLMResult(False, "unavailable", "bad_response", detail=_scrub(f"unusable JSON ({type(e).__name__})"),
                         model=res.model, purpose=purpose, elapsed_ms=res.elapsed_ms)


def ai_fields(res: Optional[LLMResult]) -> Dict[str, str]:
    """Flag block to merge into any AI-bearing result so reports can say 'AI unavailable, used fallback'."""
    if res is None:
        return {"ai_status": "unavailable", "ai_reason": "no_key" if not llm_configured() else "disabled"}
    return {"ai_status": res.status, "ai_reason": res.reason}


def ai_note(ai_status: Optional[str], ai_reason: Optional[str]) -> str:
    """Report line for a degraded run; empty when AI worked or was simply not configured."""
    if ai_status == "unavailable" and (ai_reason or "") not in QUIET_REASONS | {""}:
        return f"AI unavailable ({ai_reason}), used offline fallback"
    return ""


# ------------------------------------------------------------------ streaming (Copilot)
@dataclass
class StreamEvent:
    kind: str                      # "delta" | "done" | "error"
    text: str = ""
    reason: str = ""               # for "error": same vocabulary as LLMResult.reason
    detail: str = ""
    model: str = ""
    usage: Dict[str, Any] = field(default_factory=dict)


async def chat_stream(
    messages: List[Dict[str, str]], *, purpose: str = "copilot", model: Optional[str] = None,
    temperature: float = 0.2, max_tokens: Optional[int] = None, timeout: Optional[float] = None,
):
    """Stream one chat completion as StreamEvent objects (OpenAI-compatible SSE).
    Same guarantees as chat(): never raises (except CancelledError, so a client disconnect stops the
    upstream request), never exposes the key, respects the circuit breaker. Ends with exactly one
    "done" or "error" event. No retries once text has started flowing."""
    t0 = time.monotonic()
    mdl = _model(model)
    try:
        if not _enabled():
            yield StreamEvent("error", reason="disabled", detail="AI disabled by config"); return
        key = _key()
        if not key:
            yield StreamEvent("error", reason="no_key", detail="no API key configured"); return
        with _breaker_lock:
            until, why = _breaker.get(_fingerprint(), (0.0, ""))
        if until > time.monotonic():
            yield StreamEvent("error", reason=why or "circuit_open", detail="recent AI failure; cooling down"); return
        tmo = _timeout(timeout)
        body: Dict[str, Any] = {"model": mdl, "messages": messages, "temperature": temperature, "stream": True,
                                "stream_options": {"include_usage": True}}
        if max_tokens:
            body["max_tokens"] = int(max_tokens)
        if "deepseek" in (mdl or "").lower():
            body["reasoning"] = {"enabled": False}
        got_text = False
        usage: Dict[str, Any] = {}
        async with httpx.AsyncClient(timeout=httpx.Timeout(tmo, connect=min(10.0, tmo))) as client:
            try:
                async with client.stream("POST", f"{_base_url()}/chat/completions", json=body,
                                         headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                                                  "Accept": "text/event-stream"}) as resp:
                    if resp.status_code != 200:
                        raw = (await resp.aread())[:600].decode("utf-8", "replace")
                        reason = _classify_http(resp.status_code)
                        low = raw.lower()
                        if resp.status_code in (400, 403) and ("api key" in low or "api_key_invalid" in low or "permission_denied" in low):
                            reason = "auth_401"
                        elif "insufficient_quota" in low or "billing" in low or "credit" in low:
                            reason = "payment_402"
                        r = _fail(reason, purpose, f"HTTP {resp.status_code}", mdl, t0)
                        yield StreamEvent("error", reason=r.reason, detail=r.detail, model=mdl); return
                    async for line in resp.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if data == "[DONE]":
                            break
                        try:
                            obj = json.loads(data)
                        except ValueError:
                            continue
                        if isinstance(obj.get("usage"), dict):
                            usage = obj["usage"]
                        for ch in obj.get("choices") or []:
                            piece = ((ch.get("delta") or {}).get("content")) or ""
                            if piece:
                                got_text = True
                                yield StreamEvent("delta", text=piece, model=mdl)
            except (asyncio.TimeoutError, httpx.TimeoutException):
                r = _fail("timeout", purpose, f"no reply within {tmo:.0f}s", mdl, t0)
                yield StreamEvent("error", reason=r.reason, detail=r.detail, model=mdl); return
            except httpx.HTTPError as e:
                r = _fail("network", purpose, type(e).__name__, mdl, t0)
                yield StreamEvent("error", reason=r.reason, detail=r.detail, model=mdl); return
        if not got_text:
            r = _fail("bad_response", purpose, "empty completion", mdl, t0)
            yield StreamEvent("error", reason=r.reason, detail=r.detail, model=mdl); return
        yield StreamEvent("done", model=mdl, usage=usage)
    except asyncio.CancelledError:
        raise
    except GeneratorExit:
        raise
    except BaseException as e:  # noqa: BLE001
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        yield StreamEvent("error", reason="error", detail=_scrub(type(e).__name__), model=mdl)
