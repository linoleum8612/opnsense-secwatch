"""Lemonade Server client — the ONLY LLM path (ARCHITECTURE §1, §6, §9).

Modes: live | mock. All traffic goes to LEMONADE_BASE_URL; the API key
never appears in exception text or logs. Budget guards apply to LIVE calls
only (mock hits don't count). Every call is recorded in llm_usage.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
from pydantic import BaseModel, ValidationError

from app import db
from app.config import Settings

logger = logging.getLogger(__name__)

# Reasoning models (GLM via opnsense-deep) can burn the whole max_tokens budget
# on hidden reasoning; lemond then answers content=null, sometimes HTTP 500
# ("type must be string, but is null"). One retry with doubled budget, cap 12000.
MAX_TOKENS_CAP = 12000

REPAIR_MESSAGE = (
    "Your previous reply was not valid JSON matching the required schema "
    "(it may have been empty or cut off). Respond again with ONE complete, "
    "valid JSON object only — no prose, no markdown fences."
)

_FENCE_RE = re.compile(r"^```[a-zA-Z0-9_-]*\s*\n?|\n?```\s*$")


# ---- errors (never include the API key) ----

class LemonadeError(Exception):
    """Base error for the Lemonade client."""


class LLMInvalidJSON(LemonadeError):
    """Model output failed JSON/schema validation, even after one repair retry."""


class LLMMockMiss(LemonadeError):
    """LLM_MODE=mock and no mock response is registered for this call."""


class LLMBudgetExceeded(LemonadeError):
    """Hourly call cap or daily token budget would be exceeded by a live call."""


@dataclass
class ChatResult:
    parsed: BaseModel
    raw_content: str
    usage: dict = field(default_factory=dict)
    latency_ms: float = 0.0
    cached: bool = False


class MockRegistry:
    """Deterministic canned responses for LLM_MODE=mock (pytest/CI only)."""

    _entries: list[tuple[Callable | str, dict]] = []

    @classmethod
    def register(cls, predicate_or_alias: Callable | str, json_dict: dict) -> None:
        """Register a response dict for an alias string, or a predicate
        called as predicate(model_alias, messages) -> bool. Last registered
        match wins."""
        cls._entries.append((predicate_or_alias, json_dict))

    @classmethod
    def clear(cls) -> None:
        cls._entries.clear()

    @classmethod
    def lookup(cls, model_alias: str, messages: list[dict]) -> dict:
        for matcher, response in reversed(cls._entries):
            if isinstance(matcher, str):
                if matcher == model_alias:
                    return response
            elif matcher(model_alias, messages):
                return response
        raise LLMMockMiss(f"no mock response registered for alias {model_alias!r}")


def _strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = _FENCE_RE.sub("", text)
    return text.strip()


class LemonadeClient:
    def __init__(
        self,
        settings: Settings,
        db_path: str,
        http: httpx.AsyncClient | None = None,
    ):
        self.settings = settings
        self.db_path = db_path
        self.base_url = settings.lemonade_base_url.rstrip("/")
        self._owns_http = http is None
        self._http = http or httpx.AsyncClient(timeout=30.0)
        # Set after a live HTTP 400 with reasoning_effort (strict/local
        # backends reject the parameter) — stop sending it for this client.
        self._effort_unsupported = False

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        key = self.settings.lemonade_api_key.get_secret_value()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    async def _record(
        self,
        model: str,
        usage: dict | None,
        latency_ms: float,
        cached: bool,
        ok: bool,
    ) -> None:
        usage = usage or {}
        # §14 DEBUG: alias + counters only. Never the prompt, the completion
        # text, the endpoint URL or the API key.
        logger.debug(
            "llm call alias=%s cached=%s ok=%s latency_ms=%.1f"
            " prompt_tokens=%d completion_tokens=%d",
            model, cached, ok, latency_ms,
            usage.get("prompt_tokens") or 0, usage.get("completion_tokens") or 0,
        )
        await db.record_llm_usage(
            model=model,
            prompt_tokens=usage.get("prompt_tokens") or 0,
            completion_tokens=usage.get("completion_tokens") or 0,
            latency_ms=latency_ms,
            cached=cached,
            ok=ok,
            db_path=self.db_path,
        )

    async def _check_budget(self) -> None:
        """Guards for LIVE calls only, checked against llm_usage."""
        now = time.time()
        row = await db.fetchone(
            "SELECT COUNT(*) AS n FROM llm_usage WHERE ts >= ? AND cached = 0",
            (now - 3600,),
            db_path=self.db_path,
        )
        if row and row["n"] >= self.settings.llm_max_calls_per_hour:
            raise LLMBudgetExceeded(
                f"LLM_MAX_CALLS_PER_HOUR ({self.settings.llm_max_calls_per_hour}) reached"
            )
        row = await db.fetchone(
            "SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS t"
            " FROM llm_usage WHERE ts >= ? AND cached = 0",
            (now - 86400,),
            db_path=self.db_path,
        )
        if row and row["t"] >= self.settings.llm_daily_token_budget:
            raise LLMBudgetExceeded(
                f"LLM_DAILY_TOKEN_BUDGET ({self.settings.llm_daily_token_budget}) reached"
            )

    @staticmethod
    def _validate(content: str, schema: type[BaseModel]) -> BaseModel:
        """Raises ValueError/ValidationError on empty, non-JSON or invalid output."""
        if not content or not content.strip():
            raise ValueError("empty content (reasoning model may have burned all tokens)")
        return schema.model_validate_json(_strip_fences(content))

    async def chat_json(
        self,
        model_alias: str,
        system: str,
        user: str,
        schema: type[BaseModel],
        max_tokens: int = 1500,
        timeout: float = 30,
        reasoning_effort: str | None = None,
    ) -> ChatResult:
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        params = {
            "temperature": 0,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }
        if reasoning_effort and not self._effort_unsupported:
            params["reasoning_effort"] = reasoning_effort
        mode = self.settings.llm_mode

        if mode == "mock":
            response_dict = MockRegistry.lookup(model_alias, messages)
            raw = json.dumps(response_dict)
            parsed = schema.model_validate(response_dict)
            # Recorded as cached so mock calls never count against budgets.
            await self._record(model_alias, None, 0.0, cached=True, ok=True)
            return ChatResult(parsed=parsed, raw_content=raw, usage={}, cached=False)

        # ---- live ----
        attempt_messages = list(messages)
        attempt_params = dict(params)
        attempt = 0
        while attempt < 2:  # initial try + ONE repair retry
            await self._check_budget()
            body = {"model": model_alias, "messages": attempt_messages, **attempt_params}
            started = time.perf_counter()
            try:
                response = await self._http.post(
                    f"{self.base_url}/chat/completions",
                    json=body,
                    headers=self._headers(),
                    timeout=timeout,
                )
            except httpx.HTTPError as exc:
                latency_ms = (time.perf_counter() - started) * 1000
                await self._record(model_alias, None, latency_ms, cached=False, ok=False)
                raise LemonadeError(
                    f"Lemonade unreachable ({type(exc).__name__})"
                ) from None
            latency_ms = (time.perf_counter() - started) * 1000
            if response.status_code == 400 and "reasoning_effort" in attempt_params:
                # Strict/local backends reject the parameter: retry once
                # without it (same attempt) and remember for this client.
                await self._record(model_alias, None, latency_ms, cached=False, ok=False)
                logger.debug("chat_json: HTTP 400 with reasoning_effort; retrying without it")
                self._effort_unsupported = True
                attempt_params.pop("reasoning_effort", None)
                continue
            if response.status_code == 500 and attempt == 0:
                # Live finding: exhausted token budget → content=null → lemond
                # answers HTTP 500. Treat like empty content: retry once with
                # max_tokens doubled (cap 12000).
                await self._record(model_alias, None, latency_ms, cached=False, ok=False)
                logger.debug("chat_json: HTTP 500; retrying once with doubled max_tokens")
                attempt_params["max_tokens"] = min(
                    attempt_params["max_tokens"] * 2, MAX_TOKENS_CAP
                )
                attempt += 1
                continue
            if response.status_code != 200:
                await self._record(model_alias, None, latency_ms, cached=False, ok=False)
                raise LemonadeError(
                    f"Lemonade chat/completions returned HTTP {response.status_code}"
                )
            try:
                data = response.json()
            except ValueError:
                data = {}
            usage = data.get("usage") or {}
            try:
                content = (data["choices"][0]["message"] or {}).get("content") or ""
            except (KeyError, IndexError, TypeError):
                content = ""
            try:
                parsed = self._validate(content, schema)
            except (ValueError, ValidationError) as exc:
                await self._record(model_alias, usage, latency_ms, cached=False, ok=False)
                if attempt == 0:
                    logger.debug(
                        "chat_json: invalid output (%s); retrying once", type(exc).__name__
                    )
                    if not content.strip():
                        # Empty content: reasoning models burn the whole budget
                        # on hidden reasoning — double max_tokens (cap 12000).
                        attempt_params["max_tokens"] = min(
                            attempt_params["max_tokens"] * 2, MAX_TOKENS_CAP
                        )
                    attempt_messages = attempt_messages + [
                        {"role": "assistant", "content": content},
                        {"role": "user", "content": REPAIR_MESSAGE},
                    ]
                    attempt += 1
                    continue
                raise LLMInvalidJSON(
                    "model returned invalid JSON after one repair retry"
                ) from None
            await self._record(model_alias, usage, latency_ms, cached=False, ok=True)
            return ChatResult(
                parsed=parsed,
                raw_content=content,
                usage=usage,
                latency_ms=latency_ms,
                cached=False,
            )
        raise LLMInvalidJSON("model returned invalid JSON after one repair retry")

    # ---- telemetry (never raises) ----

    async def telemetry(self) -> dict:
        import asyncio

        endpoints = {
            "system_info": "/system-info",
            "models": "/models",
            "stats": "/stats",
            "health": "/health",
        }

        async def fetch(path: str):
            response = await self._http.get(
                f"{self.base_url}{path}", headers=self._headers(), timeout=30.0
            )
            if response.status_code != 200:
                raise LemonadeError(f"HTTP {response.status_code}")
            return response.json()

        alias_ids = (self.settings.fast_model, self.settings.deep_model)

        async def fetch_aliases() -> dict:
            """Primary: GET {server_root}/internal/aliases (verified — the
            default /models list omits aliases whose target isn't downloaded).
            Fallback: GET {base}/models?show_all=true filtered to our aliases."""
            server_root = re.sub(r"/(api/v1|v1)$", "", self.base_url)
            try:
                response = await self._http.get(
                    f"{server_root}/internal/aliases",
                    headers=self._headers(),
                    timeout=30.0,
                )
                if response.status_code != 200:
                    raise LemonadeError(f"HTTP {response.status_code}")
                payload = response.json()
                entries = payload.get("aliases")
                if not isinstance(entries, list):
                    raise LemonadeError("unexpected aliases payload")
                by_alias = {e.get("alias"): e for e in entries if isinstance(e, dict)}
                return {
                    alias: (
                        {
                            "target": entry.get("target"),
                            "recipe": entry.get("recipe"),
                            "downloaded": entry.get("downloaded"),
                        }
                        if (entry := by_alias.get(alias)) is not None
                        else None
                    )
                    for alias in alias_ids
                }
            except (httpx.HTTPError, LemonadeError, ValueError) as primary_exc:
                primary_error = type(primary_exc).__name__
            try:
                response = await self._http.get(
                    f"{self.base_url}/models",
                    params={"show_all": "true"},
                    headers=self._headers(),
                    timeout=30.0,
                )
                if response.status_code != 200:
                    raise LemonadeError(f"HTTP {response.status_code}")
                entries = response.json().get("data") or []
                by_id = {m.get("id"): m for m in entries if isinstance(m, dict)}
                return {
                    alias: (
                        {
                            "target": entry.get("checkpoint"),
                            "recipe": entry.get("recipe"),
                            "downloaded": entry.get("downloaded"),
                        }
                        if (entry := by_id.get(alias)) is not None
                        else None
                    )
                    for alias in alias_ids
                }
            except (httpx.HTTPError, LemonadeError, ValueError, AttributeError) as exc:
                raise LemonadeError(
                    f"aliases unavailable (primary {primary_error},"
                    f" fallback {type(exc).__name__})"
                ) from None

        results = await asyncio.gather(
            *(fetch(p) for p in endpoints.values()),
            fetch_aliases(),
            return_exceptions=True,
        )
        data: dict = {}
        errors: dict = {}
        for name, result in zip(list(endpoints) + ["aliases"], results, strict=False):
            if isinstance(result, BaseException):
                data[name] = None
                errors[name] = f"{type(result).__name__}: {result}"
            else:
                data[name] = result

        model_entries = []
        if isinstance(data["models"], dict):
            model_entries = data["models"].get("data") or []
        model_ids = [m.get("id") for m in model_entries if isinstance(m, dict)]
        aliases = data["aliases"]
        if aliases is None:  # both sources failed — never raise
            aliases = {alias: None for alias in alias_ids}
        return {
            "system_info": data["system_info"],
            "models": model_ids,
            "aliases": aliases,
            "stats": data["stats"],  # tokens_per_second may be null (cloud) — kept as-is
            "health": data["health"],
            "reachable": not errors or any(v is not None for v in data.values()),
            "errors": errors,
        }