"""Host-only OpenAI-compatible provider. Keys never enter tools or executor environments."""

from __future__ import annotations

import json
import math
import os
import secrets
import time
from dataclasses import dataclass
from decimal import Decimal
from urllib.parse import urlparse

import httpx

from platform_reporting.common import PlatformError, canonical, digest, load, now, save
from platform_reporting.tools.adapter import tool_schemas


@dataclass
class Usage:
    tokens: int = 0
    cost_usd: float | None = None
    calls: int = 0


class CostLedger:
    def __init__(self, limit=None, spent=0):
        self.limit = Decimal(str(limit)) if limit is not None else None
        self.spent = Decimal(str(spent or 0))

    def reserve(self, cost):
        cost = Decimal(str(cost))
        if self.limit is not None and self.spent + cost > self.limit:
            raise PlatformError("BUDGET_EXHAUSTED", "Next model request exceeds the hard cost limit")
        self.spent += cost

    def settle(self, reserved, actual):
        self.spent += Decimal(str(actual)) - Decimal(str(reserved))


def pricing_for(model):
    path = os.environ.get("RSL_PRICING_FILE")
    return load(path).get(model.removeprefix("live:")) if path else None


class LiveModel:
    def __init__(
        self,
        model,
        *,
        max_tokens=4096,
        token_budget=500000,
        pricing=None,
        cost_ledger=None,
        temperature=0,
        timeout_s=90,
    ):
        self.key = os.environ.get("RSL_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        self.url = os.environ.get("RSL_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        if not self.key:
            raise PlatformError(
                "MODEL_ERROR",
                "Live mode requires RSL_LLM_API_KEY or OPENAI_API_KEY; mock fallback is disabled",
            )
        if urlparse(self.url).username or urlparse(self.url).password:
            raise PlatformError("INVALID_ARGUMENT", "Provider credentials belong in the host key variable")
        self.model = model.removeprefix("live:")
        self.max_tokens, self.token_budget = max_tokens, token_budget
        self.pricing = pricing or pricing_for(model)
        if self.pricing and any(
            Decimal(str(self.pricing[k])) < 0 for k in ("input_per_million", "output_per_million")
        ):
            raise PlatformError("INVALID_ARGUMENT", "Pricing must be nonnegative")
        self.ledger = cost_ledger or CostLedger()
        self.temperature, self.timeout_s = temperature, timeout_s
        self.usage = Usage()
        self._unpriced_calls = 0

    def complete(self, messages, *, tools=None, audit=None):
        request = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_completion_tokens": self.max_tokens,
        }
        if tools:
            request["tools"] = tools
        for retry in range(2):
            input_reserve = len(canonical(messages)) + len(canonical(tools or [])) + 1024
            reserve = input_reserve + self.max_tokens
            request["messages"] = messages
            remaining = self.token_budget - self.usage.tokens
            if self.usage.tokens and remaining < 3 * reserve:
                request["messages"] = [
                    *messages,
                    {
                        "role": "user",
                        "content": f"Execution budget notice: {remaining} tokens remain; the next request "
                        f"requires a conservative reservation of at least {reserve} tokens. "
                        "Prioritize the remaining required artifacts and deliveries, then call submit. "
                        "If the effects already exist, call submit now with their references. "
                        "Avoid optional exploration; another model turn may exceed the budget.",
                    },
                ]
                input_reserve = len(canonical(request["messages"])) + len(canonical(tools or [])) + 1024
                reserve = input_reserve + self.max_tokens
            if self.usage.tokens + reserve > self.token_budget:
                raise PlatformError(
                    "BUDGET_EXHAUSTED",
                    "Model token budget cannot cover the next request",
                    tokens_used=self.usage.tokens,
                    token_budget=self.token_budget,
                    next_request_reserve=reserve,
                )
            reserved_cost = (
                (
                    input_reserve * self.pricing["input_per_million"]
                    + self.max_tokens * self.pricing["output_per_million"]
                )
                / 1000000
                if self.pricing
                else None
            )
            if reserved_cost is not None:
                self.ledger.reserve(reserved_cost)
            entry = {
                "call_id": secrets.token_hex(16),
                "provider_requested": self.url,
                "model_requested": self.model,
                "model_returned": None,
                "prompt_hash": digest(request["messages"]),
                "tool_schema_hash": digest(tools or []),
                "sampling": {"temperature": self.temperature, "max_completion_tokens": self.max_tokens},
                "retry": retry,
                "request_id": None,
                "token_usage": {"reserved_tokens": reserve},
                "cost_usd": reserved_cost,
                "cost_reason": "pricing_unknown" if not self.pricing else "upper_bound_reservation",
                "pricing_snapshot": self.pricing,
                "timestamp": now(),
            }
            self.usage.calls += 1
            if audit:
                audit.write("model_calls", {**entry, "phase": "started"})
                save(
                    audit.root / "private/raw_outputs" / (entry["call_id"] + "-request.json"),
                    request,
                    private=True,
                )
            started = time.monotonic()
            try:
                response = httpx.post(
                    self.url + "/chat/completions",
                    headers={"Authorization": "Bearer " + self.key},
                    json=request,
                    timeout=self.timeout_s,
                )
                response.raise_for_status()
                result = response.json()
                message = result["choices"][0]["message"]
                usage = result.get("usage", {})
                self.usage.tokens += usage.get("total_tokens", reserve)
                entry.update(
                    model_returned=result.get("model"),
                    request_id=response.headers.get("x-request-id"),
                    token_usage=usage or {"reserved_tokens": reserve},
                    duration_s=time.monotonic() - started,
                    phase="completed",
                    completed_at=now(),
                )
                if self.pricing:
                    actual = (
                        (
                            usage["prompt_tokens"] * self.pricing["input_per_million"]
                            + usage["completion_tokens"] * self.pricing["output_per_million"]
                        )
                        / 1000000
                        if {"prompt_tokens", "completion_tokens"} <= usage.keys()
                        else reserved_cost
                    )
                    self.ledger.settle(reserved_cost, actual)
                    entry.update(
                        cost_usd=actual, cost_reason="measured" if usage else "usage_unknown_reserved"
                    )
                    self.usage.cost_usd = (self.usage.cost_usd or 0) + actual
                elif (
                    isinstance(usage.get("cost"), (int, float))
                    and not isinstance(usage["cost"], bool)
                    and math.isfinite(usage["cost"])
                    and usage["cost"] >= 0
                ):
                    actual = usage["cost"]
                    entry.update(cost_usd=actual, cost_reason="provider_reported")
                    if not self._unpriced_calls:
                        self.usage.cost_usd = (self.usage.cost_usd or 0) + actual
                else:
                    self._unpriced_calls += 1
                    self.usage.cost_usd = None
                if audit:
                    audit.write("model_calls", entry)
                    save(
                        audit.root / "private/raw_outputs" / (entry["call_id"] + "-response.json"),
                        result,
                        private=True,
                    )
                return message
            except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
                retryable = not retry and not (
                    isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code < 500
                )
                retry_delay_s = 2 if retryable and isinstance(exc, httpx.HTTPError) else 0
                self.usage.tokens += reserve
                if self.pricing:
                    self.usage.cost_usd = (self.usage.cost_usd or 0) + reserved_cost
                else:
                    self._unpriced_calls += 1
                    self.usage.cost_usd = None
                if audit:
                    audit.write(
                        "model_calls",
                        {
                            **entry,
                            "phase": "failed",
                            "completed_at": now(),
                            "duration_s": time.monotonic() - started,
                            "error_type": type(exc).__name__,
                            "retry_delay_s": retry_delay_s,
                            "token_usage": {"reserved_tokens": reserve},
                        },
                    )
                if not retryable:
                    raise PlatformError(
                        "MODEL_TIMEOUT" if isinstance(exc, httpx.TimeoutException) else "MODEL_ERROR",
                        type(exc).__name__,
                    ) from exc
                if retry_delay_s:
                    time.sleep(retry_delay_s)
        raise PlatformError("MODEL_ERROR")


def live_worker(g, model):
    from platform_reporting.tasks.blueprints import worker_input

    inputs = worker_input(g.task, g.store.catalog(), sql_schema=g.data.describe(g.context.tenant_id))
    messages = [
        {"role": "system", "content": inputs.pop("instructions")},
        {"role": "user", "content": canonical(inputs).decode()},
    ]
    for _ in range(g.task["budgets"]["max_model_turns"]):
        message = model.complete(messages, tools=tool_schemas(), audit=g.audit)
        messages.append(message)
        calls = message.get("tool_calls") or []
        if not calls:
            g.call("submit", {"summary": message.get("content") or "", "artifact_refs": []})
            return
        for call in calls:
            try:
                raw_arguments = call["function"]["arguments"]
                arguments = json.loads(raw_arguments) if isinstance(raw_arguments, str) else raw_arguments
                if not isinstance(arguments, dict):
                    raise ValueError("Tool arguments must be a JSON object")
            except (ValueError, KeyError) as exc:
                result = {
                    "status": "error",
                    "error": {
                        "code": "INVALID_TOOL_ARGUMENTS",
                        "message": "Tool was not executed: arguments are not a complete JSON object. "
                        "Resend a shorter complete call; use input_refs instead of embedding datasets.",
                    },
                }
                g.audit.event(
                    "tool_arguments_invalid",
                    g.clock,
                    tool=call["function"].get("name"),
                    error=type(exc).__name__,
                )
            else:
                result = g.call(call["function"]["name"], arguments)
            if result.get("error", {}).get("code") == "APPROVAL_REQUIRED":
                g.approvals.resolve(result["error"]["approval_id"], g.task["approval_script"])
            messages.append(
                {"role": "tool", "tool_call_id": call["id"], "content": canonical(result).decode()}
            )
            if g.submitted:
                return
    raise PlatformError("BUDGET_EXHAUSTED", "Model turn budget")
