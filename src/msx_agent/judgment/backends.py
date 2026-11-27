"""Text-model transports for compile-time policy tooling only.

These backends are never called from an operating-loop playbook.  TASK-342's
policy compiler may use them to translate customer prose into a typed draft that
is validated, replayed, and human-signed before activation.

stdlib-only (urllib) — no new dependencies. Two providers:

- Ollama (``MSX_OLLAMA_MODEL``, default ``DEFAULT_OLLAMA_MODEL``, on Ollama Cloud). Ollama
  does not enforce JSON schema constraints, so callers must prompt for JSON and validate.
  ``MSX_OLLAMA_THINK`` bounds a thinking model's reasoning (default ``DEFAULT_OLLAMA_THINK``).
- Anthropic Messages API (``MSX_ANTHROPIC_MODEL``; no default, so a retired model is never
  called by accident).

Neither caps the answer below what the model can produce: a compile is only useful whole.
The runaway bound is time, ``MSX_COMPILE_TIMEOUT_S`` (default ``DEFAULT_COMPILE_TIMEOUT_S``).

Backends are transport only: a compile-time caller parses and validates their raw
text. Runtime judgment is limited to deterministic rules and typed TypeSafe Jev.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import Protocol


def clean_json(content: str) -> str:
    """Unwrap a JSON object from optional markdown fences or prose."""
    text = content.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else text
        text = text.rsplit("```", 1)[0]
    if not text.lstrip().startswith("{"):
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            text = text[start : end + 1]
    return text.strip()


class JudgmentError(RuntimeError):
    """The judgment layer could not produce a valid decision (caller falls back)."""


class LLMBackend(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


# Chosen 2026-10-15; deployments override it with MSX_OLLAMA_MODEL.
DEFAULT_OLLAMA_MODEL = "glm-5.3-flash"
DEFAULT_OLLAMA_THINK = "low"
# Ollama's API host (https://docs.ollama.com/cloud); OLLAMA_HOST points elsewhere.
DEFAULT_OLLAMA_HOST = "https://ollama.com"
# A compile is a background job, so no request deadline bounds it; this does. It stops a model
# that never finishes (glm-5.3-flash with unbounded thinking was still going after 8000 tokens)
# with about five times the slowest successful compile measured (glm-5.2: 61 s, 2026-10-15).
DEFAULT_COMPILE_TIMEOUT_S = 300.0
ANTHROPIC_API = "https://api.anthropic.com/v1"
ANTHROPIC_VERSION = "2023-06-01"


def ollama_model() -> str:
    """The Ollama model this deployment compiles with: ``MSX_OLLAMA_MODEL`` or the default."""
    return os.environ.get("MSX_OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL


def ollama_think() -> bool | str:
    """How long a thinking model may reason before answering: ``MSX_OLLAMA_THINK`` or the default.

    ``true`` or ``false`` turns thinking on or off; any other value (``low``, ``medium``,
    ``high``) is a level. Unbounded, glm-5.3-flash spent the compiler's whole
    ``num_predict`` budget thinking and never answered; with thinking off it wrote the same
    reasoning into its answer instead. Models without levels accept one and ignore it.
    """
    value = os.environ.get("MSX_OLLAMA_THINK", "").strip().lower() or DEFAULT_OLLAMA_THINK
    return {"true": True, "false": False}.get(value, value)


def anthropic_model() -> str | None:
    """The Anthropic model this deployment compiles with: ``MSX_ANTHROPIC_MODEL``, or none."""
    return os.environ.get("MSX_ANTHROPIC_MODEL") or None


def compile_timeout_s() -> float:
    """How long one compile request may run: ``MSX_COMPILE_TIMEOUT_S`` or the default."""
    raw = os.environ.get("MSX_COMPILE_TIMEOUT_S", "").strip()
    if not raw:
        return DEFAULT_COMPILE_TIMEOUT_S
    try:
        timeout = float(raw)
    except ValueError as exc:
        raise JudgmentError("MSX_COMPILE_TIMEOUT_S must be a number of seconds") from exc
    if timeout <= 0:
        raise JudgmentError("MSX_COMPILE_TIMEOUT_S must be greater than zero")
    return timeout


class OllamaBackend:
    def __init__(
        self,
        model: str | None = None,
        host: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
        think: bool | str | None = None,
    ):
        self.model = model or ollama_model()
        self.think = ollama_think() if think is None else think
        self.host = host or os.environ.get("OLLAMA_HOST") or DEFAULT_OLLAMA_HOST
        self.api_key = api_key or os.environ.get("OLLAMA_API_KEY", "")
        self.timeout = compile_timeout_s() if timeout is None else timeout
        self.name = f"ollama/{self.model}"

    def complete(self, system: str, user: str) -> str:
        body = json.dumps(
            {
                "model": self.model,
                "stream": False,
                "format": "json",
                "think": self.think,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                # temperature 0: the compiler's repair attempt assumes the same prompt gives
                # the same answer. No num_predict: Ollama's default lets the model finish.
                "options": {"temperature": 0},
            }
        ).encode()
        request = urllib.request.Request(
            f"{self.host}/api/chat",
            data=body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            reply = json.loads(response.read())
        if reply.get("done_reason") == "length":
            # With no num_predict, only the model's context window cuts an answer off. A cut-off
            # answer is never valid JSON, and a retry at temperature 0 is cut off again.
            raise JudgmentError(
                f"{self.name} ran out of context before it finished answering; "
                "lower MSX_OLLAMA_THINK or choose a model with a larger context"
            )
        return reply["message"]["content"]


class AnthropicBackend:
    def __init__(
        self, model: str | None = None, api_key: str | None = None, timeout: float | None = None
    ):
        self.model = model or anthropic_model()
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.timeout = compile_timeout_s() if timeout is None else timeout
        self.name = f"anthropic/{self.model or 'unset'}"
        self._max_tokens: int | None = None

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }

    def _model_max_tokens(self) -> int:
        """The model's own output limit, from the Models API (``max_tokens``: "Maximum value for
        the max_tokens parameter when using this model",
        https://platform.claude.com/docs/en/api/models). A retired model is refused here."""
        if self._max_tokens is None:
            request = urllib.request.Request(
                f"{ANTHROPIC_API}/models/{urllib.parse.quote(str(self.model), safe='')}",
                headers=self._headers(),
                method="GET",
            )
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                info = json.loads(response.read())
            if info.get("lifecycle") == "retired":
                raise JudgmentError(f"{self.name} is retired; set MSX_ANTHROPIC_MODEL to a model")
            if not isinstance(info.get("max_tokens"), int) or info["max_tokens"] < 1:
                raise JudgmentError(f"the Models API gave no max_tokens for {self.name}")
            self._max_tokens = info["max_tokens"]
        return self._max_tokens

    def complete(self, system: str, user: str) -> str:
        if not self.model:
            raise JudgmentError("MSX_ANTHROPIC_MODEL is not set")
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": self._model_max_tokens(),
                # The compiler's repair attempt assumes determinism (the API default is 1.0).
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            }
        ).encode()
        request = urllib.request.Request(
            f"{ANTHROPIC_API}/messages", data=body, headers=self._headers(), method="POST"
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            reply = json.loads(response.read())
        if reply.get("stop_reason") == "max_tokens":
            raise JudgmentError(
                f"{self.name} reached its output limit before it finished answering"
            )
        texts = [block["text"] for block in reply["content"] if block.get("type") == "text"]
        if not texts:
            raise JudgmentError("Anthropic response contained no text block")
        return "\n".join(texts)


def backend_from_name(name: str) -> object | None:
    """Resolve an operating-loop backend by short name.

    Runtime judgment is rules/typesafe only (iron rule 2, TASK-340); text
    transports are resolved separately via :func:`compiler_backend_from_name`
    by compile-time callers (the TASK-342 policy compiler in cli/portal).
    """
    if name == "rules":
        return None
    if name == "typesafe":
        # Local import avoids a module cycle: the typed client shares JudgmentError.
        from msx_agent.judgment.typesafe import TypeSafeBackend

        return TypeSafeBackend()
    raise ValueError(f"unknown judgment backend '{name}' (expected: rules, typesafe)")


def compiler_backend_from_name(name: str) -> OllamaBackend | AnthropicBackend:
    """Resolve a compile-time text backend for the policy compiler.

    This is the ONLY sanctioned constructor for text transports (iron rule 2):
    the operating loop never calls it.  Enforced structurally by
    ``tests/test_runtime_backend_boundaries.py``, which forbids runtime
    packages from importing ``backend_from_name``/transports and (via the
    separate FORBIDDEN check) any runtime resolver that could return them.
    """
    if name == "ollama":
        return OllamaBackend()
    if name == "anthropic":
        return AnthropicBackend()
    raise ValueError(f"unknown compiler backend '{name}' (expected: ollama, anthropic)")
