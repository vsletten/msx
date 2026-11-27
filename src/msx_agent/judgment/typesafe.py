"""TypeSafe System One transport and typed Jev answers.

The client is deliberately stdlib-only.  It owns HTTP and schema validation; a
caller either receives a complete, typed response for every requested question
or a ``JudgmentError``.  No partial answer can cross the judgment seam.
"""

from __future__ import annotations

import json
import math
import os
import random
import time
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime
from typing import Annotated, Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from msx_agent.judgment.backends import JudgmentError
from msx_agent.wording import plural

TYPESAFE_URL = "https://api.typesafe.ai/v1/systemone"
DEFAULT_TYPESAFE_MODEL = "jev-1.13.0"

# TypeSafe reports probabilities and scores to two decimal places (measured over live
# jev-1.13.0 answers on 2026-10-15: sums off 1 by up to 0.01, a score off its rounded
# probabilities by 0.03). Each reported value is therefore within half a unit of the
# last place of the exact one, and the checks below allow exactly that much.
_HALF_UNIT = 0.005
_FLOAT_SLACK = 1e-9

# The request and retry policy of TypeSafe's own Python SDK (typesafe-sdk-python
# f36e68549cec: constants.py DEFAULT_TIMEOUT, _core/retry.py RetryPolicy). TypeSafe's API
# docs name 429 and 529 as retryable "with exponential backoff" and give no numbers
# (https://docs.typesafe.ai/api.md), so msx follows the vendor's client.
SDK_REQUEST_TIMEOUT_S = 10.0
SDK_MAX_RETRIES = 2
SDK_BACKOFF_INITIAL_S = 0.5
SDK_BACKOFF_MAX_S = 5.0
SDK_BACKOFF_JITTER = 0.25
SDK_RETRY_BUDGET_S = 30.0


def _retryable(status: int) -> bool:
    return status in (408, 429) or 500 <= status < 600


def _distribution_slack(count: int) -> float:
    """How far ``count`` two-decimal probabilities may sum from 1."""
    return _HALF_UNIT * count + _FLOAT_SLACK


class ChoiceAnswer(BaseModel):
    type: Literal["choice"]
    choice: str
    probabilities: dict[str, float]
    confidence: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_distribution(self) -> ChoiceAnswer:
        if self.choice not in self.probabilities:
            raise ValueError("choice is absent from probabilities")
        invalid_probability = any(
            not math.isfinite(value) or value < 0.0 or value > 1.0
            for value in self.probabilities.values()
        )
        if not self.probabilities or invalid_probability:
            raise ValueError("choice probabilities must be within [0, 1]")
        if abs(sum(self.probabilities.values()) - 1.0) > _distribution_slack(
            len(self.probabilities)
        ):
            raise ValueError("choice probabilities must sum to 1")
        return self


class NoulAnswer(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["noul"]
    probability: float = Field(alias="noul", ge=0.0, le=1.0, allow_inf_nan=False)


class ScoreAnswer(BaseModel):
    type: Literal["score"]
    score: float = Field(ge=0.0, allow_inf_nan=False)
    legend: dict[str, str]
    probabilities: dict[str, float]
    confidence: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_distribution(self) -> ScoreAnswer:
        levels = [str(index) for index in range(len(self.legend))]
        if len(levels) < 2 or set(self.legend) != set(levels):
            raise ValueError("score legend must contain ordered levels starting at 0")
        if set(self.probabilities) != set(levels):
            raise ValueError("score probabilities must match legend levels")
        invalid_probability = any(
            not math.isfinite(value) or value < 0.0 or value > 1.0
            for value in self.probabilities.values()
        )
        if invalid_probability or abs(sum(self.probabilities.values()) - 1.0) > _distribution_slack(
            len(levels)
        ):
            raise ValueError("score probabilities must be within [0, 1] and sum to 1")
        if self.score > len(levels) - 1:
            raise ValueError("score must be within the legend's level range")
        weighted = sum(int(level) * value for level, value in self.probabilities.items())
        # Each rounded probability moves the weighted level by up to its level times half a
        # unit, and the score itself is rounded too.
        score_slack = _HALF_UNIT * (sum(int(level) for level in levels) + 1) + _FLOAT_SLACK
        if abs(self.score - weighted) > score_slack:
            raise ValueError("score must equal the probability-weighted level")
        return self


TypedAnswer = Annotated[ChoiceAnswer | NoulAnswer | ScoreAnswer, Field(discriminator="type")]


class SystemOneResponse(BaseModel):
    model: str
    answers: dict[str, TypedAnswer]


@runtime_checkable
class TypeSafeClientProtocol(Protocol):
    model: str

    def system_one(
        self,
        *,
        state: str | dict[str, Any] | list[Any],
        questions: dict[str, dict[str, Any]],
    ) -> SystemOneResponse: ...


def typesafe_model() -> str:
    """The Jev model this deployment judges with: ``MSX_TYPESAFE_MODEL`` or the pinned default."""
    return os.environ.get("MSX_TYPESAFE_MODEL") or DEFAULT_TYPESAFE_MODEL


class TypeSafeBackend:
    """Synchronous TypeSafe HTTP client for Jev's typed System One endpoint."""

    name = "typesafe"

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
        url: str = TYPESAFE_URL,
    ) -> None:
        self.model = model or typesafe_model()
        self.api_key = api_key if api_key is not None else os.environ.get("TYPESAFE_API_KEY", "")
        self.timeout = timeout if timeout is not None else self._timeout_from_env()
        self.url = url

    @staticmethod
    def _timeout_from_env() -> float:
        raw = os.environ.get("MSX_TYPESAFE_TIMEOUT", "").strip()
        if not raw:
            return SDK_REQUEST_TIMEOUT_S
        try:
            timeout = float(raw)
        except ValueError as exc:
            raise JudgmentError("MSX_TYPESAFE_TIMEOUT must be a number of seconds") from exc
        if not math.isfinite(timeout) or timeout <= 0:
            raise JudgmentError("MSX_TYPESAFE_TIMEOUT must be greater than zero")
        return timeout

    def system_one(
        self,
        *,
        state: str | dict[str, Any] | list[Any],
        questions: dict[str, dict[str, Any]],
    ) -> SystemOneResponse:
        if not self.api_key:
            raise JudgmentError("TYPESAFE_API_KEY is not set")
        if not questions:
            raise JudgmentError("TypeSafe request requires at least one question")

        body = json.dumps(
            {"state": state, "model": self.model, "questions": questions},
            separators=(",", ":"),
        ).encode()
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                # Cloudflare rejects urllib's default Python-urllib signature (1010).
                "User-Agent": "msx-agent/0.1",
            },
            method="POST",
        )
        payload = self._send(request)

        try:
            result = SystemOneResponse.model_validate(payload)
            self._validate_answer_contract(result, questions)
        except (ValidationError, ValueError, TypeError) as exc:
            raise JudgmentError(f"TypeSafe response failed schema validation: {exc}") from exc
        return result

    def _send(self, request: urllib.request.Request) -> Any:
        """POST with TypeSafe's SDK retry policy: retryable statuses and timeouts are retried
        with jittered exponential backoff (or the server's Retry-After) inside the budget."""
        started = time.monotonic()
        attempt = 0
        while True:
            attempt += 1
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read())
            except urllib.error.HTTPError as exc:
                if exc.code == 401:
                    raise JudgmentError("TypeSafe authentication failed (HTTP 401)") from exc
                if not _retryable(exc.code):
                    raise JudgmentError(f"TypeSafe request failed (HTTP {exc.code})") from exc
                failure: Exception = exc
                delay = _retry_after(exc.headers)
            except (urllib.error.URLError, TimeoutError) as exc:
                failure, delay = exc, None
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise JudgmentError("TypeSafe response was not valid JSON") from exc
            if delay is None:
                delay = _backoff(attempt)
            spent = time.monotonic() - started
            if attempt > SDK_MAX_RETRIES or spent + delay >= SDK_RETRY_BUDGET_S:
                if isinstance(failure, urllib.error.HTTPError):
                    raise JudgmentError(
                        f"TypeSafe request failed (HTTP {failure.code}) after "
                        f"{plural(attempt, 'attempt')}"
                    ) from failure
                raise JudgmentError(
                    f"TypeSafe transport failed after {plural(attempt, 'attempt')}: {failure}"
                ) from failure
            time.sleep(delay)

    @staticmethod
    def _validate_answer_contract(
        result: SystemOneResponse,
        questions: dict[str, dict[str, Any]],
    ) -> None:
        expected = set(questions)
        actual = set(result.answers)
        if actual != expected:
            raise ValueError(
                f"answer ids differ from questions (missing={sorted(expected - actual)}, "
                f"unexpected={sorted(actual - expected)})"
            )
        for question_id, question in questions.items():
            answer = result.answers[question_id]
            question_type = question.get("type")
            if answer.type != question_type:
                raise ValueError(
                    f"answer '{question_id}' type '{answer.type}' does not match '{question_type}'"
                )
            if isinstance(answer, ChoiceAnswer):
                criteria = question.get("criteria")
                if not isinstance(criteria, dict) or set(answer.probabilities) != set(criteria):
                    raise ValueError(
                        f"answer '{question_id}' probabilities do not match choice criteria"
                    )
            if isinstance(answer, ScoreAnswer):
                criteria = question.get("criteria")
                legend = [answer.legend[str(index)] for index in range(len(answer.legend))]
                if not isinstance(criteria, list) or legend != criteria:
                    raise ValueError(f"answer '{question_id}' legend does not match score criteria")


def _backoff(attempt: int) -> float:
    """The SDK's delay before retry ``attempt``: doubling from the initial delay, capped, and
    shortened by up to the jitter fraction."""
    exponential = min(SDK_BACKOFF_MAX_S, SDK_BACKOFF_INITIAL_S * 2 ** (attempt - 1))
    return exponential * (1 - random.random() * SDK_BACKOFF_JITTER)  # noqa: S311 - not crypto


def _retry_after(headers: Any) -> float | None:
    """Seconds the server asked us to wait (``retry-after-ms`` or ``Retry-After``), if any."""
    if headers is None:
        return None
    milliseconds = headers.get("retry-after-ms")
    if milliseconds:
        try:
            return max(0.0, float(milliseconds) / 1000)
        except ValueError:
            pass
    value = headers.get("Retry-After")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
        except (TypeError, ValueError):
            return None
