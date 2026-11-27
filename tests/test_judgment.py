"""The judgment seam contract: Jev's typed answers decide only what the policy's
hard gates leave open, receipts are never the LLM's to mint, and every failure
mode degrades to the policy's hard gates and its no-decision outcome."""

import json
import urllib.error

import pytest

from msx_agent.gates import evaluate, load_default_policy, vulnerability_evidence
from msx_agent.judgment.backends import (
    DEFAULT_COMPILE_TIMEOUT_S,
    AnthropicBackend,
    JudgmentError,
    OllamaBackend,
    backend_from_name,
)
from msx_agent.judgment.typesafe import (
    ChoiceAnswer,
    ScoreAnswer,
    SystemOneResponse,
    TypeSafeBackend,
)
from msx_agent.playbooks.vra_expedite import decide
from msx_agent.verbs.vra import VERBS

# A transport-level question payload: these tests exercise the HTTP client, not a policy.
_QUESTIONS = {
    "first": {
        "type": "noul",
        "instructions": "Is the first premise true?",
        "criteria": {"true": "It holds.", "false": "It does not hold."},
    },
    "second": {
        "type": "noul",
        "instructions": "Is the second premise true?",
        "criteria": {"true": "It holds.", "false": "It does not hold."},
    },
}


class FakeTypeSafe:
    model = "jev-1.13.0"

    def __init__(self, response: SystemOneResponse | Exception):
        self.response = response
        self.calls: list[tuple[object, object]] = []

    def system_one(self, *, state, questions) -> SystemOneResponse:
        self.calls.append((state, questions))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def _jev_response(
    action: str = "expedite",
    confidence: float = 0.86,
) -> SystemOneResponse:
    return SystemOneResponse.model_validate(
        {
            "model": "jev-1.13.0",
            "answers": {
                "action": {
                    "type": "choice",
                    "choice": action,
                    "probabilities": {"expedite": 0.93, "wait": 0.07},
                    "confidence": confidence,
                },
            },
        }
    )


# CVE-2026-0002 is Medium with no exploit activity: no packaged hard gate decides it,
# so it is the CVE Jev is asked about.
@pytest.fixture
def impact(client):
    return VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0002")


def test_decide_without_backend_applies_only_the_policys_hard_gates(impact) -> None:
    decision = decide("CVE-2026-0002", impact, None)
    assert decision.judgment_source == "rules"
    assert decision.action == "wait"
    assert "no hard gate decided and judgment was unavailable" in decision.rationale


def test_backend_registry_accepts_only_runtime_backends() -> None:
    assert backend_from_name("rules") is None
    assert isinstance(backend_from_name("typesafe"), TypeSafeBackend)
    for name in ("ollama", "anthropic", "gpt-teapot"):
        with pytest.raises(ValueError, match="expected: rules, typesafe"):
            backend_from_name(name)


def test_valid_jev_judgment_uses_typed_answers_and_unchanged_receipts(impact) -> None:
    backend = FakeTypeSafe(_jev_response())
    decision = decide("CVE-2026-0002", impact, backend)

    assert decision.action == "expedite"
    assert decision.judgment_source == "jev:jev-1.13.0"
    assert decision.confidence == 0.86
    assert decision.signals == {}
    assert decision.receipts == impact.receipts
    assert "decision_gate=action" in decision.rationale
    state, questions = backend.calls[0]
    assert state["vulnerability"]["severity"] == "Medium"
    default = load_default_policy("vuln-remediation")
    assert questions == {gate.id: gate.question() for gate in default.judgments}
    assert all("weight" not in question for question in questions.values())


@pytest.mark.parametrize(
    "answer",
    [
        {
            "type": "choice",
            "choice": "expedite",
            "probabilities": {"expedite": float("nan"), "wait": 0.5},
            "confidence": 0.8,
        },
        {
            "type": "choice",
            "choice": "expedite",
            "probabilities": {"expedite": 0.8, "wait": 0.2},
            "confidence": float("nan"),
        },
        {"type": "noul", "noul": float("nan")},
    ],
)
def test_jev_schema_rejects_non_finite_probabilities(answer) -> None:
    with pytest.raises(ValueError):
        SystemOneResponse.model_validate({"model": "jev-1.13.0", "answers": {"answer": answer}})


def test_jev_failure_falls_back_to_the_no_decision_wait_and_records_reason(impact) -> None:
    decision = decide(
        "CVE-2026-0002",
        impact,
        FakeTypeSafe(JudgmentError("schema exploded")),
    )
    assert decision.action == "wait"
    assert decision.judgment_source == "rules (Jev fallback — schema exploded)"
    assert "no hard gate decided and judgment was unavailable (schema exploded)" in (
        decision.rationale
    )
    assert decision.signals == {}


def test_typesafe_backend_registry_entry_is_pinned(monkeypatch) -> None:
    monkeypatch.delenv("MSX_TYPESAFE_MODEL", raising=False)
    backend = backend_from_name("typesafe")
    assert isinstance(backend, TypeSafeBackend)
    assert backend.model == "jev-1.13.0"


class _Response:
    def __init__(self, payload: object):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self) -> bytes:
        return json.dumps(self.payload).encode()


def test_typesafe_transport_rejects_incomplete_schema(monkeypatch) -> None:
    monkeypatch.setattr(
        "msx_agent.judgment.typesafe.urllib.request.urlopen",
        lambda *args, **kwargs: _Response(
            {
                "model": "jev-1.13.0",
                "answers": {"first": {"type": "noul", "noul": 0.5}},
            }
        ),
    )
    with pytest.raises(JudgmentError, match="answer ids differ"):
        TypeSafeBackend(api_key="test").system_one(state={}, questions=_QUESTIONS)


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (TimeoutError("timed out"), "transport failed"),
        (
            urllib.error.HTTPError("https://api.typesafe.ai", 401, "unauthorized", {}, None),
            "authentication failed",
        ),
    ],
)
def test_typesafe_transport_errors_raise_judgment_error(monkeypatch, failure, message) -> None:
    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr("msx_agent.judgment.typesafe.time.sleep", lambda _: None)
    monkeypatch.setattr("msx_agent.judgment.typesafe.urllib.request.urlopen", fail)
    with pytest.raises(JudgmentError, match=message):
        TypeSafeBackend(api_key="test").system_one(state={}, questions=_QUESTIONS)


def _ollama_reply(monkeypatch, reply: dict[str, object]) -> list[dict[str, object]]:
    sent: list[dict[str, object]] = []

    def answer(request, timeout):
        sent.append(json.loads(request.data))
        return _Response(reply)

    monkeypatch.setattr("msx_agent.judgment.backends.urllib.request.urlopen", answer)
    return sent


@pytest.mark.parametrize(
    ("setting", "think"),
    [(None, "low"), (" ", "low"), ("high", "high"), ("false", False), ("True", True)],
)
def test_ollama_bounds_thinking_by_msx_ollama_think(monkeypatch, setting, think) -> None:
    if setting is None:
        monkeypatch.delenv("MSX_OLLAMA_THINK", raising=False)
    else:
        monkeypatch.setenv("MSX_OLLAMA_THINK", setting)
    sent = _ollama_reply(monkeypatch, {"done_reason": "stop", "message": {"content": "{}"}})

    assert OllamaBackend(api_key="test").complete("system", "user") == "{}"
    assert sent[0]["think"] == think


def test_ollama_lets_the_model_finish_and_bounds_it_by_time(monkeypatch) -> None:
    monkeypatch.delenv("MSX_COMPILE_TIMEOUT_S", raising=False)
    sent = _ollama_reply(monkeypatch, {"done_reason": "stop", "message": {"content": "{}"}})

    backend = OllamaBackend(api_key="test")
    backend.complete("system", "user")

    assert "num_predict" not in sent[0]["options"]
    assert sent[0]["options"]["temperature"] == 0
    assert backend.timeout == DEFAULT_COMPILE_TIMEOUT_S
    monkeypatch.setenv("MSX_COMPILE_TIMEOUT_S", "45")
    assert OllamaBackend(api_key="test").timeout == 45


def test_ollama_reports_an_answer_cut_off_by_its_context(monkeypatch) -> None:
    _ollama_reply(
        monkeypatch,
        {"done_reason": "length", "message": {"content": "", "thinking": "Let me analyze"}},
    )

    with pytest.raises(JudgmentError, match="ran out of context .* MSX_OLLAMA_THINK"):
        OllamaBackend(model="glm-5.3-flash", api_key="test").complete("system", "user")


def _anthropic(monkeypatch, model_info: dict, reply: dict) -> list[tuple[str, dict | None]]:
    calls: list[tuple[str, dict | None]] = []

    def answer(request, timeout):
        body = json.loads(request.data) if request.data else None
        calls.append((request.full_url, body))
        return _Response(model_info if request.full_url.endswith("/models/claude-test") else reply)

    monkeypatch.setattr("msx_agent.judgment.backends.urllib.request.urlopen", answer)
    return calls


def test_anthropic_asks_for_the_models_own_output_limit_at_temperature_zero(monkeypatch) -> None:
    calls = _anthropic(
        monkeypatch,
        {"id": "claude-test", "lifecycle": "active", "max_tokens": 64000},
        {"stop_reason": "end_turn", "content": [{"type": "text", "text": "{}"}]},
    )

    assert AnthropicBackend(model="claude-test", api_key="test").complete("s", "u") == "{}"
    message = calls[-1][1]
    assert message is not None
    assert message["max_tokens"] == 64000
    assert message["temperature"] == 0


@pytest.mark.parametrize(
    ("model_info", "reply", "message"),
    [
        (
            {"lifecycle": "active", "max_tokens": 64000},
            {"stop_reason": "max_tokens", "content": [{"type": "text", "text": '{"a'}]},
            "output limit",
        ),
        ({"lifecycle": "retired", "max_tokens": 64000}, {}, "retired"),
    ],
)
def test_anthropic_refuses_cut_off_answers_and_retired_models(
    monkeypatch, model_info, reply, message
) -> None:
    _anthropic(monkeypatch, model_info, reply)
    with pytest.raises(JudgmentError, match=message):
        AnthropicBackend(model="claude-test", api_key="test").complete("s", "u")


def test_anthropic_needs_a_named_model(monkeypatch) -> None:
    monkeypatch.delenv("MSX_ANTHROPIC_MODEL", raising=False)
    with pytest.raises(JudgmentError, match="MSX_ANTHROPIC_MODEL is not set"):
        AnthropicBackend(api_key="test").complete("s", "u")


def _http_error(code: int, headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://api.typesafe.ai", code, "error", headers or {}, None)


def test_typesafe_retries_retryable_statuses_as_its_sdk_does(monkeypatch) -> None:
    attempts: list[int] = []
    slept: list[float] = []

    def flaky(*args, **kwargs):
        attempts.append(1)
        if len(attempts) == 1:
            raise _http_error(529)
        if len(attempts) == 2:
            raise _http_error(429, {"Retry-After": "2"})
        return _Response(
            {
                "model": "jev-1.13.0",
                "answers": {
                    "first": {"type": "noul", "noul": 0.9},
                    "second": {"type": "noul", "noul": 0.1},
                },
            }
        )

    monkeypatch.setattr("msx_agent.judgment.typesafe.time.sleep", slept.append)
    monkeypatch.setattr("msx_agent.judgment.typesafe.urllib.request.urlopen", flaky)
    TypeSafeBackend(api_key="test").system_one(state={}, questions=_QUESTIONS)

    assert len(attempts) == 3
    assert 0.375 <= slept[0] <= 0.5  # first SDK backoff: 0.5 s less up to 25% jitter
    assert slept[1] == 2.0  # the server's Retry-After wins


@pytest.mark.parametrize(("code", "attempts"), [(400, 1), (503, 3)])
def test_typesafe_stops_at_the_sdk_retry_limit(monkeypatch, code, attempts) -> None:
    calls: list[int] = []

    def fail(*args, **kwargs):
        calls.append(1)
        raise _http_error(code)

    monkeypatch.setattr("msx_agent.judgment.typesafe.time.sleep", lambda _: None)
    monkeypatch.setattr("msx_agent.judgment.typesafe.urllib.request.urlopen", fail)
    with pytest.raises(JudgmentError, match=f"HTTP {code}"):
        TypeSafeBackend(api_key="test").system_one(state={}, questions=_QUESTIONS)
    assert len(calls) == attempts


def test_typesafe_allows_exactly_two_decimal_rounding() -> None:
    # A real jev-1.13.0 answer (2026-10-15): 2.48 against 2.47 from its rounded probabilities.
    real = {
        "type": "score",
        "score": 2.48,
        "legend": {"0": "no impact", "1": "minor", "2": "moderate", "3": "major", "4": "critical"},
        "probabilities": {"0": 0.0, "1": 0.02, "2": 0.49, "3": 0.49, "4": 0.0},
        "confidence": 0.57,
    }
    assert ScoreAnswer.model_validate(real).score == 2.48
    # Five levels 0..4: rounding moves the weighted level by up to 0.005 x (0+1+2+3+4), and
    # the score's own rounding by 0.005 more, so 0.055 is the edge.
    assert ScoreAnswer.model_validate(real | {"score": 2.525})
    with pytest.raises(ValueError, match="probability-weighted"):
        ScoreAnswer.model_validate(real | {"score": 2.53})
    choice = {"type": "choice", "choice": "a", "confidence": 0.5}
    assert ChoiceAnswer.model_validate(choice | {"probabilities": {"a": 0.5, "b": 0.49}})
    with pytest.raises(ValueError, match="sum to 1"):
        ChoiceAnswer.model_validate(choice | {"probabilities": {"a": 0.5, "b": 0.48}})


def test_typesafe_requires_api_key() -> None:
    with pytest.raises(JudgmentError, match="TYPESAFE_API_KEY"):
        TypeSafeBackend(api_key="").system_one(state={}, questions=_QUESTIONS)


def test_policy_evaluation_rejects_wrong_typed_answer(impact) -> None:
    malformed = SystemOneResponse.model_validate(
        {"model": "jev-1.13.0", "answers": {"action": {"type": "noul", "noul": 0.9}}}
    )
    with pytest.raises(JudgmentError, match="not a Choice"):
        evaluate(
            load_default_policy("vuln-remediation"),
            vulnerability_evidence("CVE-2026-0002", impact),
            FakeTypeSafe(malformed),
        )
