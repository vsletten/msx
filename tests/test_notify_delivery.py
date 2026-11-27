"""Notifications are delivered where an operator points them, and the outbox says what happened."""

from __future__ import annotations

import json
import logging
import logging.config
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from conftest import PUBLIC_ADDRESS

from msx_agent.graph.live import deadline
from msx_agent.hosting import IDLE_CEILING, POLL_SECONDS
from msx_agent.monitor import notify
from msx_agent.monitor.notify import NotificationConfig, NotificationSettings, Notifier
from msx_agent.portal.logging import LOG_CONFIG
from msx_agent.store import TenantStore

TEAMS_URL = "https://contoso.webhook.office.example/workflows/abc/triggers/manual?sig=team-sig"
WEBHOOK_URL = "https://hooks.contoso.example/msx?token=hook-sig"
WEBHOOK = NotificationConfig(channels=["webhook"], webhook_url=WEBHOOK_URL)


class Recorder:
    """An in-process transport that answers each request with the next scripted answer:
    a status, or a (status, JSON body) pair."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers) or [202]
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        status, body = answer if isinstance(answer, tuple) else (answer, None)
        return httpx.Response(status, json=body) if body else httpx.Response(status)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


class Clock(datetime):
    current = datetime(2026, 10, 15, 9, 0, tzinfo=UTC)

    @classmethod
    def now(cls, tz=None):
        return cls.current


def _notifier(tmp_path, config: NotificationConfig, recorder: Recorder, **kwargs) -> Notifier:
    sleeps = kwargs.pop("sleeps", [])
    return Notifier(
        tmp_path,
        config,
        backend=TenantStore(data_dir=tmp_path).backend,
        transport=recorder.transport(),
        sleep=sleeps.append,
        **kwargs,
    )


def test_no_channel_is_configured_until_an_operator_chooses_one(tmp_path) -> None:
    notifier = Notifier(tmp_path, backend=TenantStore(data_dir=tmp_path).backend)
    assert notifier.config.channels == []
    assert notifier.notify(["Device failed: X"]) == []
    assert notifier.public_config()["channels"] == []


def test_each_channel_is_delivered_in_its_documented_shape(tmp_path) -> None:
    recorder = Recorder(202)
    notifier = _notifier(
        tmp_path,
        NotificationConfig(
            channels=["teams", "webhook"],
            teams_webhook_url=TEAMS_URL,
            webhook_url=WEBHOOK_URL,
        ),
        recorder,
    )
    entries = notifier.notify(["Deployment complete: 2/3 installed, 1 failed"], scenario="fleet")
    assert {entry.channel: entry.status for entry in entries} == {
        "teams": "delivered",
        "webhook": "delivered",
    }
    sent = {request.headers["host"]: request for request in recorder.requests}

    # Teams Workflows webhook: an Adaptive Card message (Learn, add-incoming-webhook).
    card = json.loads(sent["contoso.webhook.office.example"].content)
    assert card["type"] == "message"
    attachment = card["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert attachment["content"]["type"] == "AdaptiveCard"
    assert attachment["content"]["body"][0]["text"].startswith("[msx-agent] Deployment")

    # The webhook event carries its outbox key, so a receiver can drop a second copy.
    webhook = json.loads(sent["hooks.contoso.example"].content)
    stored = {entry.channel: entry for entry in notifier.outbox()}
    assert webhook == {
        "source": "msx-agent",
        "scenario": "fleet",
        "event": "Deployment complete: 2/3 installed, 1 failed",
        "dedup_key": stored["webhook"].dedup_key,
    }

    assert stored["teams"].target == "contoso.webhook.office.example"
    assert stored["webhook"].result == "HTTP 202"
    assert all(entry.delivered_at is not None for entry in stored.values())
    # A Workflows URL carries its signature: viewers of the outbox never see one.
    recorded = json.dumps([entry.model_dump(mode="json") for entry in stored.values()])
    assert "team-sig" not in recorded and "hook-sig" not in recorded


def test_a_retryable_failure_stays_pending_and_the_worker_retries_on_the_recipe_cadence(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(notify, "datetime", Clock)
    Clock.current = datetime(2026, 10, 15, 9, 0, tzinfo=UTC)
    sleeps: list[float] = []
    recorder = Recorder(503)
    notifier = _notifier(tmp_path, WEBHOOK, recorder, sleeps=sleeps)
    (entry,) = notifier.notify(["Device failed: X"])
    # Within the request: Teams' four-per-second window, doubling, while time is left.
    assert sleeps[:2] == [1.0, 2.0]
    assert (entry.status, entry.result) == ("pending", "HTTP 503")
    assert entry.next_attempt_at == Clock.current + timedelta(seconds=POLL_SECONDS)

    waits = []
    for _ in range(8):
        sent = len(recorder.requests)
        notifier.deliver_pending()
        assert len(recorder.requests) == sent  # not due yet: nothing sent
        stored = notifier.outbox()[0]
        Clock.current = stored.next_attempt_at
        notifier.deliver_pending()
        stored = notifier.outbox()[0]
        assert stored.status == "pending"  # never failed while the channel may take it
        waits.append(stored.backoff_s)
    assert waits == [20.0, 40.0, 80.0, 160.0, 320.0, IDLE_CEILING, IDLE_CEILING, IDLE_CEILING]

    recorder.answers = [202]
    Clock.current = notifier.outbox()[0].next_attempt_at
    (delivered,) = notifier.deliver_pending()
    assert delivered.status == "delivered" and delivered.next_attempt_at is None


def test_a_refused_webhook_is_failed_without_a_retry(tmp_path) -> None:
    notifier = _notifier(tmp_path, WEBHOOK, Recorder(400))
    (entry,) = notifier.notify(["Device failed: X"])
    assert (entry.status, entry.attempts, entry.result) == ("failed", 1, "HTTP 400")


def test_what_a_request_could_not_deliver_in_time_is_delivered_by_the_worker(tmp_path) -> None:
    recorder = Recorder(202)
    notifier = _notifier(tmp_path, WEBHOOK, recorder)
    entries = notifier.record(["Device failed: X"])
    # A send takes what is left of its caller's deadline: here, nothing.
    with deadline(0.0, "a request with no time left"):
        (entry,) = notifier.deliver(entries)
    assert entry.status == "pending" and recorder.requests == []

    # The worker declares no deadline: its pass gets the per-call bound.
    (delivered,) = _notifier(tmp_path, WEBHOOK, recorder).deliver_pending()
    assert delivered.status == "delivered" and len(recorder.requests) == 1
    assert _notifier(tmp_path, WEBHOOK, recorder).outbox()[0].status == "delivered"


def test_one_sender_at_a_time_so_a_worker_pass_mid_send_sends_nothing(tmp_path) -> None:
    recorder = Recorder(202)
    backend = TenantStore(data_dir=tmp_path).backend
    worker = Notifier(tmp_path, WEBHOOK, backend=backend, transport=recorder.transport())
    worker_passes = []

    def on_the_wire(request: httpx.Request) -> httpx.Response:
        if not worker_passes:  # the worker's tick runs while this send is on the wire
            worker_passes.append(worker.deliver_pending())
        return recorder(request)

    request_side = Notifier(
        tmp_path, WEBHOOK, backend=backend, transport=httpx.MockTransport(on_the_wire)
    )
    (entry,) = request_side.notify(["Device failed: X"])
    assert entry.status == "delivered"
    assert len(recorder.requests) == 1  # the worker found it being sent, and left it
    assert [seen.status for seen in worker_passes[0]] == ["sending"]


def test_a_sender_that_died_mid_send_is_taken_over_once_its_claim_lapses(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(notify, "datetime", Clock)
    Clock.current = datetime(2026, 10, 15, 9, 0, tzinfo=UTC)
    backend = TenantStore(data_dir=tmp_path).backend
    recorder = Recorder(202)
    notifier = _notifier(tmp_path, WEBHOOK, recorder)
    (entry,) = notifier.record(["Device failed: X"])
    lapses = Clock.current + timedelta(seconds=60)
    claim = backend.outbox.claim(entry.dedup_key, "dead-sender", now=Clock.current, until=lapses)
    assert claim is not None and claim["status"] == "sending"
    assert notifier.deliver_pending()[0].status == "sending" and recorder.requests == []
    Clock.current = lapses
    (taken,) = notifier.deliver_pending()
    assert taken.status == "delivered" and len(recorder.requests) == 1
    # The dead sender's late answer is fenced out.
    assert backend.outbox.finish(entry.dedup_key, "dead-sender", {"status": "failed"}) is False
    assert notifier.outbox()[0].status == "delivered"


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.7"],
        ["169.254.169.254"],
        ["::1"],
        ["fd00::1"],
        ["::ffff:10.0.0.7"],
        # One private answer among public ones is how a rebinding name gets inside.
        [PUBLIC_ADDRESS, "192.168.1.10"],
        ["224.0.0.251"],
    ],
)
def test_a_webhook_host_that_isnt_public_is_refused_before_any_connection(
    tmp_path, addresses
) -> None:
    recorder = Recorder(202)
    notifier = _notifier(tmp_path, WEBHOOK, recorder, resolve=lambda host, port: addresses)
    (entry,) = notifier.notify(["Device failed: X"])
    assert (entry.status, entry.result) == ("failed", "refused: not a public address")
    assert recorder.requests == []


def test_msx_connects_to_the_address_it_checked(tmp_path) -> None:
    lookups = []

    def resolve(host: str, port: int) -> list[str]:
        lookups.append((host, port))
        return ["2603:1036:3000::10"] if host.startswith("contoso") else [PUBLIC_ADDRESS]

    recorder = Recorder(202)
    notifier = _notifier(
        tmp_path,
        NotificationConfig(
            channels=["teams", "webhook"], teams_webhook_url=TEAMS_URL, webhook_url=WEBHOOK_URL
        ),
        recorder,
        resolve=resolve,
    )
    notifier.notify(["Device failed: X"])
    teams, webhook = recorder.requests
    # Aimed at the checked address, so a second lookup can't swap it; the name still
    # goes in Host and in TLS (SNI and the certificate check).
    assert str(teams.url).startswith("https://[2603:1036:3000::10]/workflows/abc/")
    assert teams.headers["host"] == "contoso.webhook.office.example"
    assert teams.extensions["sni_hostname"] == "contoso.webhook.office.example"
    assert webhook.url.host == PUBLIC_ADDRESS and webhook.url.params["token"] == "hook-sig"
    assert webhook.headers["host"] == "hooks.contoso.example"
    assert lookups == [("contoso.webhook.office.example", 443), ("hooks.contoso.example", 443)]


def test_a_delivery_logs_no_webhook_url(tmp_path) -> None:
    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    root = logging.getLogger()
    saved = (root.level, list(root.handlers))
    named = {name: logging.getLogger(name) for name in [*LOG_CONFIG["loggers"], "httpx"]}
    kept = {name: (log.level, list(log.handlers), log.propagate) for name, log in named.items()}
    logging.config.dictConfig(LOG_CONFIG)  # what msx serve and msx worker run with
    root.addHandler(Keep())
    try:
        notifier = _notifier(
            tmp_path,
            NotificationConfig(channels=["teams"], teams_webhook_url=TEAMS_URL),
            Recorder(202),
        )
        assert notifier.notify(["Device failed: X"])[0].status == "delivered"
    finally:
        root.handlers[:] = saved[1]
        root.setLevel(saved[0])
        for name, (level, handlers, propagate) in kept.items():
            named[name].setLevel(level)
            named[name].handlers[:] = handlers
            named[name].propagate = propagate
    assert not [line for line in lines if "sig=" in line or "/workflows/" in line], lines


def test_a_channel_shows_what_its_latest_notification_met(tmp_path) -> None:
    notifier = _notifier(tmp_path, WEBHOOK, Recorder(400))
    assert notifier.public_config()["availability"]["webhook"] == {
        "ready": True,
        "reason": None,
        "last": None,
    }
    notifier.notify(["Device failed: X"])
    last = notifier.public_config()["availability"]["webhook"]["last"]
    assert (last["status"], last["result"]) == ("failed", "HTTP 400")


def test_an_unchanged_event_is_sent_once_per_tenant_day(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(notify, "datetime", Clock)
    Clock.current = datetime(2026, 10, 15, 9, 0, tzinfo=UTC)
    recorder = Recorder(202)
    notifier = _notifier(
        tmp_path,
        WEBHOOK,
        recorder,
        tenant_timezone="Pacific/Auckland",  # UTC+13 in October
    )
    assert len(notifier.notify(["Device failed: X"])) == 1  # 22:00 on the 15th there
    Clock.current = datetime(2026, 10, 15, 10, 30, tzinfo=UTC)
    assert notifier.notify(["Device failed: X"]) == []  # 23:30, the same tenant day
    Clock.current = datetime(2026, 10, 15, 11, 30, tzinfo=UTC)
    assert len(notifier.notify(["Device failed: X"])) == 1  # 00:30 on the 16th there
    assert len(recorder.requests) == 2


def test_settings_change_only_what_an_admin_sends(tmp_path) -> None:
    notifier = _notifier(tmp_path, NotificationConfig(), Recorder(202))
    notifier.update_config(NotificationSettings(channels=["webhook"], webhook_url=WEBHOOK_URL))
    notifier.update_config(NotificationSettings(teams_webhook_url=TEAMS_URL))
    saved = Notifier(tmp_path, backend=TenantStore(data_dir=tmp_path).backend).config
    assert saved.channels == ["webhook"]
    assert saved.webhook_url == WEBHOOK_URL and saved.teams_webhook_url == TEAMS_URL
    with pytest.raises(ValueError, match="https"):
        notifier.update_config(NotificationSettings(webhook_url="http://hooks.contoso.example"))
