"""Notifications: delivered to the channels an operator configures, every attempt in the outbox.

No channel needs a tenant permission:

- Webhook: POST msx's own JSON event to an operator-configured https URL.
- Teams: POST an Adaptive Card message to a Teams Workflows webhook URL, the shape
  Learn documents for the "When a Teams webhook request is received" trigger
  (sources.TEAMS_WORKFLOWS_WEBHOOK).

Graph's chatMessage and sendMail calls would need ChannelMessage.Send and Mail.Send,
which the tenant hasn't granted msx, so msx doesn't use them.

``notify`` records each event per configured channel, then delivers it within its
caller's deadline (``deadline.default_deadline``), or, inside ``delivered_after()``,
once that block (and any lock it holds) has ended. One sender at a time claims an
entry. An entry a channel could take later (a throttle or an outage) stays pending,
and the worker retries it on the worker recipe's cadence (``hosting.backoff``) for as
long as it stays retryable. An outbox entry says where it
went and what answered.

A Teams or webhook URL is an operator's, so msx sends only to a public address:
it resolves the host, refuses a loopback, private, link-local or otherwise
non-global answer, and connects to the address it checked.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import socket
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo

import httpx
from pydantic import BaseModel, Field, field_validator

from msx_agent import sources
from msx_agent.deadline import bounded, default_deadline, outlives_its_request
from msx_agent.graph.live import deadline_transport
from msx_agent.hosting import LEASE_SECONDS, backoff
from msx_agent.persistence import Backend, FileBackend
from msx_agent.persistence.protocols import MaskedDocument

LOGGER = logging.getLogger(__name__)

Channel = Literal["teams", "webhook"]
CHANNELS: tuple[Channel, ...] = ("teams", "webhook")
DeliveryStatus = Literal["pending", "sending", "delivered", "failed", "not_sent"]
# Someone was told: the channel took it.
TOLD: frozenset[str] = frozenset({"delivered"})

# Teams throttles a webhook above four requests in a one-second window and asks
# callers to retry with exponential backoff (sources.TEAMS_WORKFLOWS_WEBHOOK): within
# one delivery, the first retry waits out that window and each next one doubles it.
# A delivery ends by its caller's deadline (a request's time left; in the worker, the
# per-call bound): what hasn't landed by then is left pending for the worker.
FIRST_RETRY_S = 1.0
# Teams refuses a webhook message over 28 KB (sources.TEAMS_WORKFLOWS_WEBHOOK).
TEAMS_MESSAGE_BYTES = 28 * 1024
_TRUNCATED = " … (truncated; the whole text is in msx's outbox)"
_RETRYABLE = frozenset({408, 425, 429, 500, 502, 503, 504})
_NOT_DELIVERED_YET = "Recorded before msx delivered notifications; never sent."
NOT_PUBLIC = "refused: not a public address"
# A notify-window grant's promise is that people hear before each change.
NO_DELIVERING_CHANNEL = (
    "A notify-window grant tells people before each change, and no notification channel "
    "is set up to send. An admin sets one up under Monitor, Notifications."
)


def _https_url(value: str) -> str:
    value = value.strip()
    if value:
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("must be an https:// URL")
    return value


class NotificationConfig(BaseModel):
    """Where notifications go. No channel until an operator chooses one."""

    channels: list[Channel] = Field(default_factory=list)
    # A Teams Workflows webhook URL ("Send webhook alerts to a channel").
    teams_webhook_url: str = ""
    webhook_url: str = ""

    @field_validator("teams_webhook_url", "webhook_url")
    @classmethod
    def _https(cls, value: str) -> str:
        return _https_url(value)

    @field_validator("channels")
    @classmethod
    def _unique(cls, value: list[Channel]) -> list[Channel]:
        return list(dict.fromkeys(value))


class NotificationSettings(BaseModel):
    """An admin's change: a field left out (None) keeps its saved value."""

    channels: list[Channel] | None = None
    teams_webhook_url: str | None = None
    webhook_url: str | None = None


class OutboxEntry(BaseModel):
    at: datetime
    channel: Channel
    event: str
    # What msx sends: method, target and payload. Never a webhook URL itself: a
    # Workflows URL carries its signature, and viewers read the outbox.
    request: dict[str, Any]
    source: str
    scenario: str = ""  # which scenario recorded this ("" on pre-label entries)
    dedup_key: str = ""
    status: DeliveryStatus = "not_sent"
    target: str = ""  # where it went: a webhook's host
    attempts: int = 0
    result: str = _NOT_DELIVERED_YET
    delivered_at: datetime | None = None
    # A retryable answer: when the worker tries again, and the recipe wait that set it.
    next_attempt_at: datetime | None = None
    backoff_s: float = 0.0
    # The sender holding it (status "sending") and until when.
    claim_token: str = ""
    claim_until: datetime | None = None


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""


class _NotPublic(Exception):
    pass


def _resolve(host: str, port: int) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def _public_target(url: str, resolve: Callable[[str, int], list[str]]) -> tuple[str, str, str]:
    """(the URL aimed at the address checked, its Host header, the name TLS verifies).

    Every address the name resolves to must be public: one private answer among
    public ones is how a rebinding name gets inside. msx connects to the address it
    checked, so a second lookup can't swap it."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    checked = []
    for raw in resolve(host, parts.port or 443):
        address = ipaddress.ip_address(raw.split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        checked.append(address)
    if not checked or not all(a.is_global and not a.is_multicast for a in checked):
        raise _NotPublic
    literal = f"[{checked[0]}]" if checked[0].version == 6 else str(checked[0])
    named = host if parts.port is None else f"{host}:{parts.port}"
    netloc = literal if parts.port is None else f"{literal}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, "")), named, host


_DEFERRED: ContextVar[list[tuple[Notifier, list[OutboxEntry]]] | None] = ContextVar(
    "msx_notify_deferred", default=None
)


@contextmanager
def delivered_after() -> Iterator[None]:
    """Record notifications inside the block; deliver them once it has ended.

    Wrap a block that holds a lock, so a slow channel never holds the lock. Nested
    blocks defer to the outermost; what can't be delivered stays for the worker."""
    if _DEFERRED.get() is not None:
        yield
        return
    held: list[tuple[Notifier, list[OutboxEntry]]] = []
    token = _DEFERRED.set(held)
    try:
        yield
    finally:
        _DEFERRED.reset(token)
        for notifier, entries in held:
            try:
                notifier.deliver(entries)
            except Exception:  # recorded and pending: the worker sends it
                LOGGER.exception("notification delivery failed; the worker retries it")


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - len(_TRUNCATED)] + _TRUNCATED


def _teams_card(text: str) -> dict[str, Any]:
    # The Adaptive Card message Learn's Workflows webhook sample posts; "wrap" keeps
    # a long line readable (sources.ADAPTIVE_CARD_TEXT).
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.2",
                    "body": [{"type": "TextBlock", "text": text, "wrap": True}],
                },
            }
        ],
    }


def _teams_payload(event: str) -> dict[str, Any]:
    text = f"[msx-agent] {event}"
    payload = _teams_card(text)
    size = len(json.dumps(payload).encode())
    if size > TEAMS_MESSAGE_BYTES:
        # Cut by the overflow (bytes bound characters from above), then re-check.
        keep = max(0, len(text) - (size - TEAMS_MESSAGE_BYTES) - len(_TRUNCATED.encode()))
        payload = _teams_card(text[:keep] + _TRUNCATED)
    return payload


def _default_transport() -> httpx.BaseTransport:
    # Every socket operation of a send gets only the caller's time left, so a peer
    # trickling its answer can't hold a send past the deadline.
    return deadline_transport()


class Notifier:
    def __init__(
        self,
        data_dir: Path,
        config: NotificationConfig | None = None,
        *,
        backend: Backend | None = None,
        tenant_timezone: str | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep=time.sleep,
        resolve: Callable[[str, int], list[str]] | None = None,
    ):
        self.backend = backend or FileBackend(Path(data_dir), Path(data_dir) / "tenant_state.json")
        self.outbox_path = Path(data_dir) / "notifications_outbox.jsonl"
        self.config_path = Path(data_dir) / "notifications_config.json"
        self.tenant_timezone = tenant_timezone
        self._transport = transport
        self._sleep = sleep
        self._resolve = resolve or _resolve
        # Read on first use: the outbox is readable even when the settings aren't.
        self._config = config

    @property
    def config(self) -> NotificationConfig:
        if self._config is None:
            payload = self.backend.docs.get("notification_config", "config")
            # No recipients until an operator sets them.
            self._config = (
                NotificationConfig.model_validate(payload)
                if payload is not None
                else NotificationConfig()
            )
        return self._config

    def save_config(self, config: NotificationConfig) -> None:
        self._config = config
        self.backend.docs.put("notification_config", "config", config.model_dump(mode="json"))

    def update_config(self, change: NotificationSettings) -> NotificationConfig:
        try:
            current = self.config.model_dump()
        except MaskedDocument:
            current = {}  # a masked record is replaced, never merged into
        config = NotificationConfig.model_validate(current | change.model_dump(exclude_none=True))
        self.save_config(config)
        return config

    # -- where each channel can deliver --------------------------------------

    def unavailable(self, channel: Channel) -> str | None:
        """Why ``channel`` can't deliver as configured; None when it can."""
        cfg = self.config
        if channel == "teams":
            return (
                None
                if cfg.teams_webhook_url
                else "No Teams Workflows webhook URL: in Teams, add the channel's "
                "'Send webhook alerts to a channel' workflow and paste its URL."
            )
        return None if cfg.webhook_url else "No webhook URL."

    def ready_channels(self) -> list[Channel]:
        """Chosen channels set up so msx can send on them (not that a send landed)."""
        return [channel for channel in self.config.channels if self.unavailable(channel) is None]

    def public_config(self) -> dict[str, Any]:
        """The settings a viewer may read: where each channel goes, never a webhook URL,
        and what the channel's latest notification met."""
        cfg = self.config
        latest: dict[str, OutboxEntry] = {entry.channel: entry for entry in self.outbox()}
        return {
            "channels": cfg.channels,
            "teams_webhook_host": _host(cfg.teams_webhook_url),
            "webhook_host": _host(cfg.webhook_url),
            "availability": {
                channel: {
                    "ready": reason is None,
                    "reason": reason,
                    "last": _latest(latest.get(channel)),
                }
                for channel in CHANNELS
                for reason in [self.unavailable(channel)]
            },
        }

    # -- recording and delivery --------------------------------------------

    def _day(self, at: datetime) -> str:
        # Dedup is once per tenant day; until an admin sets the tenant's zone, UTC's.
        zone = ZoneInfo(self.tenant_timezone) if self.tenant_timezone else UTC
        return at.astimezone(zone).date().isoformat()

    def _render(self, channel: Channel, event: str, scenario: str, at: datetime) -> OutboxEntry:
        cfg = self.config
        if channel == "teams":
            request = {"method": "POST", "payload": _teams_payload(event)}
            target, source = _host(cfg.teams_webhook_url), sources.TEAMS_WORKFLOWS_WEBHOOK
        else:
            request = {
                "method": "POST",
                "payload": {"source": "msx-agent", "scenario": scenario, "event": event},
            }
            target, source = _host(cfg.webhook_url), "msx webhook contract"
        identity = [scenario, channel, event, request, self._day(at)]
        key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        if channel == "webhook":
            # A sender that died mid-send can send again once its claim lapses: the
            # key lets a receiver drop the second copy.
            request["payload"]["dedup_key"] = key
        reason = self.unavailable(channel)
        return OutboxEntry(
            at=at,
            channel=channel,
            event=event,
            request=request | {"target": target},
            source=source,
            scenario=scenario,
            dedup_key=key,
            status="pending" if reason is None else "not_sent",
            target=target,
            result="" if reason is None else reason,
        )

    def notify(self, events: list[str], scenario: str = "") -> list[OutboxEntry]:
        """Record each event on every configured channel, then deliver it.

        Recording is idempotent per (scenario, channel, event, request, tenant day):
        an unchanged event re-observed the same day is not recorded or sent again.
        Inside ``delivered_after()`` the entries return pending and go out when the
        block ends."""
        entries = self.record(events, scenario)
        deferred = _DEFERRED.get()
        if deferred is not None:
            deferred.append((self, entries))
            return entries
        return self.deliver(entries)

    def record(self, events: list[str], scenario: str = "") -> list[OutboxEntry]:
        """Store each event per configured channel; return the entries this call stored."""
        prior_keys = {entry.dedup_key for entry in self.outbox() if entry.dedup_key}
        at = datetime.now(UTC)
        entries: list[OutboxEntry] = []
        for event in events:
            for channel in self.config.channels:
                entry = self._render(channel, event, scenario, at)
                if entry.dedup_key not in prior_keys:
                    entries.append(entry)
                    prior_keys.add(entry.dedup_key)
        stored = set(self.backend.outbox.append([e.model_dump(mode="json") for e in entries]))
        return [entry for entry in entries if entry.dedup_key in stored]

    def deliver(self, entries: list[OutboxEntry]) -> list[OutboxEntry]:
        """Send within the caller's deadline; what can't land in time stays pending."""
        due = default_deadline()
        with bounded(due):
            return [self._deliver(entry, due.at) for entry in entries]

    def deliver_pending(self) -> list[OutboxEntry]:
        """The worker's pass: send what is due again, oldest first."""
        due = default_deadline()
        with bounded(due):
            return [
                self._deliver(entry, due.at)
                for entry in self.outbox()
                if entry.status in {"pending", "sending"}
            ]

    def next_due(self) -> datetime | None:
        """When an undelivered entry is next due a send, for the worker's sleep."""
        due = [
            (entry.claim_until if entry.status == "sending" else entry.next_attempt_at) or entry.at
            for entry in self.outbox()
            if entry.status in {"pending", "sending"}
        ]
        return min(due, default=None)

    def told(self, keys: list[str]) -> bool:
        """Whether any of these entries reached someone (delivered)."""
        wanted = set(keys)
        return any(e.dedup_key in wanted and e.status in TOLD for e in self.outbox())

    def outcomes(self, keys: list[str]) -> list[OutboxEntry]:
        wanted = set(keys)
        return [entry for entry in self.outbox() if entry.dedup_key in wanted]

    def _send(self, entry: OutboxEntry, timeout: float) -> tuple[str, str]:
        """One POST: (outcome, what answered); outcome is a status or "retry"."""
        payload = entry.request.get("payload", {})
        cfg = self.config
        configured = cfg.teams_webhook_url if entry.channel == "teams" else cfg.webhook_url
        if not configured:
            return "not_sent", self.unavailable(entry.channel) or ""
        try:
            url, named, tls_name = _public_target(configured, self._resolve)
        except _NotPublic:
            return "failed", NOT_PUBLIC
        headers = {"Host": named}
        extensions = {"sni_hostname": tls_name}
        transport = self._transport or _default_transport()
        with httpx.Client(transport=transport, timeout=timeout) as client:
            response = client.post(url, json=payload, headers=headers, extensions=extensions)
        answer = f"HTTP {response.status_code}"
        if not response.is_success:
            return ("retry" if response.status_code in _RETRYABLE else "failed"), answer
        return "delivered", answer

    def _deliver(self, entry: OutboxEntry, deadline: float) -> OutboxEntry:
        if entry.status not in {"pending", "sending"} or time.monotonic() >= deadline:
            return entry  # done, or no time: still due for the next pass
        token = uuid.uuid4().hex
        now = datetime.now(UTC)
        # The claim lasts the send's deadline and then the recipe's lease, so a send
        # that finished in time records its answer before anyone may take it over.
        left = deadline - time.monotonic()
        claimed = self.backend.outbox.claim(
            entry.dedup_key, token, now=now, until=now + timedelta(seconds=left + LEASE_SECONDS)
        )
        if claimed is None:
            return entry  # another sender has it, or it isn't due yet
        entry = OutboxEntry.model_validate(claimed)
        wait, outcome = FIRST_RETRY_S, "retry"
        while (left := deadline - time.monotonic()) > 0:
            entry.attempts += 1
            try:
                outcome, entry.result = self._send(entry, left)
            except (httpx.HTTPError, OSError, ValueError) as exc:
                outcome, entry.result = "retry", type(exc).__name__
            if outcome != "retry" or time.monotonic() + wait >= deadline:
                break
            self._sleep(wait)
            wait *= 2
        if outcome == "retry":
            # Retryable for as long as the channel says so: the worker tries again
            # on the recipe's cadence.
            entry.status = "pending"
            entry.backoff_s = backoff(entry.backoff_s)
            entry.next_attempt_at = datetime.now(UTC) + timedelta(seconds=entry.backoff_s)
        else:
            entry.status = cast(DeliveryStatus, outcome)
            entry.next_attempt_at = None
            if outcome in TOLD:
                entry.delivered_at = datetime.now(UTC)
        entry.claim_token, entry.claim_until = "", None
        # What answered is recorded whatever the caller has left: a send that ended
        # at its deadline would otherwise stay "sending" until its claim lapsed, and
        # be sent again. This one wait gets the per-call bound.
        with outlives_its_request():
            self.backend.outbox.finish(entry.dedup_key, token, entry.model_dump(mode="json"))
        return entry

    def outbox(self) -> list[OutboxEntry]:
        return [OutboxEntry.model_validate(doc) for doc in self.backend.outbox.list()]


def _latest(entry: OutboxEntry | None) -> dict[str, Any] | None:
    """What a channel's most recent notification met, for the Notifications page."""
    if entry is None:
        return None
    return {
        "status": entry.status,
        "at": (entry.delivered_at or entry.at).isoformat(),
        "result": entry.result,
        "next_attempt_at": entry.next_attempt_at.isoformat() if entry.next_attempt_at else None,
    }
