"""Read-only expiry watchdog for Apple fleet-management survival artifacts."""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from msx_agent import sources
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph.port import GraphPort, GraphRouteError
from msx_agent.wording import plural


class NotifyMode(StrEnum):
    PER_EVENT = "per_event"
    DIGEST = "digest"


class _LearnPacket(BaseModel):
    """An API payload: the fields this brief reads, nothing else.

    A real tenant's answer carries more than the brief reads (``@odata.context``,
    ``@odata.type``, properties added over time), so extra fields are ignored.
    Enumerations are kept as strings: Graph adds members to evolvable enums
    (https://learn.microsoft.com/graph/best-practices-concept#handling-future-members-in-evolvable-enumerations).
    """

    model_config = ConfigDict(extra="ignore")


class ApnsCertificate(_LearnPacket):
    id: str
    appleIdentifier: str | None = None
    topicIdentifier: str | None = None
    lastModifiedDateTime: datetime | None = None
    expirationDateTime: datetime
    certificateUploadStatus: str | None = None
    certificateSerialNumber: str | None = None


class VppToken(_LearnPacket):
    id: str
    organizationName: str | None = None
    appleId: str | None = None
    expirationDateTime: datetime
    lastSyncDateTime: datetime | None = None
    state: str | None = None
    lastSyncStatus: str | None = None
    vppTokenAccountType: str | None = None
    automaticallyUpdateApps: bool | None = None
    countryOrRegion: str | None = None
    lastAppCount: int | None = None


class VppTokenCollection(_LearnPacket):
    value: list[VppToken]


class DepToken(_LearnPacket):
    id: str
    appleIdentifier: str | None = None
    tokenExpirationDateTime: datetime
    tokenName: str | None = None
    tokenType: str | None = None
    syncedDeviceCount: int | None = None
    lastSuccessfulSyncDateTime: datetime | None = None
    lastSyncErrorCode: int | None = None


class DepTokenCollection(_LearnPacket):
    value: list[DepToken]


class RenewalStep(BaseModel):
    kind: Literal["notice", "human_action", "verification"]
    instruction: str
    receipt: Receipt


class ExpiryItem(BaseModel):
    kind: Literal["apns", "vpp", "dep"]
    name: str
    expires_at: datetime
    days_remaining: int
    # Critical inside the runway the operator chose; ok outside it. No second tier:
    # nothing documents one.
    severity: Literal["critical", "ok"]
    receipt: Receipt
    renewal_runbook: list[RenewalStep] = Field(default_factory=list)


class WatchdogWindow(BaseModel):
    """How far ahead the watchdog flags a renewal when the operator doesn't say, and why."""

    within_days: int
    reason: str
    source: str


# The one default for the watchdog's runway; the portal hands it to the UI, which
# shows it rather than keeping its own. Learn's Intune tenant status page
# (sources.INTUNE_TENANT_STATUS), section "Connector status tab", lists under
# Warning: "The certificate or credential will expire within seven days". The same
# page names Apple Push Notification Services certificates as such a credential and
# has a "VPP Expiry Date" connector; it doesn't name the enrollment program token,
# which msx gives the same runway.
DEFAULT_WINDOW = WatchdogWindow(
    within_days=7,
    reason=(
        "Intune's connector status warns when a certificate or credential will expire "
        "within seven days."
    ),
    source=sources.INTUNE_TENANT_STATUS,
)


class NotConfigured(BaseModel):
    """An Apple artifact the tenant doesn't have: nothing to expire, not an error."""

    kind: Literal["apns", "vpp", "dep"]
    name: str
    receipt: Receipt


class NotificationLine(BaseModel):
    text: str
    receipts: list[Receipt] = Field(min_length=1)


class NotifyShape(BaseModel):
    per_event: list[NotificationLine]
    digest: list[NotificationLine]

    def for_mode(self, mode: NotifyMode) -> list[NotificationLine]:
        return self.per_event if mode == NotifyMode.PER_EVENT else self.digest


class WatchdogBrief(BaseModel):
    as_of: date
    within_days: int
    default_window: WatchdogWindow = DEFAULT_WINDOW
    headline: str
    headline_receipts: list[Receipt] = Field(min_length=1)
    items: list[ExpiryItem]
    not_configured: list[NotConfigured] = Field(default_factory=list)
    notify: NotifyShape

    def render(self, mode: NotifyMode = NotifyMode.DIGEST) -> str:
        lines = [self.headline]
        lines.extend(receipt.render() for receipt in self.headline_receipts)
        lines.extend(["", "RENEWAL RUNWAY"])
        for item in self.items:
            lines.append(
                f"[{item.severity.upper()}] {item.name}: {_expires(item.days_remaining)} "
                f"({item.expires_at.date().isoformat()})"
            )
            lines.append(item.receipt.render())
            for step in item.renewal_runbook:
                lines.append(f"  {step.kind.upper()}: {step.instruction}")
                lines.append(step.receipt.render())
        if self.not_configured:
            lines.extend(["", "NOT CONFIGURED"])
            for absent in self.not_configured:
                lines.append(f"[NOT CONFIGURED] {absent.name}")
                lines.append(absent.receipt.render())
        lines.extend(["", f"NOTIFY ({mode.value})"])
        for notice in self.notify.for_mode(mode):
            lines.append(notice.text)
            lines.extend(receipt.render() for receipt in notice.receipts)
        return "\n".join(lines)


class _Evidence(BaseModel):
    apns: ApnsCertificate | None
    apns_call: ApiCall
    vpp_tokens: list[VppToken]
    vpp_call: ApiCall
    dep_tokens: list[DepToken]
    dep_call: ApiCall


def run_watchdog(client: GraphPort, as_of: date, within_days: int | None = None) -> WatchdogBrief:
    """Read expiry surfaces and return a receipt-backed runway brief.

    ``within_days`` is the operator's runway; None takes ``DEFAULT_WINDOW``."""
    days = DEFAULT_WINDOW.within_days if within_days is None else within_days
    if days < 0:
        raise ValueError("within_days must be non-negative")
    return _reason(_gather(client), as_of, days)


def _gather(client: GraphPort) -> _Evidence:
    apns_url = f"{sources.GRAPH}/v1.0/deviceManagement/applePushNotificationCertificate"
    vpp_url = f"{sources.GRAPH}/v1.0/deviceAppManagement/vppTokens"
    dep_url = f"{sources.GRAPH}/beta/deviceManagement/depOnboardingSettings"

    apns = _apns_certificate(client, apns_url)
    vpp = VppTokenCollection.model_validate(
        client.get(vpp_url, purpose="Apple volume-purchase token renewal runway")
    )
    dep = DepTokenCollection.model_validate(
        client.get(dep_url, purpose="Apple automated-device-enrollment token renewal runway")
    )
    return _Evidence(
        apns=apns,
        apns_call=ApiCall(method="GET", url=apns_url),
        vpp_tokens=vpp.value,
        vpp_call=ApiCall(method="GET", url=vpp_url),
        dep_tokens=dep.value,
        dep_call=ApiCall(method="GET", url=dep_url),
    )


def _apns_certificate(client: GraphPort, url: str) -> ApnsCertificate | None:
    """The tenant's Apple MDM push certificate, or None when it has none.

    Learn documents only the 200 answer, and its example wraps the object in
    ``value`` (https://learn.microsoft.com/graph/api/intune-devices-applepushnotificationcertificate-get?view=graph-rest-1.0),
    so both shapes are read. Learn doesn't document the answer for a tenant that
    never uploaded a certificate: a 404, or an object with no expiration date
    (Intune reports an unset date as 0001-01-01), means none is configured.
    """
    try:
        body: Any = client.get(url, purpose="Apple MDM push certificate renewal runway")
    except GraphRouteError:
        return None
    if isinstance(body, dict) and isinstance(body.get("value"), dict):
        body = body["value"]
    if not isinstance(body, dict) or not body.get("expirationDateTime"):
        return None
    certificate = ApnsCertificate.model_validate(body)
    if certificate.expirationDateTime.year <= 1:
        return None
    return certificate


def _days_remaining(expires_at: datetime, as_of: date) -> int:
    return (expires_at.date() - as_of).days


def _expires(days: int) -> str:
    """When an item expires, from ``days`` until it does: "expires in 3 days", "expires
    today", "expired 2 days ago"."""
    if days > 0:
        return f"expires in {plural(days, 'day')}"
    if days == 0:
        return "expires today"
    return f"expired {plural(-days, 'day')} ago"


def _severity(days_remaining: int, within_days: int) -> Literal["critical", "ok"]:
    return "critical" if days_remaining <= within_days else "ok"


def _make_item(
    *,
    kind: Literal["apns", "vpp", "dep"],
    name: str,
    expires_at: datetime,
    as_of: date,
    within_days: int,
    call: ApiCall,
    evidence: dict[str, object],
    source: str,
) -> ExpiryItem:
    days = _days_remaining(expires_at, as_of)
    severity = _severity(days, within_days)
    receipt = Receipt(
        claim=(
            f"{name} expires {expires_at.isoformat()}: as of {as_of.isoformat()} it "
            f"{_expires(days)}"
        ),
        call=call,
        evidence=evidence,
        source=source,
    )
    item = ExpiryItem(
        kind=kind,
        name=name,
        expires_at=expires_at,
        days_remaining=days,
        severity=severity,
        receipt=receipt,
    )
    if severity == "critical":
        item.renewal_runbook = _renewal_runbook(item)
    return item


def _renewal_runbook(item: ExpiryItem) -> list[RenewalStep]:
    deadline = item.expires_at.date().isoformat()
    notice_source = (
        sources.APPLE_MDM_PUSH_CERTIFICATE_GUIDE if item.kind == "apns" else item.receipt.source
    )
    warning = (
        "WARNING: expiry stops management of Apple devices; renew the existing certificate "
        "rather than recreating it, or devices must be re-enrolled. Microsoft documents a "
        "30-day grace period after expiry."
        if item.kind == "apns"
        else f"Notify the token owner now; the bounded deferral deadline is {deadline}."
    )
    return [
        RenewalStep(
            kind="notice",
            instruction=f"{warning} No automatic enforcement is performed by this watchdog.",
            receipt=Receipt(
                claim=f"Renewal notice and deadline for {item.name}",
                call=item.receipt.call,
                evidence={"deadline": deadline, "daysRemaining": item.days_remaining},
                source=notice_source,
            ),
        ),
        RenewalStep(
            kind="human_action",
            instruction=(
                f"A named operator renews {item.name} through the Apple/Intune renewal "
                f"workflow before {deadline}; record the human action outside this read-only run."
            ),
            receipt=Receipt(
                claim=f"Human renewal is required for {item.name}; this agent performs no write",
                call=item.receipt.call,
                evidence={"expiresAt": item.expires_at.isoformat()},
                source=notice_source,
            ),
        ),
        RenewalStep(
            kind="verification",
            instruction=(
                f"Re-GET {item.receipt.call.url} and confirm the expiration date advanced "
                "beyond the previous value."
            ),
            receipt=Receipt(
                claim=f"Post-renewal verification read for {item.name}",
                call=item.receipt.call,
                evidence={"previousExpirationDateTime": item.expires_at.isoformat()},
                source=item.receipt.source,
            ),
        ),
    ]


def _reason(ev: _Evidence, as_of: date, within_days: int) -> WatchdogBrief:
    # === LLM JUDGMENT SEAM ===
    # Deterministic composition today. A future LLM may render prose only from
    # these typed items and receipts; it cannot invent evidence or write actions.
    items: list[ExpiryItem] = []
    not_configured: list[NotConfigured] = []
    if ev.apns is not None:
        items.append(
            _make_item(
                kind="apns",
                name=f"Apple MDM push certificate ({ev.apns.appleIdentifier})",
                expires_at=ev.apns.expirationDateTime,
                as_of=as_of,
                within_days=within_days,
                call=ev.apns_call,
                evidence=ev.apns.model_dump(mode="json"),
                source=sources.APPLE_PUSH_NOTIFICATION_CERTIFICATE,
            )
        )
    else:
        not_configured.append(
            _not_configured(
                "apns",
                "Apple MDM push certificate",
                ev.apns_call,
                sources.APPLE_PUSH_NOTIFICATION_CERTIFICATE,
            )
        )
    if not ev.vpp_tokens:
        not_configured.append(_not_configured("vpp", "VPP tokens", ev.vpp_call, sources.VPP_TOKEN))
    if not ev.dep_tokens:
        not_configured.append(
            _not_configured("dep", "DEP/ADE tokens", ev.dep_call, sources.DEP_ONBOARDING_SETTING)
        )
    items.extend(
        _make_item(
            kind="vpp",
            name=f"VPP token ({token.organizationName})",
            expires_at=token.expirationDateTime,
            as_of=as_of,
            within_days=within_days,
            call=ev.vpp_call,
            evidence=token.model_dump(mode="json"),
            source=sources.VPP_TOKEN,
        )
        for token in ev.vpp_tokens
    )
    items.extend(
        _make_item(
            kind="dep",
            name=f"DEP/ADE token ({token.tokenName})",
            expires_at=token.tokenExpirationDateTime,
            as_of=as_of,
            within_days=within_days,
            call=ev.dep_call,
            evidence=token.model_dump(mode="json"),
            source=sources.DEP_ONBOARDING_SETTING,
        )
        for token in ev.dep_tokens
    )
    items.sort(key=lambda item: item.days_remaining)

    critical = [item for item in items if item.severity == "critical"]
    headline = (
        f"Expiry watchdog: {len(critical)} critical within {plural(within_days, 'day')}, "
        f"{len(items) - len(critical)} healthy."
    )
    if not_configured:
        headline += f" Not configured: {', '.join(a.name for a in not_configured)}."
    headline_receipts = [item.receipt for item in items] + [a.receipt for a in not_configured]
    actionable = critical
    per_event = [
        NotificationLine(
            text=(
                f"{item.severity.upper()}: {item.name} {_expires(item.days_remaining)}; "
                "renewal deadline "
                f"{item.expires_at.date().isoformat()}."
            ),
            receipts=[item.receipt],
        )
        for item in actionable
    ]
    digest_items = actionable or items
    digest = [
        NotificationLine(
            text=headline,
            receipts=[item.receipt for item in digest_items] or headline_receipts,
        )
    ]
    return WatchdogBrief(
        as_of=as_of,
        within_days=within_days,
        headline=headline,
        headline_receipts=headline_receipts,
        items=items,
        not_configured=not_configured,
        notify=NotifyShape(per_event=per_event, digest=digest),
    )


def _not_configured(
    kind: Literal["apns", "vpp", "dep"], name: str, call: ApiCall, source: str
) -> NotConfigured:
    return NotConfigured(
        kind=kind,
        name=name,
        receipt=Receipt(
            claim=f"No {name} configured in Intune: nothing to renew",
            call=call,
            evidence={"configured": False},
            source=source,
        ),
    )
