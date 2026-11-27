"""Access diagnosis — the read-only wedge: "why is this user blocked?"

The chassis pattern (design decision §3): trigger → cross-silo Graph reads →
intersection reasoning → explanation with receipts. This module is split along
the judgment seam:

- ``_gather()`` performs the typed cross-silo reads (sign-in log × Intune device
  compliance × Identity Protection risk × licensing) and returns raw evidence.
- ``_reason()`` turns evidence into a causal answer. Today it is deterministic
  rules; it is the seam where the LLM judgment layer plugs in later. Whatever
  reasons here must return the same typed ``Diagnosis`` — the LLM never gets to
  freeform output past this boundary.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.checkin import CheckinThreshold, checkin_threshold_days
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, batched_pages
from msx_agent.wording import plural

# Sign-in error codes for Conditional Access blocks. Source:
# https://learn.microsoft.com/entra/identity/conditional-access/troubleshoot-conditional-access
# ("Common Conditional Access error codes") and the AADSTS reference.
CA_SIGNIN_ERROR_CODES = {
    53000: "DeviceNotCompliant",
    53001: "DeviceNotDomainJoined",
    53002: "ApplicationUsedIsNotAnApprovedApp",
    53003: "BlockedByConditionalAccess",
}

# Sign-in errors that interrupt a sign-in rather than block it: prompts the user
# answers (MFA, "Keep me signed in", registration, device authentication) and
# expected session/token-lifecycle re-prompts. A failure with one of these codes
# is a step on the way to a sign-in, never the cause of a block. Names and
# meanings from the AADSTS reference ("...Interrupt", "Expected part of the
# token lifecycle", "This code alone doesn't indicate a failure"):
# https://learn.microsoft.com/entra/identity-platform/reference-error-codes
SIGNIN_INTERRUPT_CODES = {
    50058: "UserInformationNotProvided",
    50072: "UserStrongAuthEnrollmentRequiredInterrupt",
    50074: "UserStrongAuthClientAuthNRequiredInterrupt",
    50076: "UserStrongAuthClientAuthNRequired",
    50079: "UserStrongAuthEnrollmentRequired",
    50089: "flow token expired",
    50097: "DeviceAuthenticationRequired",
    50125: "PasswordResetRegistrationRequiredInterrupt",
    50140: "KmsiInterrupt",
    50158: "external security challenge",
    50168: "SSO token interrupt",
    50199: "CmsiInterrupt",
    70043: "BadTokenDueToSignInFrequency",
    700082: "ExpiredOrRevokedGrantInactiveToken",
}

# Other sign-in errors that do stop a user, named as the AADSTS reference names
# them (same source). Any non-interrupt error blocks, named or not.
SIGNIN_BLOCK_CODES = {
    **CA_SIGNIN_ERROR_CODES,
    50053: "IdsLocked",
    50055: "InvalidPasswordExpiredPassword",
    50057: "UserDisabled",
    50126: "InvalidUserNameOrPassword",
    53004: "ProofUpBlockedDueToRisk",
    530032: "BlockedByConditionalAccessOnSecurityPolicy",
}

# Service plan GUID for Microsoft Intune (INTUNE_A). Source:
# https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
INTUNE_SERVICE_PLAN_ID = "c1ec4a95-1f05-45b3-a911-aa3fa01094f5"


class Finding(BaseModel):
    kind: Literal["cause", "contributing", "exonerated"]
    code: str | None = None
    summary: str
    receipts: list[Receipt] = Field(default_factory=list)


class Diagnosis(BaseModel):
    question: str
    subject: str
    subject_device_id: str | None = None
    subject_device_name: str | None = None
    subject_aad_device_id: str | None = None
    verdict: str
    findings: list[Finding] = Field(default_factory=list)
    remediation: str | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def render(self) -> str:
        lines = [f"Q: {self.question}", "", f"VERDICT: {self.verdict}", ""]
        for finding in self.findings:
            label = {"cause": "CAUSE", "contributing": "CONTRIBUTING", "exonerated": "RULED OUT"}
            lines.append(f"[{label[finding.kind]}] {finding.summary}")
            lines.extend(r.render() for r in finding.receipts)
            lines.append("")
        if self.remediation:
            lines.append(f"REMEDIATION: {self.remediation}")
        return "\n".join(lines)


# -- tenant facts that size the windows below ---------------------------------

# Sign-in logs are kept seven days on Microsoft Entra ID Free and 30 days on P1 and
# P2 (https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention).
FREE_SIGNIN_RETENTION = timedelta(days=7)
PREMIUM_SIGNIN_RETENTION = timedelta(days=30)
# The service plans that make a tenant P1 or P2, by servicePlanId (Learn's
# licensing-service-plan-reference: AAD_PREMIUM and AAD_PREMIUM_P2).
ENTRA_PREMIUM_PLANS = {
    "41781fb2-bc02-4b7c-bd55-b576c07bb09d": "Microsoft Entra ID P1",
    "eec0eb4f-6444-4f95-aba0-50c24d67f998": "Microsoft Entra ID P2",
}
# A subscription's units still work while it is Enabled, and in Warning during
# the grace period before cancellation (subscribedSku.capabilityStatus,
# https://learn.microsoft.com/graph/api/resources/licenseunitsdetail?view=graph-rest-1.0).
_WORKING_SKU = frozenset({"Enabled", "Warning"})
SUBSCRIBED_SKUS_URL = (
    f"{sources.GRAPH}/v1.0/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans"
)


class SigninRetention(BaseModel):
    """How far back this tenant's sign-in log goes, and the subscription that says so."""

    window: timedelta
    edition: str
    call: ApiCall
    evidence: list[dict[str, Any]] = Field(default_factory=list)


def signin_retention(client: GraphPort) -> SigninRetention:
    skus = client.get(SUBSCRIBED_SKUS_URL, purpose="how long this tenant keeps sign-in logs")
    premium = [
        {
            "skuPartNumber": sku.get("skuPartNumber"),
            "capabilityStatus": sku.get("capabilityStatus"),
            "servicePlanId": plan.get("servicePlanId"),
            "servicePlanName": plan.get("servicePlanName"),
        }
        for sku in skus["value"]
        if sku.get("capabilityStatus") in _WORKING_SKU
        for plan in sku.get("servicePlans") or []
        if str(plan.get("servicePlanId", "")).lower() in ENTRA_PREMIUM_PLANS
    ]
    call = ApiCall(method="GET", url=SUBSCRIBED_SKUS_URL)
    if not premium:
        return SigninRetention(
            window=FREE_SIGNIN_RETENTION, edition="Microsoft Entra ID Free", call=call
        )
    editions = sorted({ENTRA_PREMIUM_PLANS[str(p["servicePlanId"]).lower()] for p in premium})
    return SigninRetention(
        window=PREMIUM_SIGNIN_RETENTION, edition=editions[-1], call=call, evidence=premium
    )


def signin_slices(now: datetime, retention: timedelta) -> list[tuple[datetime, datetime | None]]:
    """The sign-in log's time ranges, newest first: the week every edition keeps
    (one user's week answered in 5-15 s on 2026-10-15), then the rest of the
    tenant's retention, so a 30-day search is two requests that each stay small.
    ``None`` as the end means "until now"."""
    week_start = now - FREE_SIGNIN_RETENTION
    if retention <= FREE_SIGNIN_RETENTION:
        return [(now - retention, None)]
    return [(week_start, None), (now - retention, week_start)]


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _query_stamp(when: datetime) -> str:
    """UTC to the millisecond, as the Entra admin center writes it in a query."""
    utc = when.astimezone(UTC)
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{utc.microsecond // 1000:03d}Z"


# The request the Entra admin center's sign-in logs blade sends, captured in Chrome
# DevTools on the pilot tenant (2026-10-16), inside a POST /beta/$batch:
#   GET /auditLogs/signIns?$filter=(createdDateTime ge 2026-10-15T18:23:25.214Z and
#   createdDateTime lt 2026-10-16T18:23:25.214Z)&$top=150&$orderby=createdDateTime desc
#   &source=kds
# The blade listed 7 days in about 12 s. msx's v1.0 request, with no $top, $orderby or
# source, got no answer for the same 7 days within 100 s, twice. msx now sends the
# portal's request: the beta path, its page size, its order and source=kds, which
# Learn doesn't document; the portal's own request is the evidence for each.
SIGNIN_LIST_URL = f"{sources.GRAPH}/beta/auditLogs/signIns"
SIGNIN_PAGE = 150


def signin_list_url(start: datetime, end: datetime, also: str | None = None) -> str:
    """The sign-in log from ``start`` up to ``end``, newest first, as the Entra admin
    center asks for it; ``also`` narrows it further (``userId eq '…'``)."""
    window = (
        f"(createdDateTime ge {_query_stamp(start)} and createdDateTime lt {_query_stamp(end)})"
    )
    where = window if also is None else f"{window} and {also}"
    return (
        f"{SIGNIN_LIST_URL}?$filter={where}&$top={SIGNIN_PAGE}"
        "&$orderby=createdDateTime desc&source=kds"
    )


class _SigninRead(BaseModel):
    """One time range of the sign-in log: the call that read it and what it held."""

    call: ApiCall
    start: datetime
    end: datetime
    signins: int = 0
    failures: int = 0


class _Evidence(BaseModel):
    upn: str
    # The newest blocking failure not followed by a success to the same app and
    # resource; None when nothing in the log is still blocking the user.
    failed_signin: dict[str, Any] | None
    # Each record's receipt cites the call that returned it; a claim about the
    # whole search cites every range read (``signin_reads``, newest first).
    failed_call: ApiCall | None = None
    signin_reads: list[_SigninRead]
    latest_signin: dict[str, Any] | None = None
    latest_call: ApiCall | None = None
    failures_seen: int = 0
    signins_seen: int = 0
    # What was searched: from ``searched_from`` to ``searched_to``, of a log the
    # tenant keeps for ``retention``. Newest first, stopping at the first block.
    searched_from: datetime
    searched_to: datetime
    retention: SigninRetention
    device: dict[str, Any] | None
    device_call: ApiCall | None
    checkin: CheckinThreshold | None = None
    now: datetime
    risky_user: dict[str, Any] | None
    risky_call: ApiCall
    license_details: list[dict[str, Any]]
    license_call: ApiCall


# "To avoid having the request time out, apply the $filter parameter with a time
# range" (List signIns, https://learn.microsoft.com/graph/api/signin-list), which
# also returns "the most recent sign-ins ... first". The log answers a user by
# object id far faster than by UPN: on 2026-10-15 the Entra admin center listed one
# user's last 7 days in 5-15 s filtered by object id and in 57-78 s filtered by
# username. ``userId`` supports ``eq`` (https://learn.microsoft.com/graph/api/resources/signin).


def diagnose_blocked_user(client: GraphPort, upn: str, *, now: datetime | None = None) -> Diagnosis:
    return _reason(_gather(client, odata.upn(upn), now or datetime.now(UTC)))


def _gather(client: GraphPort, upn: str, now: datetime) -> _Evidence:
    user_url = f"{sources.GRAPH}/v1.0/users/{odata.segment(upn)}?$select=id"
    user_id = client.get(user_url, purpose="object id the sign-in log is filtered by")["id"]
    retention = signin_retention(client)
    who = f"userId eq '{odata.literal(user_id)}'"

    failed: dict[str, Any] | None = None
    failed_call: ApiCall | None = None
    latest: dict[str, Any] | None = None
    latest_call: ApiCall | None = None
    failures = 0
    reads: list[_SigninRead] = []
    # Newest first, slice after slice: a success seen earlier is newer than every
    # record after it, so the first block to an app and resource with no success
    # seen yet is the newest unresolved one, and nothing older can change that.
    succeeded: set[tuple[str, str]] = set()
    seen: set[str] = set()
    for start, end in signin_slices(now, retention.window):
        signin_url = signin_list_url(start, end or now, who)
        read = _SigninRead(call=ApiCall(method="GET", url=signin_url), start=start, end=end or now)
        reads.append(read)
        for page in batched_pages(client, signin_url, "sign-in history with CA evaluation results"):
            for signin in sorted(page["value"], key=_signin_time, reverse=True):
                if signin.get("id") in seen:
                    continue  # the slices share their boundary second
                seen.add(str(signin.get("id")))
                read.signins += 1
                if latest is None:
                    latest, latest_call = signin, read.call
                if _error_code(signin) == 0:
                    succeeded.add(_target(signin))
                    continue
                failures += 1
                read.failures += 1
                if _is_block(signin) and _target(signin) not in succeeded:
                    failed, failed_call = signin, read.call
                    break
            if failed:
                break
        if failed:
            break

    device = None
    device_call = None
    checkin = None
    if failed and (failed.get("deviceDetail") or {}).get("deviceId"):
        device_id = failed["deviceDetail"]["deviceId"]
        device_url = (
            f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
            f"?$filter=azureADDeviceId eq '{odata.literal(device_id)}'"
        )
        matches = client.get(device_url, purpose="Intune compliance for the sign-in device")
        device = matches["value"][0] if matches["value"] else None
        device_call = ApiCall(method="GET", url=device_url)
        if device is not None:
            try:
                checkin = checkin_threshold_days(client)
            except ValueError:
                checkin = None  # the tenant names no threshold: no staleness is claimed

    risky_url = (
        f"{sources.GRAPH}/v1.0/identityProtection/riskyUsers"
        f"?$filter=userPrincipalName eq '{odata.literal(upn)}'"
    )
    risky = client.get(risky_url, purpose="Identity Protection user risk")
    risky_user = risky["value"][0] if risky["value"] else None

    license_url = f"{sources.GRAPH}/v1.0/users/{odata.segment(upn)}/licenseDetails"
    licenses = client.get(license_url, purpose="license/service-plan intersection")

    return _Evidence(
        upn=upn,
        failed_signin=failed,
        failed_call=failed_call,
        signin_reads=reads,
        latest_signin=latest,
        latest_call=latest_call,
        failures_seen=failures,
        signins_seen=len(seen),
        searched_from=reads[-1].start,
        searched_to=now,
        retention=retention,
        device=device,
        device_call=device_call,
        checkin=checkin,
        now=now,
        risky_user=risky_user,
        risky_call=ApiCall(method="GET", url=risky_url),
        license_details=licenses["value"],
        license_call=ApiCall(method="GET", url=license_url),
    )


_FRACTION = re.compile(r"\.(\d{6})\d+")


def _when(stamp: str | None) -> datetime | None:
    """A Graph timestamp as a UTC datetime; Graph may send 7-digit fractions."""
    if not stamp:
        return None
    parsed = datetime.fromisoformat(_FRACTION.sub(r".\1", stamp.replace("Z", "+00:00")))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _signin_time(signin: dict[str, Any]) -> datetime:
    """createdDateTime as a UTC datetime."""
    return _when(signin.get("createdDateTime")) or datetime.min.replace(tzinfo=UTC)


def _error_code(signin: dict[str, Any]) -> int:
    return int((signin.get("status") or {}).get("errorCode") or 0)


def _is_block(signin: dict[str, Any]) -> bool:
    code = _error_code(signin)
    return code != 0 and code not in SIGNIN_INTERRUPT_CODES


def _target(signin: dict[str, Any]) -> tuple[str, str]:
    """What the sign-in was for: the client app and the resource it asked for
    (the "how" and "what" of a sign-in, per
    https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-in-log-activity-details)."""
    app = signin.get("appId") or signin.get("appDisplayName") or ""
    resource = signin.get("resourceId") or signin.get("resourceDisplayName") or ""
    return app, resource


def _code_name(code: int) -> str:
    return SIGNIN_BLOCK_CODES.get(code) or SIGNIN_INTERRUPT_CODES.get(code) or f"error {code}"


def _signin_evidence(signin: dict[str, Any]) -> dict[str, Any]:
    return {
        "createdDateTime": signin.get("createdDateTime"),
        "appDisplayName": signin.get("appDisplayName"),
        "resourceDisplayName": signin.get("resourceDisplayName"),
        "conditionalAccessStatus": signin.get("conditionalAccessStatus"),
        "status": signin.get("status"),
    }


def _searched(ev: _Evidence) -> str:
    """The stretch of log behind a "nothing found": every sign-in this tenant still keeps."""
    days = ev.retention.window.days
    return (
        f"msx searched their sign-ins from {_stamp(ev.searched_from)} to {_stamp(ev.searched_to)}, "
        f"the {plural(days, 'day')} {ev.retention.edition} keeps sign-in logs."
    )


def _retention_receipt(ev: _Evidence) -> Receipt:
    return Receipt(
        claim=(
            f"This tenant keeps sign-in logs {plural(ev.retention.window.days, 'day')} "
            f"({ev.retention.edition})"
        ),
        call=ev.retention.call,
        evidence=ev.retention.evidence or "no Microsoft Entra ID P1 or P2 service plan",
        source=sources.SIGNIN_RETENTION,
    )


def _range(read: _SigninRead) -> str:
    return f"from {_stamp(read.start)} to {_stamp(read.end)}"


def _not_blocked(ev: _Evidence, question: str) -> Diagnosis:
    """Failures exist, but none is a block the user hasn't since got past."""
    assert ev.latest_signin is not None and ev.latest_call is not None
    latest = ev.latest_signin
    latest_code = _error_code(latest)
    receipt = Receipt(
        claim=(
            f"Latest sign-in by {ev.upn} to {latest.get('appDisplayName')} at "
            f"{latest.get('createdDateTime')} "
            + (
                "succeeded"
                if latest_code == 0
                else f"was interrupted by {latest_code} ({_code_name(latest_code)})"
            )
        ),
        call=ev.latest_call,
        evidence=_signin_evidence(latest),
        source=sources.SIGNIN_LIST,
    )
    findings = [
        Finding(
            kind="exonerated",
            summary=(
                f"{plural(ev.failures_seen, 'failed sign-in')} in the log, each an interrupt "
                "(MFA, 'Keep me signed in' and similar prompts) or followed by a successful "
                "sign-in to the same app and resource; none is an unresolved block."
            ),
            receipts=[
                receipt,
                # One per range read: each claim is only as wide as its call.
                *(
                    Receipt(
                        claim=(
                            f"The sign-in log holds {plural(read.failures, 'failed sign-in')} for "
                            f"{ev.upn} {_range(read)}, none an unresolved block "
                            "(interrupt codes are prompts in the sign-in flow, not blocks)"
                        ),
                        call=read.call,
                        evidence={
                            "signIns": read.signins,
                            "failed": read.failures,
                            "interruptCodes": sorted(SIGNIN_INTERRUPT_CODES),
                        },
                        source=sources.CA_ERROR_CODES,
                    )
                    for read in ev.signin_reads
                ),
                _retention_receipt(ev),
            ],
        )
    ]
    if latest_code == 0:
        verdict = (
            f"{ev.upn} is not blocked: their latest sign-in, to "
            f"{latest.get('appDisplayName')} at {latest.get('createdDateTime')}, succeeded, "
            "and no blocking failure is newer than a success to the same app and resource. "
            + _searched(ev)
        )
    else:
        verdict = (
            f"No blocking sign-in failure found for {ev.upn}: their latest sign-in, to "
            f"{latest.get('appDisplayName')} at {latest.get('createdDateTime')}, was "
            f"interrupted by {latest_code} ({_code_name(latest_code)}), a prompt in the "
            "sign-in flow rather than a block. If the user is stuck, they may not be "
            "completing that prompt. " + _searched(ev)
        )
    return Diagnosis(question=question, subject=ev.upn, verdict=verdict, findings=findings)


def _reason(ev: _Evidence) -> Diagnosis:
    # === LLM JUDGMENT SEAM ===
    # A future LLM judgment layer replaces this function body. It receives the
    # same _Evidence and must produce the same typed Diagnosis — nothing else.
    question = f"Why is {ev.upn} blocked?"

    if ev.failed_signin is None and ev.failures_seen == 0:
        return Diagnosis(
            question=question,
            subject=ev.upn,
            verdict=(
                f"No failed sign-ins found for {ev.upn} in the sign-in log — "
                "no evidence this user is blocked. " + _searched(ev)
            ),
            findings=[
                Finding(
                    kind="exonerated",
                    summary=f"No failed sign-in for {ev.upn}. {_searched(ev)}",
                    receipts=[
                        *(
                            Receipt(
                                claim=(
                                    f"The sign-in log holds no failed sign-in for {ev.upn} "
                                    f"{_range(read)}"
                                ),
                                call=read.call,
                                evidence={"signIns": read.signins, "failed": 0},
                                source=sources.SIGNIN_LIST,
                            )
                            for read in ev.signin_reads
                        ),
                        _retention_receipt(ev),
                    ],
                )
            ],
        )
    if ev.failed_signin is None:
        return _not_blocked(ev, question)

    signin = ev.failed_signin
    failed_call = ev.failed_call
    assert failed_call is not None
    error_code = _error_code(signin)
    error_name = _code_name(error_code)
    failed_policies = [
        p for p in signin.get("appliedConditionalAccessPolicies", []) if p["result"] == "failure"
    ]
    findings: list[Finding] = []
    verdict_parts: list[str] = []
    remediation = None

    signin_receipt = Receipt(
        claim=(
            f"Sign-in by {ev.upn} to {signin['appDisplayName']} at "
            f"{signin['createdDateTime']} failed with error {error_code} ({error_name})"
        ),
        call=failed_call,
        evidence={
            "createdDateTime": signin["createdDateTime"],
            "appDisplayName": signin["appDisplayName"],
            "conditionalAccessStatus": signin["conditionalAccessStatus"],
            "status": signin["status"],
        },
        source=sources.SIGNIN_LIST,
    )
    # The block is to one app and resource; the user may be signing in elsewhere.
    latest = ev.latest_signin
    elsewhere = (
        f" Their latest sign-in, to {latest.get('appDisplayName')} at "
        f"{latest.get('createdDateTime')}, succeeded, so the block is specific to "
        f"{signin['appDisplayName']}."
        if latest is not None and _error_code(latest) == 0
        else ""
    )

    device_compliance_block = (
        error_code == 53000
        and failed_policies
        and ev.device is not None
        and ev.device["complianceState"] != "compliant"
    )
    if device_compliance_block:
        policy = failed_policies[0]
        policy_receipt = Receipt(
            claim=(
                f"Conditional Access policy '{policy['displayName']}' enforced "
                f"{policy['enforcedGrantControls']} and evaluated to '{policy['result']}'"
            ),
            call=failed_call,
            evidence=policy,
            source=sources.APPLIED_CA_POLICY,
        )
        device = ev.device
        device_receipt = Receipt(
            claim=(
                f"Device '{device['deviceName']}' is '{device['complianceState']}' in Intune; "
                f"compliance grace period expired "
                f"{device['complianceGracePeriodExpirationDateTime']}"
            ),
            call=ev.device_call,
            evidence={
                "id": device["id"],
                "deviceName": device["deviceName"],
                "complianceState": device["complianceState"],
                "complianceGracePeriodExpirationDateTime": device[
                    "complianceGracePeriodExpirationDateTime"
                ],
                "isEncrypted": device["isEncrypted"],
                "lastSyncDateTime": device["lastSyncDateTime"],
            },
            source=sources.MANAGED_DEVICE_GET,
        )
        error_receipt = Receipt(
            claim="Error 53000 = DeviceNotCompliant: CA policy requires a compliant device",
            call=failed_call,
            evidence={"errorCode": 53000, "failureReason": signin["status"]["failureReason"]},
            source=sources.CA_ERROR_CODES,
        )
        findings.append(
            Finding(
                kind="cause",
                code="device_noncompliant",
                summary=(
                    f"CA policy '{policy['displayName']}' requires a compliant device, and "
                    f"{ev.upn}'s device '{device['deviceName']}' is "
                    f"'{device['complianceState']}' in Intune."
                ),
                receipts=[signin_receipt, policy_receipt, device_receipt, error_receipt],
            )
        )
        verdict_parts.append(
            f"{ev.upn} is blocked because Conditional Access policy "
            f"'{policy['displayName']}' requires a compliant device and their device "
            f"'{device['deviceName']}' is marked '{device['complianceState']}' in Intune "
            f"(grace period expired {device['complianceGracePeriodExpirationDateTime']})."
            + elsewhere
        )
        remediation = (
            f"Remediate the compliance failure on '{device['deviceName']}' in Intune "
            "(per AADSTS53000, the device must be enrolled and compliant with an approved "
            "MDM provider such as Intune), then have the user retry sign-in. "
            f"See {sources.CA_ERROR_CODES}"
        )
        if ev.checkin is not None and ev.checkin.stale(ev.now, _when(device["lastSyncDateTime"])):
            findings.append(
                Finding(
                    kind="contributing",
                    code="stale_check_in",
                    summary=(
                        f"Device '{device['deviceName']}' last checked in at "
                        f"{device['lastSyncDateTime']}, longer ago than this tenant's "
                        f"{ev.checkin.days}-day check-in threshold; refresh policy before "
                        "escalating."
                    ),
                    receipts=[device_receipt, ev.checkin.receipt],
                )
            )
    else:
        findings.append(
            Finding(
                kind="cause",
                summary=(
                    f"Sign-in failed with {error_name}; failing policies: "
                    f"{[p['displayName'] for p in failed_policies] or 'none recorded'}"
                ),
                receipts=[signin_receipt],
            )
        )
        verdict_parts.append(
            f"{ev.upn}'s sign-in to {signin['appDisplayName']} at "
            f"{signin['createdDateTime']} failed with {error_name} (error {error_code}), "
            "with no successful sign-in to that app and resource since; see receipts for "
            "the policy evaluation trail." + elsewhere
        )

    # Exoneration passes — the intersection reasoning that makes the answer causal
    # rather than correlational: name what did NOT cause the block, with receipts.
    if ev.risky_user is None or ev.risky_user["riskLevel"] in ("none", "hidden"):
        risk_evidence = (
            {"riskLevel": ev.risky_user["riskLevel"], "riskState": ev.risky_user["riskState"]}
            if ev.risky_user
            else "user not present in riskyUsers collection"
        )
        findings.append(
            Finding(
                kind="exonerated",
                summary="Identity risk did not cause the block (user risk level: none).",
                receipts=[
                    Receipt(
                        claim=f"Identity Protection reports no active risk for {ev.upn}",
                        call=ev.risky_call,
                        evidence=risk_evidence,
                        source=sources.RISKY_USERS_LIST,
                    )
                ],
            )
        )
        verdict_parts.append("Identity risk is ruled out.")
    else:
        findings.append(
            Finding(
                kind="contributing",
                summary=(
                    f"User carries active identity risk "
                    f"(riskLevel={ev.risky_user['riskLevel']}) — review separately."
                ),
                receipts=[
                    Receipt(
                        claim=f"Identity Protection risk state for {ev.upn}",
                        call=ev.risky_call,
                        evidence={
                            "riskLevel": ev.risky_user["riskLevel"],
                            "riskState": ev.risky_user["riskState"],
                        },
                        source=sources.RISKY_USERS_LIST,
                    )
                ],
            )
        )

    intune_plans = [
        plan
        for lic in ev.license_details
        for plan in lic["servicePlans"]
        if plan["servicePlanId"] == INTUNE_SERVICE_PLAN_ID
    ]
    if intune_plans and all(p["provisioningStatus"] == "Success" for p in intune_plans):
        findings.append(
            Finding(
                kind="exonerated",
                summary="Licensing did not cause the block (Intune service plan provisioned).",
                receipts=[
                    Receipt(
                        claim=(
                            f"{ev.upn} holds the Microsoft Intune service plan (INTUNE_A) "
                            "with provisioningStatus=Success"
                        ),
                        call=ev.license_call,
                        evidence=intune_plans[0],
                        source=sources.LICENSE_DETAILS_LIST,
                    ),
                    Receipt(
                        claim=(
                            "Service plan c1ec4a95-1f05-45b3-a911-aa3fa01094f5 is "
                            "'Microsoft Intune' (INTUNE_A)"
                        ),
                        call=ev.license_call,
                        evidence={"servicePlanId": INTUNE_SERVICE_PLAN_ID},
                        source=sources.LICENSING_PLAN_REFERENCE,
                    ),
                ],
            )
        )
        verdict_parts.append("Licensing is ruled out.")
    else:
        findings.append(
            Finding(
                kind="contributing",
                summary="Intune service plan missing or not provisioned — possible licensing gap.",
                receipts=[
                    Receipt(
                        claim=f"License details for {ev.upn}",
                        call=ev.license_call,
                        evidence=[lic["skuPartNumber"] for lic in ev.license_details],
                        source=sources.LICENSE_DETAILS_LIST,
                    )
                ],
            )
        )

    return Diagnosis(
        question=question,
        subject=ev.upn,
        subject_device_id=ev.device["id"] if device_compliance_block and ev.device else None,
        subject_device_name=(
            ev.device["deviceName"] if device_compliance_block and ev.device else None
        ),
        subject_aad_device_id=(
            signin["deviceDetail"].get("deviceId") if device_compliance_block else None
        ),
        verdict=" ".join(verdict_parts),
        findings=findings,
        remediation=remediation,
    )
