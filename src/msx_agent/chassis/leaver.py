"""Read-only leaver assurance: gather -> reason -> receipt-backed surface verdicts.

The assurance report verifies the expected end-state of an offboard without
performing it. Every tenant call is GET.

The offboard time anchors the session and sign-in checks. It is the user's
employeeLeaveDateTime when one is recorded (reading it needs
User-LifeCycleInfo.Read.All, and most tenants never set it), otherwise
signInSessionsValidFromDateTime, the time sessions were last revoked. With
neither, those two checks can't run and the report says so: "incomplete".
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from msx_agent import sources
from msx_agent.chassis.diagnosis import signin_list_url
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.fleet.posture import NotificationMode
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort, GraphRouteError, batched_pages
from msx_agent.wording import plural

SurfaceName = Literal[
    "account",
    "sessions",
    "sign-ins",
    "group memberships",
    "app assignments",
    "licenses",
    "managed devices",
]
SurfaceStatus = Literal["removed", "residual"]
# "incomplete": no offboard time, so sessions and sign-ins couldn't be checked.
ReportStatus = Literal["clean", "residual", "not_found", "incomplete"]
AnchorName = Literal["employeeLeaveDateTime", "signInSessionsValidFromDateTime"]

_USER_SELECT = (
    "id,displayName,userPrincipalName,accountEnabled,"
    "employeeLeaveDateTime,signInSessionsValidFromDateTime"
)
# `accountEnabled eq false` is a default query: no ConsistencyLevel or $count
# (https://learn.microsoft.com/graph/aad-advanced-queries). $top=999 is the
# page maximum, so a large tenant pages in as few calls as possible.
DISABLED_USERS_URL = (
    f"{sources.GRAPH}/v1.0/users?$filter=accountEnabled eq false&$select={_USER_SELECT}&$top=999"
)


class LeaverUser(BaseModel):
    """Learn-verified user fields needed to anchor the offboard time.

    Both timestamps may be null or absent: employeeLeaveDateTime is often
    unset and needs User-LifeCycleInfo.Read.All to read."""

    id: str
    displayName: str | None = None
    userPrincipalName: str
    accountEnabled: bool
    employeeLeaveDateTime: datetime | None = None
    signInSessionsValidFromDateTime: datetime | None = None

    def anchor(self) -> tuple[AnchorName, datetime] | None:
        """The offboard time and the property it came from, if any."""
        if self.employeeLeaveDateTime is not None:
            return "employeeLeaveDateTime", self.employeeLeaveDateTime
        if self.signInSessionsValidFromDateTime is not None:
            return "signInSessionsValidFromDateTime", self.signInSessionsValidFromDateTime
        return None

    def offboarded_at(self) -> datetime | None:
        anchor = self.anchor()
        return anchor[1] if anchor else None


class LeaverPickerItem(BaseModel):
    upn: str
    name: str
    # None only for a disabled account with neither timestamp.
    offboarded_at: datetime | None
    hint: str


class LeaverSurface(BaseModel):
    surface: SurfaceName
    status: SurfaceStatus
    summary: str
    receipt: Receipt


class LeaverReport(BaseModel):
    upn: str
    display_name: str | None = None
    offboarded_at: datetime | None = None
    status: ReportStatus
    residual_count: int = 0
    headline: str
    surfaces: list[LeaverSurface] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    boundary: str = (
        "Exchange Online mailbox conversion is outside this all-Graph assurance; "
        "verify it separately with Exchange Online PowerShell."
    )

    def render(self) -> str:
        lines = [
            "LEAVER ASSURANCE",
            f"{self.upn}: {self.status.upper()} — {self.headline}",
            "",
        ]
        for surface in self.surfaces:
            lines.append(
                f"[{'RESIDUAL' if surface.status == 'residual' else 'REMOVED'}] "
                f"{surface.surface}: {surface.summary}"
            )
            lines.append(surface.receipt.render())
            lines.append("")
        lines.append(f"BOUNDARY: {self.boundary}")
        return "\n".join(lines)


class _Evidence(BaseModel):
    upn: str
    user: LeaverUser | None
    user_call: ApiCall
    memberships: list[dict[str, Any]] = Field(default_factory=list)
    memberships_call: ApiCall | None = None
    app_assignments: list[dict[str, Any]] = Field(default_factory=list)
    app_assignments_call: ApiCall | None = None
    licenses: list[dict[str, Any]] = Field(default_factory=list)
    licenses_call: ApiCall | None = None
    signins: list[dict[str, Any]] = Field(default_factory=list)
    signins_call: ApiCall | None = None
    devices: list[dict[str, Any]] = Field(default_factory=list)
    devices_call: ApiCall | None = None


def list_leavers(client: GraphPort) -> list[LeaverPickerItem]:
    """The users leaver assurance can run on: every disabled account in the tenant.

    Most recently offboarded first, from one listing (no assurance run per user).
    The picker searches this list in the browser, so none is left out."""
    rows = client.get(DISABLED_USERS_URL, purpose="choose an offboarded user to assure")["value"]
    users = [LeaverUser.model_validate(row) for row in rows if row.get("userPrincipalName")]
    items = [
        LeaverPickerItem(
            upn=user.userPrincipalName,
            name=user.displayName or user.userPrincipalName,
            offboarded_at=user.offboarded_at(),
            hint=(
                f"account disabled, left {user.employeeLeaveDateTime:%Y-%m-%d}"
                if user.employeeLeaveDateTime
                else "account disabled, no leave date"
            ),
        )
        for user in users
    ]
    oldest = datetime.min.replace(tzinfo=UTC)
    items.sort(key=lambda item: (item.name.casefold(), item.upn.casefold()))
    items.sort(key=lambda item: item.offboarded_at or oldest, reverse=True)
    return items


def assure_leaver(client: GraphPort, upn: str) -> LeaverReport:
    return _reason(_gather(client, upn))


def notifications_for(report: LeaverReport, notify: NotificationMode | str) -> list[str]:
    """Render operator-selected cadence; persistence belongs to the portal adapter."""
    mode = NotificationMode(notify)
    residuals = [surface for surface in report.surfaces if surface.status == "residual"]
    if mode is NotificationMode.PER_EVENT:
        lines = [
            f"LEAVER RESIDUAL {report.upn} · {surface.surface}: {surface.summary}"
            for surface in residuals
        ]
        if report.status == "incomplete":
            return [f"LEAVER INCOMPLETE {report.upn}: {report.headline}", *lines]
        if not residuals:
            return [f"LEAVER CLEAN {report.upn}: all checked access surfaces are removed."]
        return lines
    return [
        f"Leaver assurance digest · {report.upn}: "
        f"{plural(report.residual_count, 'residual surface')} across "
        f"{plural(len(report.surfaces), 'check')} ({report.status})."
    ]


def _gather(client: GraphPort, upn: str) -> _Evidence:
    upn = odata.upn(upn)
    user_url = f"{sources.GRAPH}/v1.0/users/{odata.segment(upn)}?$select={_USER_SELECT}"
    user_call = ApiCall(method="GET", url=user_url)
    try:
        user = LeaverUser.model_validate(
            client.get(user_url, purpose="offboard identity and session revocation anchor")
        )
    except GraphRouteError:
        return _Evidence(upn=upn, user=None, user_call=user_call)

    base = f"{sources.GRAPH}/v1.0/users/{odata.segment(user.id)}"
    memberships_url = f"{base}/memberOf"
    app_assignments_url = f"{base}/appRoleAssignments"
    licenses_url = f"{base}/licenseDetails"
    literal = odata.literal(upn)
    offboarded = user.offboarded_at()
    # List signIns times out without a time range (Learn, signin-list): only sign-ins
    # after the offboard time matter here. The log answers by object id far faster
    # than by UPN (see chassis.diagnosis).
    signins_url = (
        signin_list_url(offboarded, datetime.now(UTC), f"userId eq '{odata.literal(user.id)}'")
        if offboarded is not None
        else None
    )
    devices_url = (
        f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
        f"?$filter=userPrincipalName eq '{literal}'"
    )

    memberships = client.get(memberships_url, purpose="remaining group memberships")["value"]
    assignments = client.get(app_assignments_url, purpose="remaining application access")["value"]
    licenses = client.get(licenses_url, purpose="remaining license assignments")["value"]
    # Without an offboard time there is nothing to compare sign-ins against.
    signins = (
        [
            row
            for page in batched_pages(
                client, signins_url, "successful sign-ins after offboard time"
            )
            for row in page["value"]
        ]
        if signins_url is not None
        else []
    )
    devices = client.get(devices_url, purpose="remaining managed devices for leaver")["value"]

    return _Evidence(
        upn=upn,
        user=user,
        user_call=user_call,
        memberships=memberships,
        memberships_call=ApiCall(method="GET", url=memberships_url),
        app_assignments=assignments,
        app_assignments_call=ApiCall(method="GET", url=app_assignments_url),
        licenses=licenses,
        licenses_call=ApiCall(method="GET", url=licenses_url),
        signins=signins,
        signins_call=ApiCall(method="GET", url=signins_url) if signins_url is not None else None,
        devices=devices,
        devices_call=ApiCall(method="GET", url=devices_url),
    )


def _surface(
    name: SurfaceName,
    residual: bool,
    summary: str,
    claim: str,
    call: ApiCall,
    evidence: Any,
    source: str,
) -> LeaverSurface:
    return LeaverSurface(
        surface=name,
        status="residual" if residual else "removed",
        summary=summary,
        receipt=Receipt(
            claim=claim,
            call=call,
            evidence=evidence,
            source=source,
        ),
    )


def _anchored_surfaces(
    evidence: _Evidence, user: LeaverUser, anchor: AnchorName, offboarded_at: datetime
) -> list[LeaverSurface]:
    """The sessions and sign-ins checks, which need an offboard time."""
    assert evidence.signins_call is not None
    by_leave_date = anchor == "employeeLeaveDateTime"
    valid_from = user.signInSessionsValidFromDateTime
    if valid_from is None:
        sessions_summary = "No session revocation time is recorded."
    elif valid_from < offboarded_at:
        sessions_summary = "Session-valid-from time predates the offboard time."
    elif by_leave_date:
        sessions_summary = "Sessions issued before the offboard time are invalid."
    else:
        sessions_summary = (
            "Sessions issued before the revocation time are invalid; with no leave date "
            "recorded, that time is the offboard time."
        )
    successful_after = [
        signin
        for signin in evidence.signins
        if signin.get("status", {}).get("errorCode") == 0
        and datetime.fromisoformat(signin["createdDateTime"].replace("Z", "+00:00")) > offboarded_at
    ]
    return [
        _surface(
            "sessions",
            valid_from is None or valid_from < offboarded_at,
            sessions_summary,
            (
                "Session revocation timestamp compared with employee leave time"
                if by_leave_date
                else "Session revocation timestamp, used as the offboard time "
                "(no employeeLeaveDateTime)"
            ),
            evidence.user_call,
            {
                "employeeLeaveDateTime": (
                    user.employeeLeaveDateTime.isoformat() if user.employeeLeaveDateTime else None
                ),
                "signInSessionsValidFromDateTime": valid_from.isoformat() if valid_from else None,
            },
            sources.REVOKE_SIGN_IN_SESSIONS,
        ),
        _surface(
            "sign-ins",
            bool(successful_after),
            (
                f"{plural(len(successful_after), 'successful sign-in')} occurred after offboard."
                if successful_after
                else "No successful sign-ins occurred after offboard."
            ),
            f"Successful sign-ins after {anchor}",
            evidence.signins_call,
            [
                {
                    "createdDateTime": signin["createdDateTime"],
                    "appDisplayName": signin.get("appDisplayName"),
                    "status": signin.get("status"),
                }
                for signin in successful_after
            ],
            sources.SIGNIN_LIST,
        ),
    ]


def _reason(evidence: _Evidence) -> LeaverReport:
    # === LLM JUDGMENT SEAM ===
    # Deterministic rules consume typed evidence and emit typed surface verdicts.
    # A future judgment backend may improve prose, never alter calls or receipts.
    user = evidence.user
    if user is None:
        return LeaverReport(
            upn=evidence.upn,
            status="not_found",
            headline=f"No offboarded user found for {evidence.upn}.",
        )

    anchor = user.anchor()
    assignment_names = [
        assignment.get("resourceDisplayName", assignment.get("id", "unknown application"))
        for assignment in evidence.app_assignments
    ]
    device_names = [
        device.get("deviceName", device.get("id", "unknown device")) for device in evidence.devices
    ]

    assert evidence.memberships_call is not None
    assert evidence.app_assignments_call is not None
    assert evidence.licenses_call is not None
    assert evidence.devices_call is not None

    surfaces = [
        _surface(
            "account",
            user.accountEnabled,
            "Account is disabled." if not user.accountEnabled else "Account remains enabled.",
            f"accountEnabled is {user.accountEnabled}",
            evidence.user_call,
            {"id": user.id, "accountEnabled": user.accountEnabled},
            sources.USER_RESOURCE,
        ),
        *(_anchored_surfaces(evidence, user, *anchor) if anchor else []),
        _surface(
            "group memberships",
            bool(evidence.memberships),
            (
                f"{plural(len(evidence.memberships), 'group membership')} "
                f"{'remains' if len(evidence.memberships) == 1 else 'remain'}."
                if evidence.memberships
                else "No group memberships remain."
            ),
            "Remaining memberOf directory objects",
            evidence.memberships_call,
            evidence.memberships,
            sources.USER_MEMBER_OF_LIST,
        ),
        _surface(
            "app assignments",
            bool(evidence.app_assignments),
            (
                "Application access remains: " + ", ".join(assignment_names) + "."
                if assignment_names
                else "No direct app-role assignments remain."
            ),
            "Remaining direct app-role assignments",
            evidence.app_assignments_call,
            evidence.app_assignments,
            sources.USER_APP_ROLE_ASSIGNMENTS_LIST,
        ),
        _surface(
            "licenses",
            bool(evidence.licenses),
            (
                f"{plural(len(evidence.licenses), 'license assignment')} "
                f"{'remains' if len(evidence.licenses) == 1 else 'remain'}."
                if evidence.licenses
                else "No license assignments remain."
            ),
            "Remaining licenseDetails entries",
            evidence.licenses_call,
            evidence.licenses,
            sources.LICENSE_DETAILS_LIST,
        ),
        _surface(
            "managed devices",
            bool(evidence.devices),
            (
                "Managed device ownership remains: " + ", ".join(device_names) + "."
                if device_names
                else "No managed devices remain assigned to the leaver."
            ),
            "Managed devices still assigned by userPrincipalName",
            evidence.devices_call,
            evidence.devices,
            sources.MANAGED_DEVICE_GET,
        ),
    ]
    residual_count = sum(surface.status == "residual" for surface in surfaces)
    status: ReportStatus
    if anchor is None:
        status = "incomplete"
        headline = (
            "No offboard time is recorded (no employeeLeaveDateTime or "
            "signInSessionsValidFromDateTime), so sessions and sign-ins weren't checked; "
            f"{residual_count} of {plural(len(surfaces), 'other access surface')} still "
            f"{'needs' if residual_count == 1 else 'need'} cleanup."
        )
    else:
        status = "residual" if residual_count else "clean"
        headline = (
            f"{residual_count} of {plural(len(surfaces), 'access surface')} still "
            f"{'needs' if residual_count == 1 else 'need'} cleanup."
            if residual_count
            else f"All {plural(len(surfaces), 'checked access surface')} are removed."
        )
        if anchor[0] != "employeeLeaveDateTime":
            headline += (
                " No leave date is recorded: the offboard time is the session revocation time."
            )
    return LeaverReport(
        upn=user.userPrincipalName,
        display_name=user.displayName,
        offboarded_at=anchor[1] if anchor else None,
        status=status,
        residual_count=residual_count,
        headline=headline,
        surfaces=surfaces,
    )
