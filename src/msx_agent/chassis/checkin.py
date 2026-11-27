"""The tenant's own definition of a device gone quiet: Intune's compliance check-in threshold.

``deviceManagement.settings.deviceComplianceCheckinThresholdDays`` is "the number of days a
device is allowed to go without checking in to remain compliant"
(sources.DEVICE_MANAGEMENT_SETTINGS). In the admin center it is the tenant-wide "Compliance
status validity period (days)": 30 by default, 1 to 120 (sources.COMPLIANCE_POLICY_SETTINGS).

Learn has no page for reading the deviceManagement singleton itself. Graph's v1.0 $metadata
declares ``settings`` (a deviceManagementSettings) on the deviceManagement entity, so msx
reads it with ``$select=settings``.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from pydantic import BaseModel

from msx_agent import sources
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph.port import GraphPort
from msx_agent.wording import plural

CHECKIN_THRESHOLD_URL = f"{sources.GRAPH}/v1.0/deviceManagement?$select=settings"


class CheckinThreshold(BaseModel):
    """The tenant's check-in threshold in days, and the receipt for reading it."""

    days: int
    receipt: Receipt

    def stale(self, now: datetime, last: datetime | None) -> bool | None:
        """Whether a device last seen at ``last`` is past the threshold at ``now``;
        None when ``last`` is unknown."""
        if last is None:
            return None
        return now - last >= timedelta(days=self.days)


def checkin_threshold_days(client: GraphPort) -> CheckinThreshold:
    """Read deviceComplianceCheckinThresholdDays; a missing or non-positive value is refused."""
    body = client.get(
        CHECKIN_THRESHOLD_URL, purpose="read the tenant's compliance check-in threshold"
    )
    days = (body.get("settings") or {}).get("deviceComplianceCheckinThresholdDays")
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError(
            f"deviceManagement.settings.deviceComplianceCheckinThresholdDays is {days!r}, "
            "not a number of days"
        )
    return CheckinThreshold(
        days=days,
        receipt=Receipt(
            claim=f"The tenant's compliance check-in threshold is {plural(days, 'day')}",
            call=ApiCall(method="GET", url=CHECKIN_THRESHOLD_URL),
            evidence={"deviceComplianceCheckinThresholdDays": days},
            source=sources.DEVICE_MANAGEMENT_SETTINGS,
        ),
    )


__all__ = ["CHECKIN_THRESHOLD_URL", "CheckinThreshold", "checkin_threshold_days"]
