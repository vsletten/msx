"""Serializable fleet fingerprints and net-change reconciliation."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date
from typing import TYPE_CHECKING

from pydantic import BaseModel

from msx_agent.fleet.posture import (
    KeptDay,
    NotificationMode,
    PostureFinding,
    build_posture_brief,
    render_notification_footer,
)
from msx_agent.graph.port import GraphPort

if TYPE_CHECKING:
    from msx_agent.fleet.inventory_read import KeptInventory


class FleetSnapshot(BaseModel):
    """A deterministic posture fingerprint suitable for later comparison."""

    headline: str
    findings: list[PostureFinding]


class ChangeBrief(BaseModel):
    headline: str
    new_findings: list[PostureFinding]
    resolved_findings: list[PostureFinding]
    notify: NotificationMode
    notifications: list[str]

    def render(self) -> str:
        lines = ["FLEET CHANGE BRIEF", self.headline, ""]
        for label, findings in (
            ("NEW", self.new_findings),
            ("RESOLVED", self.resolved_findings),
        ):
            for finding in findings:
                lines.extend(
                    [
                        f"[{label}] [{finding.severity.value.upper()}] "
                        f"{finding.area}: {finding.headline}",
                        finding.detail,
                    ]
                )
                lines.extend(receipt.render() for receipt in finding.receipts)
                lines.append("")
        lines.extend(render_notification_footer(self.notify, self.notifications))
        return "\n".join(lines)


def snapshot(
    client: GraphPort,
    kept: Mapping[date, KeptDay] | None = None,
    inventory: KeptInventory | None = None,
) -> FleetSnapshot:
    brief = build_posture_brief(client, kept=kept, inventory=inventory)
    return FleetSnapshot(headline=brief.headline, findings=brief.findings)


def diff_briefs(
    previous: FleetSnapshot,
    current: FleetSnapshot,
    notify: NotificationMode | str = NotificationMode.DIGEST,
) -> ChangeBrief:
    """Return only findings added or resolved between two fixed timepoints."""
    mode = NotificationMode(notify)
    previous_by_key = {finding.fingerprint: finding for finding in previous.findings}
    current_by_key = {finding.fingerprint: finding for finding in current.findings}
    new_findings = [
        finding for key, finding in current_by_key.items() if key not in previous_by_key
    ]
    resolved_findings = [
        finding for key, finding in previous_by_key.items() if key not in current_by_key
    ]
    changes = new_findings + resolved_findings
    headline = (
        f"{len(new_findings)} new, {len(resolved_findings)} resolved fleet posture "
        f"finding{'s' if len(changes) != 1 else ''}."
    )
    if mode is NotificationMode.PER_EVENT:
        notifications = [
            f"NEW {finding.severity.value.upper()} {finding.area}: {finding.headline}"
            for finding in new_findings
        ] + [
            f"RESOLVED {finding.severity.value.upper()} {finding.area}: {finding.headline}"
            for finding in resolved_findings
        ]
    else:
        notifications = [
            f"Fleet change digest: {len(new_findings)} new, {len(resolved_findings)} resolved."
        ]
    return ChangeBrief(
        headline=headline,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        notify=mode,
        notifications=notifications,
    )
