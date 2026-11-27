"""The four founding VRA verbs (design decision §3 — the original chain).

Every write payload mirrors a documented request example; the Learn URL is noted
inline and in docs/m365-permissions.md. The Intune software-update surfaces are
/beta and version-pinned per §9 (re-verify them on Learn and in the tenant).
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import unquote

from msx_agent import sources
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.deadline import default_deadline
from msx_agent.graph import odata
from msx_agent.graph.live import FIRST_BACKOFF_S, GraphWriteNotApplied, GraphWriteOutcomeUnknown
from msx_agent.graph.port import GraphPort, skip_pages
from msx_agent.verbs.base import (
    CompensatingAction,
    Mode,
    PlannedRequest,
    StepIncomplete,
    Verb,
    VerbResult,
    is_planned_placeholder,
    planned_placeholder,
)
from msx_agent.wording import plural

# Entra device lookup by its Device Registration Service id. `deviceId` supports
# $filter eq without advanced query parameters:
# https://learn.microsoft.com/graph/api/resources/device?view=graph-rest-1.0 and
# https://learn.microsoft.com/graph/aad-advanced-queries#device-properties
DEVICES_URL = f"{sources.GRAPH}/v1.0/devices"

GROUPS_URL = f"{sources.GRAPH}/v1.0/groups"

# "A maximum of 20 relationships, such as owners and members, can be added as part of
# group creation" (GROUP_POST, Example 2), and "Up to 20 members can be added in a single
# request" to an existing group (GROUP_ADD_MEMBERS, Example 2). A request with an error in
# its body adds no member, so a rejected one can be sent again.
BIND_PER_REQUEST = 20

# A group created moments ago can answer 400 "The source resource object or one of the
# objects being referenced don't exist" until it replicates: "wait a few seconds and
# retry" (GROUP_ADD_MEMBERS). Learn names no delay, so the wait is graph.live's backoff
# for Learn's unnamed one, doubling, and the bound msx gives one call ends the retries.
_sleep = time.sleep

# One list for the machines exposed to a CVE, not one GET per machine: the machines API
# allows "100 calls per minute and 1,500 calls per hour". It documents "$top with max
# value of 10,000" and $skip, and no nextLink, so it's read 10,000 at a time:
# https://learn.microsoft.com/defender-endpoint/api/get-machines
MACHINES_URL = f"{sources.MDE_API}/api/machines"
MACHINES_PAGE = 10_000


def list_machines(client: GraphPort, purpose: str) -> dict[str, tuple[dict[str, Any], str]]:
    """Every Defender machine the signed-in person can see, by id, each with the request
    that returned it (for its receipt)."""
    return {
        machine["id"]: (machine, request)
        # "If there are no recent machines, you see 404 Not Found" (get-machines).
        for request, page in skip_pages(
            client, MACHINES_URL, MACHINES_PAGE, purpose, empty_is_404=True
        )
        for machine in page["value"]
    }


# An expedite forces a required restart after "zero to two days"; Learn documents no
# default, so the operator chooses (EXPEDITE_POLICY_GUIDE, step 5 of "Create and assign"):
# https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy
FORCED_REBOOT_DAYS = range(0, 3)


def forced_reboot_days(value: Any) -> int:
    """The operator's days before an expedite forces a restart, held to Intune's range."""
    low, high = FORCED_REBOOT_DAYS[0], FORCED_REBOOT_DAYS[-1]
    if value is None:
        raise ValueError(
            f"An expedite needs days_until_forced_reboot, the days Intune waits before it "
            f"forces a restart: {low} to {high}. Microsoft documents no default, so choose one."
        )
    if isinstance(value, bool) or not isinstance(value, int) or value not in FORCED_REBOOT_DAYS:
        raise ValueError(
            f"days_until_forced_reboot must be a whole number of days from {low} to {high} "
            f"(Intune's expedite setting), not {value!r}"
        )
    return value


class IdentifyImpactedDevices(Verb):
    """Read-only: CVE → exposed devices, joined to their Entra device IDs.

    Surfaces: MDE vulnerability-by-id, machineReferences, the machine list (delegated
    Vulnerability.Read). The MDE machine's ``aadDeviceId`` is the documented
    Entra join key.
    """

    name = "identify_impacted_devices"

    def run(self, client: GraphPort, *, mode: Mode = "dry_run", **params: Any) -> VerbResult:
        cve_id: str = params["cve_id"]
        vuln_url = f"{sources.MDE_API}/api/vulnerabilities/{odata.segment(cve_id)}"
        vuln = client.get(vuln_url, purpose="vulnerability severity/exploit evidence")

        refs_url = f"{vuln_url}/machineReferences"
        refs = client.get(refs_url, purpose="devices exposed to the CVE")

        devices = []
        receipts = [
            Receipt(
                claim=(
                    f"{cve_id} is severity '{vuln['severity']}' (CVSSv3 {vuln['cvssV3']}), "
                    f"publicExploit={vuln['publicExploit']}, "
                    f"exposedMachines={vuln['exposedMachines']}"
                ),
                call=ApiCall(method="GET", url=vuln_url),
                evidence={
                    k: vuln[k]
                    for k in (
                        "severity",
                        "cvssV3",
                        "publicExploit",
                        "exploitVerified",
                        "exposedMachines",
                    )
                },
                source=sources.MDE_VULN_BY_ID,
            ),
            Receipt(
                claim=(
                    f"{plural(len(refs['value']), 'device')} in this tenant "
                    f"{'is' if len(refs['value']) == 1 else 'are'} exposed to {cve_id}"
                ),
                call=ApiCall(method="GET", url=refs_url),
                evidence=[m["computerDnsName"] for m in refs["value"]],
                source=sources.MDE_MACHINES_BY_VULN,
            ),
        ]
        listed: dict[str, tuple[dict[str, Any], str]] = {}
        if refs["value"]:
            listed = list_machines(client, "MDE machine → Entra device join")
        for ref in refs["value"]:
            machine, machine_call = listed.get(ref["id"], (None, MACHINES_URL))
            if machine is None:
                raise ValueError(
                    f"Defender lists machine {ref['id']} ({ref['computerDnsName']}) as exposed "
                    f"to {cve_id}, but its machine list doesn't include it, so its Entra "
                    "device id is unknown."
                )
            devices.append(
                {
                    "mde_machine_id": ref["id"],
                    "computer_dns_name": ref["computerDnsName"],
                    "os_platform": ref["osPlatform"],
                    # The Entra *device ID*, not the directory object id: create_entra_group
                    # resolves it (GET /v1.0/devices?$filter=deviceId eq '...') before
                    # members@odata.bind.
                    "aad_device_id": machine["aadDeviceId"],
                }
            )
            receipts.append(
                Receipt(
                    claim=(
                        f"MDE machine '{ref['computerDnsName']}' maps to Entra device "
                        f"{machine['aadDeviceId']}"
                    ),
                    call=ApiCall(method="GET", url=machine_call),
                    evidence={"id": ref["id"], "aadDeviceId": machine["aadDeviceId"]},
                    source=sources.MDE_MACHINE,
                )
            )

        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=False,
            summary=f"{plural(len(devices), 'device')} exposed to {cve_id}",
            receipts=receipts,
            output={"vulnerability": vuln, "devices": devices},
        )


def resolve_device_object_ids(
    client: GraphPort, device_ids: list[str]
) -> tuple[list[str], list[Receipt]]:
    """Entra device IDs (deviceId, as MDE's aadDeviceId and sign-ins carry them) to
    the directory object ids a group binds, one exact match each or ValueError."""
    object_ids: list[str] = []
    receipts: list[Receipt] = []
    for device_id in device_ids:
        url = f"{DEVICES_URL}?$filter=deviceId eq '{odata.literal(device_id)}'&$select=id"
        found = client.get(url, purpose="resolve Entra deviceId to its directory object id")
        matches = found["value"]
        if len(matches) != 1:
            raise ValueError(
                f"Entra has {plural(len(matches), 'device')} with deviceId {device_id!r}; "
                "a group member must resolve to exactly one"
            )
        object_ids.append(matches[0]["id"])
        receipts.append(
            Receipt(
                claim=f"Entra device {device_id} is directory object {matches[0]['id']}",
                call=ApiCall(method="GET", url=url),
                evidence={"deviceId": device_id, "id": matches[0]["id"]},
                source=sources.DEVICE_LIST,
            )
        )
    return object_ids, receipts


def _bind(object_id: str) -> str:
    return f"{sources.GRAPH}/v1.0/directoryObjects/{odata.segment(object_id)}"


def _member_adds(group_id: str, object_ids: list[str]) -> list[PlannedRequest]:
    """PATCH requests adding ``object_ids`` to the group, BIND_PER_REQUEST at a time."""
    url = f"{GROUPS_URL}/{odata.segment(group_id)}"
    return [
        PlannedRequest(
            method="PATCH",
            url=url,
            payload={
                "members@odata.bind": [
                    _bind(object_id) for object_id in object_ids[start : start + BIND_PER_REQUEST]
                ]
            },
        )
        for start in range(0, len(object_ids), BIND_PER_REQUEST)
    ]


def _send_adds(
    client: GraphPort, adds: list[PlannedRequest], *, replicating: bool
) -> tuple[list[PlannedRequest], Exception | None]:
    """Send each member add, stopping at the first that fails: the adds sent, and why it
    stopped. For a group this run just created, a 400 is retried as Learn's replication
    delay (members are deduplicated and are devices, so the page's other 400s, an existing
    or unsupported member, don't arise) within the bound msx gives one call."""
    sent: list[PlannedRequest] = []
    for add in adds:
        assert add.payload is not None
        due = default_deadline()
        wait = FIRST_BACKOFF_S
        while True:
            try:
                client.patch(add.url, add.payload, purpose="add ring devices to the group")
            except GraphWriteNotApplied as exc:
                if replicating and exc.status == 400 and time.monotonic() + wait < due.at:
                    _sleep(wait)
                    wait *= 2
                    continue
                return sent, exc
            except Exception as exc:  # the outcome may be unknown: the record must survive
                return sent, exc
            sent.append(add)
            break
    return sent, None


def _maybe_applied(
    adds: list[PlannedRequest], sent: list[PlannedRequest], stopped: Exception | None
) -> list[PlannedRequest]:
    """The adds that may have changed the group: those sent, and the one that stopped
    when its outcome is unknown."""
    if isinstance(stopped, GraphWriteOutcomeUnknown):
        return [*sent, adds[len(sent)]]
    return sent


def _added_ids(adds: list[PlannedRequest]) -> list[str]:
    return [
        unquote(bind.rsplit("/", 1)[-1])
        for add in adds
        if add.payload is not None
        for bind in add.payload["members@odata.bind"]
    ]


def _add_receipts(adds: list[PlannedRequest]) -> list[Receipt]:
    return [
        Receipt(
            claim=f"{plural(len(add.payload['members@odata.bind']), 'device')} added to the group",
            call=ApiCall(method="PATCH", url=add.url),
            evidence=add.payload["members@odata.bind"],
            source=sources.GROUP_ADD_MEMBERS,
        )
        for add in adds
        if add.payload is not None
    ]


class CreateEntraGroup(Verb):
    """Create a security group holding the ring's devices.

    Payload shape: POST /v1.0/groups, Learn "Create group" Example 2 (security group
    with members@odata.bind), binding up to BIND_PER_REQUEST devices; the rest are
    added with PATCH /v1.0/groups/{id}, Learn "Add members" Example 2, as many per
    request. Members arrive as Entra device IDs and bind as directory objects
    (``/v1.0/directoryObjects/{id}``, which a security group accepts for a device).
    Idempotent: a group with the mailNickname is found, its members read, and only
    the devices it lacks are added. A step stopped after a write raises StepIncomplete,
    so the plan keeps the group, the adds that went through, and the undo.
    """

    name = "create_entra_group"

    def run(self, client: GraphPort, *, mode: Mode = "dry_run", **params: Any) -> VerbResult:
        display_name: str = params["display_name"]
        mail_nickname: str = params["mail_nickname"]
        description: str = params.get("description", "")
        # Two Defender machines can carry one Entra device: bind each device once.
        member_device_ids = list(dict.fromkeys(params.get("member_device_ids", [])))

        lookup_url = f"{GROUPS_URL}?$filter=mailNickname eq '{odata.literal(mail_nickname)}'"
        existing = client.get(lookup_url, purpose="idempotency lookup by mailNickname")
        object_ids, resolved = resolve_device_object_ids(client, member_device_ids)
        object_ids = list(dict.fromkeys(object_ids))
        if existing["value"]:
            return self._complete(
                client, existing["value"][0], object_ids, resolved, lookup_url, mode, display_name
            )

        payload = {
            "description": description,
            "displayName": display_name,
            "groupTypes": [],
            "mailEnabled": False,
            "mailNickname": mail_nickname,
            "securityEnabled": True,
            "members@odata.bind": [_bind(oid) for oid in object_ids[:BIND_PER_REQUEST]],
        }
        create = PlannedRequest(method="POST", url=GROUPS_URL, payload=payload)
        predicted = (
            f"Security group '{display_name}' created with "
            f"{plural(len(member_device_ids), 'device member')}"
        )
        if mode == "dry_run":
            adds = _member_adds(planned_placeholder("group_id"), object_ids[BIND_PER_REQUEST:])
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"DRY-RUN: would create group '{display_name}'",
                predicted_effect=predicted,
                planned_writes=[create, *adds],
                receipts=resolved,
                output={"group_id": None, "member_object_ids": object_ids},
            )

        created = client.post(create.url, payload, purpose="create expedite ring group")
        adds = _member_adds(created["id"], object_ids[BIND_PER_REQUEST:])
        sent, stopped = _send_adds(client, adds, replicating=True)
        result = VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=f"Created group '{display_name}' ({created['id']})",
            predicted_effect=predicted,
            planned_writes=[create, *adds],
            executed_writes=[create, *sent],
            receipts=[
                *resolved,
                Receipt(
                    claim=f"Group '{display_name}' created",
                    call=ApiCall(method="POST", url=create.url),
                    evidence={"id": created["id"], "securityEnabled": created["securityEnabled"]},
                    source=sources.GROUP_POST,
                ),
                *_add_receipts(sent),
            ],
            compensating_action=self._compensating(created["id"]),
            output={"group_id": created["id"], "member_object_ids": object_ids},
        )
        if stopped is not None:
            raise StepIncomplete(
                result.model_copy(
                    update={
                        "summary": (
                            f"Created group '{display_name}' ({created['id']}); "
                            f"{len(adds) - len(sent)} of {plural(len(adds), 'member add')} "
                            "didn't go "
                            f"through: {stopped}"
                        )
                    }
                ),
                stopped,
            )
        return result

    def _complete(
        self,
        client: GraphPort,
        group: dict[str, Any],
        object_ids: list[str],
        resolved: list[Receipt],
        lookup_url: str,
        mode: Mode,
        display_name: str,
    ) -> VerbResult:
        """The group exists (an earlier run made it): add only the devices it lacks."""
        members_url = f"{GROUPS_URL}/{odata.segment(group['id'])}/members"
        # No query options: on this API they need advanced query, whose index "might
        # not be up-to-date with recent changes" (GROUP_LIST_MEMBERS).
        members = client.get(members_url, purpose="members the ring group already has")
        present = {member["id"] for member in members["value"]}
        missing = [object_id for object_id in object_ids if object_id not in present]
        receipts = [
            *resolved,
            Receipt(
                claim=f"Group '{group['displayName']}' already exists",
                call=ApiCall(method="GET", url=lookup_url),
                evidence={"id": group["id"], "displayName": group["displayName"]},
                source=sources.GROUP_POST,
            ),
            Receipt(
                claim=(
                    f"Group {group['id']} has {plural(len(present), 'member')}; "
                    f"{plural(len(missing), 'ring device')} "
                    f"{'isn' if len(missing) == 1 else 'aren'}'t among them"
                ),
                call=ApiCall(method="GET", url=members_url),
                evidence=sorted(present),
                source=sources.GROUP_LIST_MEMBERS,
            ),
        ]
        output = {"group_id": group["id"], "member_object_ids": object_ids}
        if not missing:
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"Group '{display_name}' already exists ({group['id']}) — no-op",
                receipts=receipts,
                compensating_action=self._compensating(group["id"]),
                output=output,
            )
        adds = _member_adds(group["id"], missing)
        predicted = f"{plural(len(missing), 'device member')} added to group '{display_name}'"
        # The group may be another plan's audience too: undoing this step removes only
        # the members it adds.
        undo = self._remove_members(group["id"], missing)
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=(
                    f"DRY-RUN: would add {plural(len(missing), 'device')} to group '{display_name}'"
                ),
                predicted_effect=predicted,
                planned_writes=adds,
                receipts=receipts,
                compensating_action=undo,
                output=output,
            )
        sent, stopped = _send_adds(client, adds, replicating=False)
        touched = _maybe_applied(adds, sent, stopped)
        if stopped is not None and not touched:
            raise stopped  # refused before it could change the group: nothing to keep
        result = VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=(
                f"Added {plural(len(missing), 'device')} to group '{display_name}' ({group['id']})"
            ),
            predicted_effect=predicted,
            planned_writes=adds,
            executed_writes=sent,
            receipts=[*receipts, *_add_receipts(sent)],
            compensating_action=undo,
            output=output,
        )
        if stopped is not None:
            raise StepIncomplete(
                result.model_copy(
                    update={
                        "summary": (
                            f"{len(adds) - len(sent)} of {plural(len(adds), 'member add')} "
                            "to group "
                            f"'{display_name}' didn't go through: {stopped}"
                        ),
                        # Undo only what may have been added.
                        "compensating_action": self._remove_members(
                            group["id"], _added_ids(touched)
                        ),
                    }
                ),
                stopped,
            )
        return result

    @staticmethod
    def _compensating(group_id: str) -> CompensatingAction:
        return CompensatingAction(
            description=f"Delete group {group_id}",
            requests=[
                PlannedRequest(
                    method="DELETE",
                    url=f"{GROUPS_URL}/{odata.segment(group_id)}",
                )
            ],
        )

    @staticmethod
    def _remove_members(group_id: str, object_ids: list[str]) -> CompensatingAction:
        # DELETE …/members/{id}/$ref removes the membership, not the device
        # (GROUP_REMOVE_MEMBER): without /$ref Graph would delete the object itself.
        group_url = f"{GROUPS_URL}/{odata.segment(group_id)}"
        return CompensatingAction(
            description=(
                f"Remove the {plural(len(object_ids), 'device')} this step added to group "
                f"{group_id}"
            ),
            requests=[
                PlannedRequest(
                    method="DELETE",
                    url=f"{group_url}/members/{odata.segment(object_id)}/$ref",
                )
                for object_id in object_ids
            ],
        )


class CreateExpediteDeployment(Verb):
    """Create the expedite quality-update profile (Intune, /beta — version-pinned).

    Payload shape: POST /beta/deviceManagement/windowsQualityUpdateProfiles,
    Learn "Create windowsQualityUpdateProfile" example. Operational constraint
    from the expedite-policy guide: one update per expedite policy (B/OOB
    release naming) — a same-name profile with a different release is a
    conflict, not an idempotent no-op.
    """

    name = "create_expedited_deployment"

    URL = f"{sources.GRAPH}/beta/deviceManagement/windowsQualityUpdateProfiles"

    def run(self, client: GraphPort, *, mode: Mode = "dry_run", **params: Any) -> VerbResult:
        display_name: str = params["display_name"]
        quality_update_release: str = params["quality_update_release"]
        days_until_forced_reboot = forced_reboot_days(params.get("days_until_forced_reboot"))
        description: str = params.get("description", "")

        # The list takes no $filter (Learn documents none; Intune answers 400), so the
        # idempotency lookup matches the display name over the tenant's few profiles.
        lookup_url = self.URL
        profiles = client.get(lookup_url, purpose="idempotency lookup by displayName")["value"]
        existing = [p for p in profiles if p.get("displayName") == display_name]
        if existing:
            profile = existing[0]
            release = profile["expeditedUpdateSettings"]["qualityUpdateRelease"]
            if release != quality_update_release:
                raise ValueError(
                    f"Expedite profile '{display_name}' already targets release "
                    f"'{release}' (one update per expedite policy — "
                    f"{sources.EXPEDITE_POLICY_GUIDE})"
                )
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"Expedite profile '{display_name}' already exists — no-op",
                receipts=[
                    Receipt(
                        claim=f"Profile '{display_name}' already targets '{release}'",
                        call=ApiCall(method="GET", url=lookup_url),
                        evidence={"id": profile["id"], "qualityUpdateRelease": release},
                        source=sources.WQUP_CREATE,
                    )
                ],
                compensating_action=self._compensating(profile["id"]),
                output={"profile_id": profile["id"]},
            )

        payload = {
            "@odata.type": "#microsoft.graph.windowsQualityUpdateProfile",
            "displayName": display_name,
            "description": description,
            "expeditedUpdateSettings": {
                "@odata.type": "microsoft.graph.expeditedWindowsQualityUpdateSettings",
                "qualityUpdateRelease": quality_update_release,
                "daysUntilForcedReboot": days_until_forced_reboot,
            },
            # No roleScopeTagIds: "When an admin creates an object in Intune, all scope
            # tags assigned to that admin are automatically assigned to the new object",
            # and Default goes to an untagged one. Naming "0" fails for an admin scoped
            # without Default ("You can only assign a scope tag that you have"):
            # https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags
        }
        request = PlannedRequest(method="POST", url=self.URL, payload=payload)
        predicted = (
            f"Expedite policy '{display_name}' targets release '{quality_update_release}' "
            f"with forced reboot after {plural(days_until_forced_reboot, 'day')}"
        )
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"DRY-RUN: would create expedite profile '{display_name}'",
                predicted_effect=predicted,
                planned_writes=[request],
                output={"profile_id": None},
            )

        created = client.post(request.url, payload, purpose="create expedite profile")
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=f"Created expedite profile '{display_name}' ({created['id']})",
            predicted_effect=predicted,
            planned_writes=[request],
            executed_writes=[request],
            receipts=[
                Receipt(
                    claim=f"Expedite profile '{display_name}' created",
                    call=ApiCall(method="POST", url=request.url),
                    evidence={
                        "id": created["id"],
                        "expeditedUpdateSettings": created["expeditedUpdateSettings"],
                    },
                    source=sources.WQUP_CREATE,
                )
            ],
            compensating_action=self._compensating(created["id"]),
            output={"profile_id": created["id"]},
        )

    @staticmethod
    def _compensating(profile_id: str) -> CompensatingAction:
        return CompensatingAction(
            description=f"Delete expedite profile {profile_id}",
            requests=[
                PlannedRequest(
                    method="DELETE",
                    url=f"{CreateExpediteDeployment.URL}/{profile_id}",
                )
            ],
        )


class SetDeploymentAudience(Verb):
    """Declaratively set the expedite profile's audience to a set of groups.

    Payload shape: POST .../windowsQualityUpdateProfiles/{id}/assign action with
    groupAssignmentTarget entries (both /beta, version-pinned). Declarative:
    the assign action replaces the audience, so equality of the current and
    desired group sets is the idempotency check. Compensation restores the
    audience snapshot taken before the write.
    """

    name = "set_deployment_audience"

    def run(self, client: GraphPort, *, mode: Mode = "dry_run", **params: Any) -> VerbResult:
        profile_id: str = params["profile_id"]
        group_ids: list[str] = list(params["group_ids"])

        base = (
            f"{sources.GRAPH}/beta/deviceManagement/windowsQualityUpdateProfiles/"
            f"{odata.segment(profile_id)}"
        )
        current_url = f"{base}/assignments"
        if is_planned_placeholder(profile_id):
            # The profile is created earlier in this plan, so its audience is empty:
            # there is nothing to read yet (a live tenant would answer 400/404).
            if mode != "dry_run":
                raise ValueError(f"profile {profile_id} was not created before its audience")
            current: dict[str, Any] = {"value": []}
        else:
            current = client.get(current_url, purpose="current audience snapshot")
        current_groups = {
            a["target"]["groupId"] for a in current["value"] if a["target"].get("groupId")
        }
        desired_groups = set(group_ids)

        payload = {
            "assignments": [
                {
                    "@odata.type": "#microsoft.graph.windowsQualityUpdateProfileAssignment",
                    "target": {
                        "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                        "groupId": group_id,
                    },
                }
                for group_id in sorted(desired_groups)
            ]
        }
        request = PlannedRequest(method="POST", url=f"{base}/assign", payload=payload)
        snapshot_receipt = Receipt(
            claim=f"Audience before change: {sorted(current_groups) or 'none'}",
            call=ApiCall(method="GET", url=current_url),
            evidence=current["value"],
            source=sources.WQUP_ASSIGN,
        )
        snapshot = [] if is_planned_placeholder(profile_id) else [snapshot_receipt]
        compensating = CompensatingAction(
            description="Restore the audience snapshot taken before this change",
            requests=[
                PlannedRequest(
                    method="POST",
                    url=f"{base}/assign",
                    payload={"assignments": current["value"]},
                )
            ],
        )

        if current_groups == desired_groups:
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"Audience already set to {sorted(desired_groups)} — no-op",
                receipts=snapshot,
                compensating_action=compensating,
                output={"assigned_group_ids": sorted(desired_groups)},
            )

        predicted = f"Profile {profile_id} audience set to groups {sorted(desired_groups)}"
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary="DRY-RUN: would set deployment audience",
                predicted_effect=predicted,
                planned_writes=[request],
                receipts=snapshot,
                output={"assigned_group_ids": sorted(desired_groups)},
            )

        client.post(request.url, payload, purpose="assign expedite profile audience")
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=f"Audience set to {sorted(desired_groups)}",
            predicted_effect=predicted,
            planned_writes=[request],
            executed_writes=[request],
            receipts=[
                *snapshot,
                Receipt(
                    claim=f"Audience of profile {profile_id} now targets {sorted(desired_groups)}",
                    call=ApiCall(method="POST", url=request.url),
                    evidence=payload,
                    source=sources.GROUP_ASSIGNMENT_TARGET,
                ),
            ],
            compensating_action=compensating,
            output={"assigned_group_ids": sorted(desired_groups)},
        )


VERBS: dict[str, Verb] = {
    verb.name: verb
    for verb in (
        IdentifyImpactedDevices(),
        CreateEntraGroup(),
        CreateExpediteDeployment(),
        SetDeploymentAudience(),
    )
}
