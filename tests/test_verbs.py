"""The six properties, enforced by test: dry-run writes nothing, execute is
idempotent, every mutation ships its compensating action."""

import re
from urllib.parse import unquote

import pytest

from msx_agent.graph.live import GraphWriteNotApplied, GraphWriteOutcomeUnknown
from msx_agent.graph.port import GraphRouteError, RecordedCall, skip_pages
from msx_agent.plan import runner
from msx_agent.plan.artifact import PlanArtifact, PlanStatus, PlanStep
from msx_agent.playbooks import vra_expedite
from msx_agent.verbs import vra
from msx_agent.verbs.base import StepIncomplete
from msx_agent.verbs.vra import VERBS

GROUP_PARAMS = {
    "display_name": "MSX VRA CVE-2026-0001 expedite ring",
    "mail_nickname": "msx-vra-cve-2026-0001",
    "description": "test ring",
    "member_device_ids": [
        "3a1f9e42-77c1-4a55-9e6e-0d3f41c30b01",
        "8b2e0f53-88d2-4b66-af7f-1e4f52d41c02",
    ],
}
PROFILE_PARAMS = {
    "display_name": "MSX VRA CVE-2026-0001 expedite (2026-07-14T00:00:00Z)",
    "quality_update_release": "2026-07-14T00:00:00Z",
    "days_until_forced_reboot": 2,
}


def test_identify_impacted_devices_is_read_only_and_joins(client) -> None:
    result = VERBS["identify_impacted_devices"].run(client, cve_id="CVE-2026-0001")
    assert result.changed is False
    assert client.write_calls == []
    devices = result.output["devices"]
    assert len(devices) == 3
    assert all(d["aad_device_id"] for d in devices)
    assert result.receipts and all(
        r.source.startswith("https://learn.microsoft.com") for r in result.receipts
    )


def test_create_group_dry_run_posts_nothing(client) -> None:
    result = VERBS["create_entra_group"].run(client, mode="dry_run", **GROUP_PARAMS)
    assert result.changed is False
    assert len(result.planned_writes) == 1
    assert result.planned_writes[0].payload["securityEnabled"] is True
    assert result.executed_writes == []
    assert client.write_calls == []


def test_create_group_execute_then_reexecute_is_idempotent(client) -> None:
    first = VERBS["create_entra_group"].run(client, mode="execute", **GROUP_PARAMS)
    assert first.changed is True
    group_id = first.output["group_id"]
    assert first.compensating_action is not None
    assert "DELETE" in first.compensating_action.requests[0].method

    second = VERBS["create_entra_group"].run(client, mode="execute", **GROUP_PARAMS)
    assert second.changed is False
    assert second.output["group_id"] == group_id
    groups = client.get("https://graph.microsoft.com/v1.0/groups")["value"]
    assert len(groups) == 1


def test_create_profile_execute_idempotent_and_conflict_guard(client) -> None:
    first = VERBS["create_expedited_deployment"].run(client, mode="execute", **PROFILE_PARAMS)
    assert first.changed is True
    second = VERBS["create_expedited_deployment"].run(client, mode="execute", **PROFILE_PARAMS)
    assert second.changed is False
    assert second.output["profile_id"] == first.output["profile_id"]

    # One update per expedite policy (documented constraint): same name,
    # different release must refuse rather than silently no-op.
    with pytest.raises(ValueError, match="one update per expedite policy"):
        VERBS["create_expedited_deployment"].run(
            client, mode="execute", **{**PROFILE_PARAMS, "quality_update_release": "2026-06B"}
        )


def test_set_audience_declarative_idempotency_and_snapshot_compensation(client) -> None:
    group = VERBS["create_entra_group"].run(client, mode="execute", **GROUP_PARAMS)
    profile = VERBS["create_expedited_deployment"].run(client, mode="execute", **PROFILE_PARAMS)
    params = {
        "profile_id": profile.output["profile_id"],
        "group_ids": [group.output["group_id"]],
    }

    dry = VERBS["set_deployment_audience"].run(client, mode="dry_run", **params)
    assert dry.changed is False
    assert dry.planned_writes and dry.planned_writes[0].url.endswith("/assign")
    target = dry.planned_writes[0].payload["assignments"][0]["target"]
    assert target["@odata.type"] == "#microsoft.graph.groupAssignmentTarget"

    first = VERBS["set_deployment_audience"].run(client, mode="execute", **params)
    assert first.changed is True
    # Compensation restores the pre-write snapshot (empty audience here).
    assert first.compensating_action.requests[0].payload == {"assignments": []}

    second = VERBS["set_deployment_audience"].run(client, mode="execute", **params)
    assert second.changed is False


class _Directory:
    """Entra as Learn documents W10's calls: at most 20 relationships bind when a group
    is created, at most 20 members per PATCH, a request with an error adds no member,
    and a group created moments ago can answer 400 until it replicates
    (group-post-groups, group-post-members)."""

    def __init__(
        self,
        devices: int,
        *,
        unreplicated_patches: int = 0,
        patch_fails: Exception | None = None,
        patches_before_failing: int = 0,
    ) -> None:
        self.objects = {f"device-{i:02d}": f"object-{i:02d}" for i in range(devices)}
        self.groups: dict[str, dict] = {}
        self.transcript: list[RecordedCall] = []
        self.unreplicated_patches = unreplicated_patches
        self.patch_fails = patch_fails
        self.patches_before_failing = patches_before_failing

    @property
    def write_calls(self) -> list[RecordedCall]:
        return [c for c in self.transcript if c.method != "GET"]

    def get(self, url: str, purpose: str = "") -> dict:
        self.transcript.append(RecordedCall(method="GET", url=url, purpose=purpose))
        url = unquote(url)
        if found := re.search(r"/devices\?\$filter=deviceId eq '([^']+)'", url):
            device = self.objects.get(found.group(1))
            return {"value": [{"id": device}] if device else []}
        if found := re.search(r"mailNickname eq '([^']+)'", url):
            return {
                "value": [
                    {"id": gid, "displayName": g["displayName"]}
                    for gid, g in self.groups.items()
                    if g["mailNickname"] == found.group(1)
                ]
            }
        if found := re.search(r"/groups/([^/?]+)$", url):
            group = self.groups[found.group(1)]
            return {"id": found.group(1), "displayName": group["displayName"]}
        if found := re.search(r"/groups/([^/?]+)/members$", url):
            members = self.groups[found.group(1)]["members"]
            return {"value": [{"@odata.type": "#microsoft.graph.device", "id": m} for m in members]}
        raise AssertionError(f"unexpected GET {url}")

    def post(self, url: str, payload: dict | None = None, purpose: str = "") -> dict:
        self.transcript.append(RecordedCall(method="POST", url=url, payload=payload))
        assert payload is not None
        binds = payload.get("members@odata.bind", [])
        if len(binds) > 20:
            raise GraphWriteNotApplied("POST", "/v1.0/groups", 400, "Request_BadRequest")
        gid = f"group-{len(self.groups)}"
        members = [b.rsplit("/", 1)[-1] for b in binds]
        self.groups[gid] = {**payload, "members": members}
        return {"id": gid, "securityEnabled": True}

    def patch(self, url: str, payload: dict, purpose: str = "") -> dict:
        self.transcript.append(RecordedCall(method="PATCH", url=url, payload=payload))
        group = self.groups[unquote(url).rsplit("/", 1)[-1]]
        if self.patch_fails is not None:
            if self.patches_before_failing == 0:
                raise self.patch_fails
            self.patches_before_failing -= 1
        if self.unreplicated_patches:
            self.unreplicated_patches -= 1
            raise GraphWriteNotApplied("PATCH", "/v1.0/groups", 400, "Request_ResourceNotFound")
        added = [b.rsplit("/", 1)[-1] for b in payload["members@odata.bind"]]
        if len(added) > 20 or set(added) & set(group["members"]):
            raise GraphWriteNotApplied("PATCH", "/v1.0/groups", 400, "Request_BadRequest")
        group["members"].extend(added)
        return {}

    def delete(self, url: str, purpose: str = "") -> dict:
        raise AssertionError("no delete expected")


def _ring(directory: _Directory) -> dict:
    return {**GROUP_PARAMS, "member_device_ids": list(directory.objects)}


def test_w10_binds_twenty_at_creation_and_adds_the_rest_twenty_per_request() -> None:
    directory = _Directory(45)

    planned = VERBS["create_entra_group"].run(directory, mode="dry_run", **_ring(directory))
    assert [(w.method, len(w.payload["members@odata.bind"])) for w in planned.planned_writes] == [
        ("POST", 20),
        ("PATCH", 20),
        ("PATCH", 5),
    ]
    assert directory.write_calls == []

    done = VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))
    (group,) = directory.groups.values()
    assert sorted(group["members"]) == sorted(directory.objects.values())
    assert len(done.executed_writes) == 3


def test_w10_retries_a_member_add_the_new_group_has_not_replicated_for(monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(vra, "_sleep", waits.append)
    directory = _Directory(25, unreplicated_patches=2)

    VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))

    (group,) = directory.groups.values()
    assert len(group["members"]) == 25
    assert waits == [1.0, 2.0]  # graph.live's backoff: Learn names no delay


def test_w10_rerun_binds_only_the_members_the_group_lacks() -> None:
    directory = _Directory(45)
    objects = list(directory.objects.values())
    directory.groups["group-0"] = {
        "displayName": GROUP_PARAMS["display_name"],
        "mailNickname": GROUP_PARAMS["mail_nickname"],
        "members": objects[:20],  # an earlier run created it and stopped
    }

    resumed = VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))
    assert resumed.changed is True
    assert [w.method for w in directory.write_calls] == ["PATCH", "PATCH"]
    assert sorted(directory.groups["group-0"]["members"]) == sorted(objects)

    again = VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))
    assert again.changed is False
    assert len(directory.write_calls) == 2


def test_w10_keeps_the_group_it_created_when_a_member_add_fails() -> None:
    # A PATCH whose outcome is unknown, after the POST made the group: the plan must
    # still record the group, the write that went through, and how to undo it.
    unknown = GraphWriteOutcomeUnknown("PATCH", "/v1.0/groups", 503, "serviceUnavailable")
    directory = _Directory(25, patch_fails=unknown)
    plan = PlanArtifact(
        trigger="CVE-2026-0001",
        decision="expedite",
        rationale="test",
        tenant_id="tenant",
        steps=[
            PlanStep(verb="create_entra_group", expected_effect="ring", params=_ring(directory))
        ],
    )
    plan.status = PlanStatus.APPROVED
    saved: list[int] = []

    with pytest.raises(GraphWriteOutcomeUnknown):
        runner.execute(directory, plan, checkpoint=lambda _, index: saved.append(index))

    (group_id,) = directory.groups
    recorded = plan.steps[0].execution
    assert recorded is not None and saved == [0]
    assert recorded.output["group_id"] == group_id
    assert [w.method for w in recorded.executed_writes] == ["POST"]
    assert recorded.compensating_action is not None
    assert recorded.compensating_action.requests[0].method == "DELETE"


def test_w10_binds_a_device_two_machines_share_once() -> None:
    directory = _Directory(20)
    ring = _ring(directory)
    ring["member_device_ids"] = [*ring["member_device_ids"], "device-00"]  # 21 ids, 20 devices

    VERBS["create_entra_group"].run(directory, mode="execute", **ring)

    assert [w.method for w in directory.write_calls] == ["POST"]
    (group,) = directory.groups.values()
    assert sorted(group["members"]) == sorted(directory.objects.values())


def test_w10_adding_to_an_existing_group_undoes_only_what_it_added() -> None:
    # The group can be another plan's audience: its undo removes the members it added.
    directory = _Directory(22)
    objects = list(directory.objects.values())
    directory.groups["group-0"] = {
        "displayName": GROUP_PARAMS["display_name"],
        "mailNickname": GROUP_PARAMS["mail_nickname"],
        "members": objects[:20],
    }

    added = VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))

    assert added.compensating_action is not None
    assert [(r.method, r.url.rsplit("/", 2)[-2]) for r in added.compensating_action.requests] == [
        ("DELETE", "object-20"),
        ("DELETE", "object-21"),
    ]
    assert all(r.url.endswith("/$ref") for r in added.compensating_action.requests)


def test_a_ring_two_machines_share_a_device_in_verifies() -> None:
    # The group holds each device once, so verification expects each device once.
    directory = _Directory(5)
    ring = _ring(directory)
    ring["member_device_ids"] = [*ring["member_device_ids"], "device-00"]
    plan = PlanArtifact(
        trigger="CVE-2026-0001",
        decision="expedite",
        rationale="test",
        tenant_id="tenant",
        steps=[PlanStep(verb="create_entra_group", expected_effect="ring", params=ring)],
    )
    plan.status = PlanStatus.APPROVED
    runner.execute(directory, plan)

    (check,) = vra_expedite.verify(directory, plan)

    assert check.passed, check.description


def _existing_group(directory: _Directory, members: int) -> None:
    directory.groups["group-0"] = {
        "displayName": GROUP_PARAMS["display_name"],
        "mailNickname": GROUP_PARAMS["mail_nickname"],
        "members": list(directory.objects.values())[:members],
    }


def _removed(result) -> list[str]:
    return [request.url.rsplit("/", 2)[-2] for request in result.compensating_action.requests]


def test_w10_a_partial_add_records_an_undo_for_only_the_adds_that_went_through() -> None:
    refused = GraphWriteNotApplied("PATCH", "/v1.0/groups", 403, "Authorization_RequestDenied")
    directory = _Directory(45, patch_fails=refused, patches_before_failing=1)
    _existing_group(directory, 20)  # 25 missing: one add of 20 lands, the next is refused

    with pytest.raises(StepIncomplete) as stopped:
        VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))

    assert stopped.value.cause is refused
    assert _removed(stopped.value.result) == [f"object-{n}" for n in range(20, 40)]


def test_w10_an_add_whose_outcome_is_unknown_is_kept_with_its_undo() -> None:
    unknown = GraphWriteOutcomeUnknown("PATCH", "/v1.0/groups", 503, "serviceUnavailable")
    directory = _Directory(25, patch_fails=unknown)
    _existing_group(directory, 20)  # it may have added the 5 missing devices

    with pytest.raises(StepIncomplete) as stopped:
        VERBS["create_entra_group"].run(directory, mode="execute", **_ring(directory))

    assert stopped.value.cause is unknown
    assert _removed(stopped.value.result) == [f"object-{n}" for n in range(20, 25)]


def test_a_404_ends_only_a_list_that_documents_it() -> None:
    # get-machines answers 404 when it has nothing to return; other lists don't say so.
    with pytest.raises(GraphRouteError):
        list(skip_pages(_Machines(10_000), vra.MACHINES_URL, 10_000))
    assert (
        len(list(skip_pages(_Machines(10_000), vra.MACHINES_URL, 10_000, empty_is_404=True))) == 1
    )


class _Machines:
    """Defender's machine list as get-machines documents it: `$top` up to 10,000 and
    `$skip`, no nextLink, and 404 when there are no machines to return."""

    def __init__(self, count: int) -> None:
        self.machines = [{"id": f"machine-{n:05d}", "aadDeviceId": None} for n in range(count)]
        self.transcript: list[RecordedCall] = []

    def get(self, url: str, purpose: str = "") -> dict:
        self.transcript.append(RecordedCall(method="GET", url=url, purpose=purpose))
        top = int(re.search(r"\$top=(\d+)", url).group(1)) if "$top=" in url else 10_000
        skip = int(re.search(r"\$skip=(\d+)", url).group(1)) if "$skip=" in url else 0
        rows = self.machines[skip : skip + min(top, 10_000)]
        if not rows:
            raise GraphRouteError(f"no machines past {skip}")
        return {"value": rows}


@pytest.mark.parametrize("count", [10_000, 10_001])
def test_the_machine_list_is_read_past_ten_thousand(count: int) -> None:
    listed = vra.list_machines(_Machines(count), "test")
    assert len(listed) == count
