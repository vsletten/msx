"""The fake tenant: an in-process Microsoft Graph + Defender for Endpoint for tests.

Reads resolve against the Learn-shaped test data in ``tests/fake_tenant/data``;
writes mutate a tenant-state overlay, optionally persisted to a JSON file, so
separate clients over one state file see one continuous tenant.

Every call — read or write — is appended to ``transcript``. The verb layer's
dry-run guarantee is enforced structurally: a verb in dry-run mode never calls
``post``, and tests assert the transcript contains no writes.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

import httpx

from msx_agent.graph.live import GraphRequestError, GraphWriteNotApplied
from msx_agent.graph.port import GraphRouteError, RecordedCall

# The fake tenant's reviewed Win32 app (its Intune mobileApp id) and required-apps group.
APP_ID = "4b3f1d2e-8a6c-4f1b-9e2d-7c5a3b1e0f01"
REQUIRED_APPS_GROUP = "9a1c2e3d-4b5f-4a6e-8d7c-0b1a2c3d4e02"

_FILTER_RE = re.compile(r"(\w+)\s+eq\s+'((?:[^']|'')*)'")

_LEAVER_FIXTURES = {
    "user3@contoso.example": (
        "residual",
        "5adf7a74-9fc1-4f7a-97df-20a184d83211",
    ),
    "user4@contoso.example": (
        "clean",
        "7c5b210d-c56a-468f-9f87-b3e85a8af222",
    ),
}


class FakeRouteError(GraphRouteError):
    """The fake tenant has no route or data for the requested URL."""


_STARTSWITH_RE = re.compile(r"startswith\((\w+),'((?:[^']|'')*)'\)")


def _parse_filter(query: str) -> dict[str, str]:
    """Extract ``field eq 'value'`` pairs from an OData $filter expression."""
    return {m.group(1): m.group(2).replace("''", "'") for m in _FILTER_RE.finditer(unquote(query))}


# Properties the beta managedDevice documents and v1.0 doesn't, so a v1.0 read never
# returns them: https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice
# (?view=graph-rest-beta lists roleScopeTagIds; ?view=graph-rest-1.0 doesn't).
_BETA_ONLY_MANAGED_DEVICE_PROPERTIES = frozenset({"roleScopeTagIds"})


def _as_versioned(path: str, device: dict[str, Any]) -> dict[str, Any]:
    if "/v1.0/" not in path:
        return device
    return {k: v for k, v in device.items() if k not in _BETA_ONLY_MANAGED_DEVICE_PROPERTIES}


class FakeTenantClient:
    def __init__(
        self,
        data_dir: Path,
        state_path: Path | None = None,
        *,
        state_repo: Any = None,
    ):
        from msx_agent.persistence.file import FileJsonRepo

        self.data_dir = Path(data_dir)
        self.state_path = Path(state_path) if state_path else None
        self.state_repo = state_repo or (FileJsonRepo(self.state_path) if self.state_path else None)
        self.transcript: list[RecordedCall] = []
        self._intune_seed = self._load_intune_seed()
        self._configuration_seed = self._load_configuration_seed()
        self._mobile_app_seed = self._load_mobile_app_seed()
        self._state: dict[str, Any] = {
            "groups": [],
            "profiles": [],
            "assignments": dict(self._intune_seed["assignments"]),
            "device_configurations": (
                [self._configuration_seed] if self._configuration_seed else []
            ),
            "device_actions": {},
            "compliance_rescued": [],
            "persistent_noncompliance": [],
            "device_health_scripts": [],
            "device_health_script_run_states": {},
            # False: a dispatched device reports nothing until report_remediation().
            "remediation_reports_on_dispatch": True,
            # deviceManagement.settings.deviceComplianceCheckinThresholdDays; 30 is the
            # admin center's default "Compliance status validity period (days)".
            "checkin_threshold_days": 30,
            "mobile_app_assignments": {
                "4b3f1d2e-8a6c-4f1b-9e2d-7c5a3b1e0f01": self._mobile_app_seed
            },
        }
        if self.state_repo is not None:
            persisted = self.state_repo.read()
            self._state["groups"] = persisted.get("groups", [])
            self._state["profiles"] = persisted.get("profiles", [])
            if persisted.get("device_configurations"):
                self._state["device_configurations"] = persisted["device_configurations"]
            self._state["device_actions"] = persisted.get("device_actions", {})
            self._state["compliance_rescued"] = persisted.get("compliance_rescued", [])
            self._state["persistent_noncompliance"] = persisted.get("persistent_noncompliance", [])
            self._state["device_health_scripts"] = persisted.get("device_health_scripts", [])
            self._state["device_health_script_run_states"] = persisted.get(
                "device_health_script_run_states", {}
            )
            self._state["remediation_reports_on_dispatch"] = persisted.get(
                "remediation_reports_on_dispatch", True
            )
            self._state["checkin_threshold_days"] = persisted.get("checkin_threshold_days", 30)
            mobile_assignments = {APP_ID: self._mobile_app_seed}
            mobile_assignments.update(persisted.get("mobile_app_assignments", {}))
            self._state["mobile_app_assignments"] = mobile_assignments
            merged_assignments = dict(self._intune_seed["assignments"])
            merged_assignments.update(persisted.get("assignments", {}))
            self._state["assignments"] = merged_assignments

    # -- plumbing ---------------------------------------------------------

    def _data(self, relpath: str) -> Any:
        path = self.data_dir / relpath
        if not path.exists():
            raise FakeRouteError(f"no data at {relpath}")
        return json.loads(path.read_text())

    def _load_intune_seed(self) -> dict[str, Any]:
        path = self.data_dir / "intune" / "windows_quality_update_profiles.json"
        if not path.exists():
            return {"profiles": [], "groups": [], "assignments": {}}
        payload = json.loads(path.read_text())
        return {
            "profiles": payload.get("value", []),
            "groups": payload.get("groups", []),
            "assignments": payload.get("assignments", {}),
        }

    def _load_configuration_seed(self) -> dict[str, Any]:
        path = self.data_dir / "intune" / "windows_update_for_business_configuration_get.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def _load_mobile_app_seed(self) -> list[dict[str, Any]]:
        path = self.data_dir / "intune" / "mobile_app_assignments_seed.json"
        if not path.exists():
            return []
        return json.loads(path.read_text()).get("value", [])

    @staticmethod
    def _merge_seed_collection(
        seed: list[dict[str, Any]], persisted: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {item["id"]: item for item in seed}
        for item in persisted:
            merged[item["id"]] = item
        return list(merged.values())

    def _save_state(self) -> None:
        if self.state_repo is not None:
            self.state_repo.write(self._state)

    def hold_remediation_reports(self) -> None:
        """Dispatched devices report nothing until ``report_remediation`` (an offline device)."""
        self._state["remediation_reports_on_dispatch"] = False
        self._save_state()

    def set_checkin_threshold_days(self, days: int | None) -> None:
        """The tenant's compliance check-in threshold; None leaves the setting out."""
        self._state["checkin_threshold_days"] = days
        self._save_state()

    def report_remediation(
        self,
        policy_id: str,
        device_id: str,
        *,
        remediation_state: str = "success",
        detection_state: str = "success",
    ) -> None:
        """The device's report: its deviceRunStates entry, the latest result per device."""
        observed_at = datetime.now(UTC).isoformat()
        state = {
            "@odata.type": "#microsoft.graph.deviceHealthScriptDeviceState",
            "id": str(uuid.uuid4()),
            "detectionState": detection_state,
            "lastStateUpdateDateTime": observed_at,
            "expectedStateUpdateDateTime": observed_at,
            "lastSyncDateTime": observed_at,
            "preRemediationDetectionScriptOutput": "Issue detected",
            "preRemediationDetectionScriptError": "",
            "remediationScriptError": "",
            "postRemediationDetectionScriptOutput": "Issue cleared",
            "postRemediationDetectionScriptError": "",
            "remediationState": remediation_state,
            "assignmentFilterIds": [],
            "managedDevice": {"id": device_id},
        }
        states = self._state["device_health_script_run_states"].setdefault(policy_id, [])
        states[:] = [
            item for item in states if item.get("managedDevice", {}).get("id") != device_id
        ]
        states.append(state)
        self._save_state()

    @property
    def write_calls(self) -> list[RecordedCall]:
        return [c for c in self.transcript if c.method != "GET"]

    # -- public API -------------------------------------------------------

    def get(self, url: str, purpose: str = "") -> dict[str, Any]:
        self.transcript.append(RecordedCall(method="GET", url=url, purpose=purpose))
        path, _, query = url.partition("?")
        path = unquote(path)  # callers percent-encode segments (graph.odata)
        flt = _parse_filter(query)

        if path.endswith("/v1.0/deviceManagement"):
            days = self._state["checkin_threshold_days"]
            settings = {} if days is None else {"deviceComplianceCheckinThresholdDays": days}
            return {"settings": settings}
        if path.endswith("/deviceManagement/applePushNotificationCertificate"):
            return self._data("apple/apns_certificate.json")
        if path.endswith("/deviceAppManagement/vppTokens"):
            return self._data("apple/vpp_tokens.json")
        if path.endswith("/deviceManagement/depOnboardingSettings"):
            return self._data("apple/dep_tokens.json")
        if "/auditLogs/signIns" in path:
            if "createdDateTime ge" not in unquote(query):
                # A real tenant's sign-in log outlives the read timeout without a time
                # range (Learn, signin-list: "To avoid having the request time out...").
                raise httpx.ReadTimeout("List signIns without a time range")
            if "userPrincipalName" in flt:
                # Entra's log took 57-78 s to answer a 7-day UPN filter on a real tenant
                # (5-15 s by object id), past msx's read timeout.
                raise httpx.ReadTimeout("List signIns filtered by userPrincipalName")
            upn = self._upn_for_id(flt.get("userId"))
            if upn in _LEAVER_FIXTURES:
                name = "graph/leaver_signins.json"
            elif (
                upn == "user1@contoso.example"
                and "705c034c-034c-705c-4c03-5c704c035c70" in self._state["compliance_rescued"]
            ):
                name = "graph/signins_user1_after_compliance.json"
            else:
                name = "graph/signins_user1.json"
            data = self._data(name)
            return self._filtered_collection(data, flt)
        if "/deviceManagement/autopilotEvents" in path:
            data = self._data("autopilot/autopilot_events.json")
            filtered = self._filtered_collection(data, flt)
            # Intune 2411 limits this collection to 50 records per page.
            return {**filtered, "value": filtered["value"][:50]}
        if path.endswith("/v1.0/subscribedSkus"):
            return self._data("graph/subscribed_skus.json")
        if m := re.search(r"/deviceManagement/deviceConfigurations/([^/]+)/assignments$", path):
            if m.group(1) != "ring-quality-production":
                raise FakeRouteError(f"device configuration {m.group(1)} not found")
            return self._data("intune/windows_update_for_business_configuration_assignments.json")
        if m := re.search(r"/deviceManagement/deviceConfigurations/([^/]+)$", path):
            for configuration in self._state["device_configurations"]:
                if configuration["id"] == m.group(1):
                    return dict(configuration)
            raise FakeRouteError(f"device configuration {m.group(1)} not found")
        if path.endswith("/deviceManagement/deviceConfigurations"):
            return self._filtered_collection({"value": self._state["device_configurations"]}, flt)
        if m := re.search(r"/deviceManagement/deviceHealthScripts/([^/]+)/deviceRunStates$", path):
            states = self._state["device_health_script_run_states"].get(m.group(1), [])
            return self._filtered_collection({"value": states}, flt)
        if m := re.search(r"/deviceManagement/deviceHealthScripts/([^/]+)$", path):
            for script in self._state["device_health_scripts"]:
                if script["id"] == m.group(1):
                    return dict(script)
            raise FakeRouteError(f"device health script {m.group(1)} not found")
        if path.endswith("/deviceManagement/deviceHealthScripts"):
            return self._filtered_collection({"value": self._state["device_health_scripts"]}, flt)
        if m := re.search(r"/deviceAppManagement/mobileApps/([^/]+)/assignments$", path):
            return {"value": self._state["mobile_app_assignments"].get(m.group(1), [])}
        if path.endswith("/beta/deviceManagement/roleScopeTags"):
            return self._data("intune/role_scope_tags.json")
        if m := re.search(r"/deviceManagement/managedDevices/([^/]+)$", path):
            return _as_versioned(path, self._managed_device(m.group(1)))
        if "/deviceManagement/managedDevices" in path:
            leaver_upn = flt.get("userPrincipalName")
            data = self._data(
                "graph/leaver_managed_devices.json"
                if leaver_upn in _LEAVER_FIXTURES
                else "graph/managed_devices.json"
            )
            if leaver_upn not in _LEAVER_FIXTURES:
                data = {
                    **data,
                    "value": [
                        self._managed_device(item["id"], fallback=item) for item in data["value"]
                    ],
                }
            data = {**data, "value": [_as_versioned(path, item) for item in data["value"]]}
            return self._filtered_collection(data, flt)
        if path.endswith("/api/recommendations"):
            return self._data("mde/recommendations.json")
        if path.endswith("/api/machines/SoftwareInventoryByMachine"):
            return self._data("mde/software_inventory.json")
        if path.endswith("/api/machines"):
            return self._filtered_collection(self._data("mde/machines.json"), flt)
        if "/identityProtection/riskyUsers" in path:
            data = self._data("graph/risky_users.json")
            return self._filtered_collection(data, flt)
        if m := re.search(r"/api/recommendations/([^/]+)$", path):
            recommendations = self._data("mde/recommendations.json")
            for item in recommendations["value"]:
                if item["id"] == m.group(1):
                    return item
            raise FakeRouteError(f"recommendation {m.group(1)} not found")
        if m := re.search(r"/users/([^/]+)/(memberOf|appRoleAssignments|licenseDetails)$", path):
            subject, collection = m.groups()
            kind = self._leaver_kind(subject)
            if kind is not None:
                names = {
                    "memberOf": f"graph/leaver_member_of_{kind}.json",
                    "appRoleAssignments": f"graph/leaver_app_role_assignments_{kind}.json",
                    "licenseDetails": f"graph/leaver_license_details_{kind}.json",
                }
                return self._data(names[collection])
        if path.endswith("/licenseDetails"):
            subject = path.split("/users/")[-1].removesuffix("/licenseDetails")
            data = self._data("graph/license_details_user1.json")
            user1_ids = {"user1@contoso.example", "26be570a-ae82-4189-b4e2-a37c6808512d"}
            return data if subject in user1_ids else {"value": []}

        if path.endswith("/v1.0/users"):
            users = self._data("graph/users.json")
            if "accountEnabled eq false" in unquote(query):
                return {"value": [u for u in users["value"] if u.get("accountEnabled") is False]}
            if starts := _STARTSWITH_RE.findall(unquote(query)):
                # Entra compares strings case-insensitively; $top caps the page.
                wanted = [(field, term.replace("''", "'").casefold()) for field, term in starts]
                matched = [
                    u
                    for u in users["value"]
                    if any(str(u.get(f) or "").casefold().startswith(t) for f, t in wanted)
                ]
                top = re.search(r"\$top=(\d+)", query)
                return {"value": matched[: int(top.group(1))] if top else matched}
            return users
        if m := re.search(r"/users/([^/]+)$", path):
            kind = self._leaver_kind(m.group(1))
            if kind is not None:
                return self._data(f"graph/leaver_user_{kind}.json")
            for user in self._data("graph/users.json")["value"]:
                if m.group(1) in (user["id"], user["userPrincipalName"]):
                    return user
            raise FakeRouteError(f"user {m.group(1)} not found")

        if path.endswith("/v1.0/devices"):
            # Entra devices: create_entra_group resolves deviceId → directory object id.
            return self._filtered_collection(self._data("graph/devices.json"), flt)
        if m := re.search(r"/groups/([^/]+)/transitiveMembers$", path):
            # The fake has no nested groups, so a group's transitive members are its
            # members; each is a device (Entra device ID as both id and deviceId).
            group = self._group_by_id(m.group(1))
            return {
                "value": [
                    {"@odata.type": "#microsoft.graph.device", "id": did, "deviceId": did}
                    for did in (group.get("_members", []) if group else [])
                ]
            }
        if m := re.search(r"/groups/([^/]+)/members(/microsoft\.graph\.device)?$", path):
            # A member is a directory object: its id is the device's object id, and the
            # mock group keeps Entra device IDs, so map back through devices.json.
            group = self._group_by_id(m.group(1))
            members = group.get("_members", []) if group else []
            object_ids = {did: oid for oid, did in self._device_object_ids().items()}
            return {
                "value": [
                    {
                        "@odata.type": "#microsoft.graph.device",
                        "id": object_ids.get(did, did),
                        "deviceId": did,
                    }
                    for did in members
                ]
            }
        if m := re.search(r"/groups/([^/]+)$", path):
            group = self._group_by_id(m.group(1))
            if group is None:
                raise FakeRouteError(f"group {m.group(1)} not found")
            return group
        if path.endswith("/groups"):
            return self._filtered_collection({"value": self._state["groups"]}, flt)

        if m := re.search(r"/windowsQualityUpdateProfiles/([^/]+)/assignments$", path):
            merged_assignments = dict(self._intune_seed["assignments"])
            merged_assignments.update(self._state["assignments"])
            return {"value": merged_assignments.get(m.group(1), [])}
        if m := re.search(r"/windowsQualityUpdateProfiles/([^/]+)$", path):
            for p in self._merge_seed_collection(
                self._state["profiles"], self._intune_seed["profiles"]
            ):
                if p["id"] == m.group(1):
                    return p
            raise FakeRouteError(f"profile {m.group(1)} not found")
        if path.endswith("/windowsQualityUpdateProfiles"):
            if "$filter" in query:
                # Intune documents no query options for this list and answers 400.
                raise GraphRequestError("GET", path, 400, "BadRequest")
            return {
                "value": self._merge_seed_collection(
                    self._state["profiles"], self._intune_seed["profiles"]
                )
            }

        if path.endswith("/beta/deviceManagement/windowsUpdateCatalogItems"):
            return self._data("intune/windows_update_catalog_items.json")
        if path.endswith("/api/vulnerabilities/machinesVulnerabilities"):
            return self._filtered_collection(self._data("mde/machines_vulnerabilities.json"), flt)
        if path.endswith("/api/vulnerabilities"):
            # The list is the per-CVE files (get-vulnerability-by-id), filtered and
            # paged with $top/$skip as get-all-vulnerabilities documents.
            listed = [
                {k: v for k, v in json.loads(f.read_text()).items() if k != "@odata.context"}
                for f in sorted((self.data_dir / "mde").glob("vulnerability_*.json"))
            ]
            page = self._filtered_collection({"value": listed}, flt)["value"]
            params = parse_qs(query)
            skip = int(params.get("$skip", ["0"])[0])
            top = int(params.get("$top", [str(len(page))])[0])
            return {
                "@odata.context": "https://api.security.microsoft.com/api/$metadata#Vulnerabilities",
                "value": page[skip : skip + top],
            }
        if m := re.search(r"/api/vulnerabilities/([^/]+)/machineReferences$", path):
            return self._data(f"mde/machine_references_{m.group(1)}.json")
        if m := re.search(r"/api/vulnerabilities/([^/]+)$", path):
            return self._data(f"mde/vulnerability_{m.group(1)}.json")
        if m := re.search(r"/api/machines/([^/]+)$", path):
            machines = self._data("mde/machines.json")["value"]
            for machine in machines:
                if machine["id"] == m.group(1):
                    return machine
            raise FakeRouteError(f"machine {m.group(1)} not found")

        raise FakeRouteError(f"no GET route for {url}")

    def patch(self, url: str, payload: dict[str, Any], purpose: str = "") -> dict[str, Any]:
        self.transcript.append(
            RecordedCall(method="PATCH", url=url, payload=payload, purpose=purpose)
        )
        path = unquote(url.partition("?")[0])
        if m := re.search(r"/deviceManagement/deviceConfigurations/([^/]+)$", path):
            for configuration in self._state["device_configurations"]:
                if configuration["id"] == m.group(1):
                    configuration.update(payload)
                    self._save_state()
                    return dict(configuration)
            raise FakeRouteError(f"device configuration {m.group(1)} not found")
        if m := re.search(r"/v1\.0/groups/([^/]+)$", path):
            group = self._group_by_id(m.group(1))
            if group is None:
                raise FakeRouteError(f"group {m.group(1)} not found")
            added = self._bound_device_ids(payload.get("members@odata.bind", []))
            if len(added) > 20 or set(added) & set(group.get("_members", [])):
                # "Up to 20 members can be added in a single request"; an existing member
                # is a 400, and a request with an error adds no member.
                raise GraphWriteNotApplied("PATCH", "/v1.0/groups", 400, "Request_BadRequest")
            group.setdefault("_members", []).extend(added)
            self._save_state()
            return {}
        raise FakeRouteError(f"no PATCH route for {url}")

    def delete(self, url: str, purpose: str = "") -> dict[str, Any]:
        self.transcript.append(RecordedCall(method="DELETE", url=url, purpose=purpose))
        path = unquote(url.partition("?")[0])
        if m := re.search(r"/deviceManagement/deviceHealthScripts/([^/]+)$", path):
            script_id = m.group(1)
            before = len(self._state["device_health_scripts"])
            self._state["device_health_scripts"] = [
                item for item in self._state["device_health_scripts"] if item["id"] != script_id
            ]
            if len(self._state["device_health_scripts"]) == before:
                raise FakeRouteError(f"device health script {script_id} not found")
            self._state["device_health_script_run_states"].pop(script_id, None)
            self._save_state()
            return {}
        raise FakeRouteError(f"no DELETE route for {url}")

    def post(
        self, url: str, payload: dict[str, Any] | None = None, purpose: str = ""
    ) -> dict[str, Any]:
        self.transcript.append(
            RecordedCall(method="POST", url=url, payload=payload, purpose=purpose)
        )
        path = unquote(url.partition("?")[0])

        if path.endswith("/deviceManagement/deviceHealthScripts"):
            if payload is None:
                raise ValueError("deviceHealthScript create requires a body")
            return self._create_device_health_script(payload)

        if m := re.search(
            r"/deviceManagement/managedDevices/([^/]+)/"
            r"initiateOnDemandProactiveRemediation$",
            path,
        ):
            if payload is None or set(payload) != {"scriptPolicyId"}:
                raise ValueError("on-demand remediation requires only scriptPolicyId")
            device_id = m.group(1)
            policy_id = str(payload["scriptPolicyId"])
            if not any(
                script["id"] == policy_id for script in self._state["device_health_scripts"]
            ):
                raise FakeRouteError(f"device health script {policy_id} not found")
            if self._state["remediation_reports_on_dispatch"]:
                self.report_remediation(policy_id, device_id)
            else:
                self._save_state()
            return {}

        if m := re.search(r"/deviceAppManagement/mobileApps/([^/]+)/assign$", path):
            if payload is None or set(payload) != {"mobileAppAssignments"}:
                raise ValueError("mobile app assign requires mobileAppAssignments")
            self._state["mobile_app_assignments"][m.group(1)] = json.loads(
                json.dumps(payload["mobileAppAssignments"])
            )
            self._save_state()
            return {}

        action_match = re.search(
            r"/deviceManagement/managedDevices/([^/]+)/"
            r"(syncDevice|rebootNow|windowsDefenderUpdateSignatures)$",
            path,
        )
        if action_match:
            if payload is not None:
                raise ValueError(f"{action_match.group(2)} has no request body")
            device_id, action = action_match.groups()
            self._state["device_actions"].setdefault(device_id, []).append(action)
            if (
                action == "syncDevice"
                and device_id not in self._state["persistent_noncompliance"]
                and device_id not in self._state["compliance_rescued"]
            ):
                self._state["compliance_rescued"].append(device_id)
            self._save_state()
            return {}  # all three documented responses are 204 No Content

        if path.endswith("/groups"):
            assert payload is not None
            return self._create_group(payload)
        if m := re.search(r"/windowsQualityUpdateProfiles/([^/]+)/assign$", path):
            assert payload is not None
            self._state["assignments"][m.group(1)] = payload["assignments"]
            self._save_state()
            return {}  # documented response: 204 No Content
        if path.endswith("/windowsQualityUpdateProfiles"):
            assert payload is not None
            return self._create_profile(payload)

        raise FakeRouteError(f"no POST route for {url}")

    def _create_device_health_script(self, payload: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        script = {
            **json.loads(json.dumps(payload)),
            "id": str(uuid.uuid4()),
            "createdDateTime": now,
            "lastModifiedDateTime": now,
        }
        self._state["device_health_scripts"].append(script)
        self._save_state()
        return dict(script)

    def _managed_device(
        self, device_id: str, *, fallback: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        user1_id = "705c034c-034c-705c-4c03-5c704c035c70"
        if device_id == user1_id:
            name = (
                "intune/managed_device_compliance_after.json"
                if device_id in self._state["compliance_rescued"]
                else "intune/managed_device_compliance_before.json"
            )
            return self._data(name)
        if fallback is not None:
            return dict(fallback)
        devices = self._data("graph/managed_devices.json")["value"]
        for device in devices:
            if device["id"] == device_id:
                return dict(device)
        raise FakeRouteError(f"managed device {device_id} not found")

    # -- write handlers ----------------------------------------------------

    def _create_group(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Members bind as /directoryObjects/{object id}; the mock group keeps each
        # device's Entra device ID, as its seeded groups and the rollout simulation do
        # (data/README.md, `devices.json`).
        binds = payload.get("members@odata.bind", [])
        if len(binds) > 20:
            # "A maximum of 20 relationships ... can be added as part of group creation"
            raise GraphWriteNotApplied("POST", "/v1.0/groups", 400, "Request_BadRequest")
        member_ids = self._bound_device_ids(binds)
        group = {
            "id": str(uuid.uuid4()),
            "createdDateTime": datetime.now(UTC).isoformat(),
            "description": payload.get("description"),
            "displayName": payload["displayName"],
            "groupTypes": payload.get("groupTypes", []),
            "mailEnabled": payload["mailEnabled"],
            "mailNickname": payload["mailNickname"],
            "securityEnabled": payload["securityEnabled"],
            "_members": member_ids,
        }
        self._state["groups"].append(group)
        self._save_state()
        return {k: v for k, v in group.items() if k != "_members"}

    def _create_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        profile = {
            "@odata.type": "#microsoft.graph.windowsQualityUpdateProfile",
            "id": str(uuid.uuid4()),
            "displayName": payload["displayName"],
            "description": payload.get("description", ""),
            "expeditedUpdateSettings": payload["expeditedUpdateSettings"],
            "createdDateTime": datetime.now(UTC).isoformat(),
            "lastModifiedDateTime": datetime.now(UTC).isoformat(),
            "roleScopeTagIds": payload.get("roleScopeTagIds", ["0"]),
            "releaseDateDisplayName": payload.get("releaseDateDisplayName", ""),
            "deployableContentDisplayName": payload.get("deployableContentDisplayName", ""),
        }
        self._state["profiles"].append(profile)
        self._save_state()
        return profile

    # -- helpers ------------------------------------------------------------

    def _device_object_ids(self) -> dict[str, str]:
        """Entra device object id → deviceId, from devices.json."""
        devices_path = self.data_dir / "graph" / "devices.json"
        devices = json.loads(devices_path.read_text())["value"] if devices_path.exists() else []
        return {device["id"]: device["deviceId"] for device in devices}

    def _bound_device_ids(self, binds: list[str]) -> list[str]:
        device_ids = self._device_object_ids()
        return [
            device_ids.get(unquote(b.rsplit("/", 1)[-1]), unquote(b.rsplit("/", 1)[-1]))
            for b in binds
        ]

    def _group_by_id(self, group_id: str) -> dict[str, Any] | None:
        for g in self._state["groups"]:
            if g["id"] == group_id:
                return g
        for g in self._intune_seed["groups"]:
            if g["id"] == group_id:
                return g
        return None

    def _upn_for_id(self, user_id: str | None) -> str | None:
        for user in self._data("graph/users.json")["value"]:
            if user["id"] == user_id:
                return user["userPrincipalName"]
        return None

    @staticmethod
    def _leaver_kind(subject: str) -> str | None:
        for upn, (kind, object_id) in _LEAVER_FIXTURES.items():
            if subject in {upn, object_id}:
                return kind
        return None

    @staticmethod
    def _filtered_collection(data: dict[str, Any], flt: dict[str, str]) -> dict[str, Any]:
        values = data["value"]
        for field, wanted in flt.items():
            values = [v for v in values if str(v.get(field, "")) == wanted]
        return {**data, "value": values}


DATA_DIR = Path(__file__).resolve().parent / "data"


def make_fake_tenant_client(
    data_dir: Path | None = None, state_path: Path | None = None
) -> FakeTenantClient:
    """A fake tenant over ``data_dir`` (default: this package's data)."""

    return FakeTenantClient(data_dir or DATA_DIR, state_path)
