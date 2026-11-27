"""Curated, deterministic Intune remediation-dispatch verbs.

The Graph beta surface accepts script content, but the judgment layer never
creates scripts. It can select only one of the reviewed packs below. Every pack
names the requirements Learn sets before a remediation runs on a device: msx
reads from the tenant what Graph answers and asks the operator to attest the rest.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

from msx_agent import sources
from msx_agent.chassis.receipts import ApiCall, Receipt
from msx_agent.graph import odata
from msx_agent.graph.port import GraphPort
from msx_agent.verbs.base import CompensatingAction, Mode, PlannedRequest, Verb, VerbResult
from msx_agent.verbs.intune_actions import SyncDevice
from msx_agent.wording import plural

InstallIntent = Literal["required", "uninstall"]
_CONTENT_MARKER = "msx-content-sha256:"
# Where an app-scoped pack's scripts take the app id. The value is checked against
# _SCRIPT_SAFE_APP_ID before it is rendered into PowerShell, so it can never close
# the quoted string or start another statement.
APP_ID_TOKEN = "__MSX_APP_ID__"
_SCRIPT_SAFE_APP_ID = re.compile(r"[0-9a-fA-F-]+")

# Remediations licensing (sources.DEPLOY_REMEDIATIONS, "Licensing"): the users of the
# device need Windows Enterprise E3 or E5 (included in Microsoft 365 F3, E3 or E5),
# Windows Education A3 or A5 (included in Microsoft 365 A3 or A5) or Windows VDA per
# user. These are the service plans that carry those Windows rights in every product
# that list names, per the licensing service plan reference
# (sources.LICENSING_PLAN_REFERENCE, read 2026-10-15).
WINDOWS_REMEDIATION_SERVICE_PLANS: dict[str, str] = {
    # "Windows 10/11 Enterprise (Original)": Microsoft 365 E3 and E5.
    "21b439ba-a0ca-424f-a6cc-52f954a5b111": "WIN10_PRO_ENT_SUB",
    # "Windows 10 Enterprise E3 (Local Only)": Microsoft 365 F3.
    "e041597c-9c7f-4ed9-99b0-2663301576f7": "WIN10_ENT_LOC_F1",
    # "Windows 10/11 Enterprise": Windows 10/11 Enterprise E3, E5 and VDA, and
    # Microsoft 365 A3 and A5.
    "e7c91390-7625-45be-94e0-e16907e03118": "Virtualization Rights for Windows 10 (E3/E5+VDA)",
}


class FixPackPreconditions(BaseModel):
    """The operator's attestations, for the requirements the tenant can't answer.

    ``windows_enterprise_or_education_e3`` counts only for a device with no primary
    user: otherwise msx reads that user's licences instead."""

    model_config = ConfigDict(frozen=True)

    windows_enterprise_or_education_e3: bool = False
    intune_management_extension: bool = False
    device_online: bool = False


class FixPackPrecondition(BaseModel):
    """One requirement Learn sets before a remediation runs on a device, and who answers it."""

    model_config = ConfigDict(frozen=True)

    # A FixPackPreconditions field: the attestation that answers it when the tenant can't.
    key: Literal[
        "windows_enterprise_or_education_e3", "intune_management_extension", "device_online"
    ]
    label: str
    # tenant: read through Graph when the plan is built and again before it writes.
    # attestation: Graph doesn't answer it, so the operator attests it.
    check: Literal["tenant", "attestation"]
    # A tenant check that reads the device's primary user falls back to the operator's
    # attestation for a device Intune associates with no user.
    attest_without_primary_user: bool = False
    reason: str
    source_url: str


# Learn, sources.DEPLOY_REMEDIATIONS: "Licensing", and "Prerequisites for running a
# remediation script on-demand".
REMEDIATION_PRECONDITIONS: tuple[FixPackPrecondition, ...] = (
    FixPackPrecondition(
        key="windows_enterprise_or_education_e3",
        label="Windows Enterprise/Education E3 or higher, or VDA, for the device's user",
        check="tenant",
        attest_without_primary_user=True,
        reason=(
            "msx reads the licences of the user Intune associates with the device and looks "
            "for a service plan that carries those Windows rights. A device with no primary "
            "user can't be read that way, so you attest it."
        ),
        source_url=sources.DEPLOY_REMEDIATIONS,
    ),
    FixPackPrecondition(
        key="intune_management_extension",
        label="Intune Management Extension installed on the device",
        check="attestation",
        reason=(
            "Graph doesn't report whether the extension is installed. Intune installs it when "
            "a Win32 app, PowerShell script or remediation is assigned to the device or its user."
        ),
        source_url=sources.DEPLOY_REMEDIATIONS,
    ),
    FixPackPrecondition(
        key="device_online",
        label="Device online and able to reach Intune and WNS",
        check="attestation",
        reason=(
            "Intune delivers the run only if the device is online and can reach Intune and "
            "Windows Push Notification Services when it's sent. Graph reports only the "
            "device's last check-in, so judge from that."
        ),
        source_url=sources.DEPLOY_REMEDIATIONS,
    ),
)


class FixPackParameter(BaseModel):
    """A whole-number setting the operator chooses, rendered into the pack's scripts."""

    model_config = ConfigDict(frozen=True)

    name: str
    label: str
    unit: str
    description: str
    default: int
    # Where the default comes from, shown beside it.
    default_source: str
    minimum: int = 1

    @property
    def token(self) -> str:
        return f"__MSX_{self.name.upper()}__"


class FixPack(BaseModel):
    """A reviewed detection/remediation pair; no free-form scripts are accepted."""

    model_config = ConfigDict(frozen=True)

    id: str
    display_name: str
    version: str
    description: str
    symptom_classes: tuple[str, ...]
    # What an operator observes on the device, in their words. The dispatch judgment
    # matches symptoms against this, never against script mechanics or preconditions.
    observed_symptoms: str
    detection_script: str
    remediation_script: str
    source_urls: tuple[str, ...]
    preconditions: tuple[FixPackPrecondition, ...] = REMEDIATION_PRECONDITIONS
    # App-scoped packs act on one Win32 app the operator names: its Intune mobileApp
    # id (``app_id``) is rendered into the scripts at APP_ID_TOKEN. Packs that act
    # on the device have neither.
    acts_on_app: bool = False
    app_id: str | None = None
    # Settings the operator chooses, rendered into the scripts at each one's token;
    # ``parameter_values`` holds the chosen ones once bound (else each default).
    parameters: tuple[FixPackParameter, ...] = ()
    parameter_values: dict[str, int] | None = None

    @field_validator("app_id")
    @classmethod
    def _script_safe(cls, value: str | None) -> str | None:
        if value is None or _SCRIPT_SAFE_APP_ID.fullmatch(value):
            return value
        raise ValueError(
            f"app id {value[:80]!r} may hold only hexadecimal digits and hyphens "
            "(an Intune app id is a GUID)"
        )

    def with_app_id(self, app_id: str) -> FixPack:
        """This pack bound to the operator's app: a pack revision with its own content hash.

        The app id is the Win32 app's Intune mobileApp ``id``, a GUID."""
        if not self.acts_on_app:
            raise ValueError(f"fix pack {self.id} does not act on an app")
        app_id = odata.guid(app_id, "app_id (the Win32 app's Intune id)")
        return self.model_copy(update={"app_id": self._script_safe(app_id)})

    def with_parameters(self, values: Mapping[str, Any] | None) -> FixPack:
        """This pack with the operator's settings: a pack revision with its own content hash.

        A setting left out takes its default; a name the pack doesn't declare is refused."""
        declared = {parameter.name: parameter for parameter in self.parameters}
        chosen = dict(values or {})
        unknown = sorted(set(chosen) - set(declared))
        if unknown:
            takes = ", ".join(declared) or "none"
            raise ValueError(
                f"fix pack {self.id} has no setting {', '.join(unknown)} (it takes: {takes})"
            )
        bound: dict[str, int] = {}
        for name, parameter in declared.items():
            value = chosen.get(name, parameter.default)
            # Only a whole number is rendered into PowerShell: never text, never a bool.
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{parameter.label} must be a whole number of {parameter.unit}")
            if value < parameter.minimum:
                raise ValueError(
                    f"{parameter.label} must be at least {parameter.minimum} {parameter.unit}"
                )
            bound[name] = value
        return self.model_copy(update={"parameter_values": bound or None})

    @property
    def settings(self) -> dict[str, int]:
        """The value each setting renders as: the operator's, else its default."""
        chosen = self.parameter_values or {}
        return {item.name: chosen.get(item.name, item.default) for item in self.parameters}

    def _render(self, script: str) -> str:
        if self.app_id is not None:
            script = script.replace(APP_ID_TOKEN, self.app_id)
        for parameter in self.parameters:
            script = script.replace(parameter.token, str(int(self.settings[parameter.name])))
        return script

    @property
    def detection_content(self) -> str:
        return self._render(self.detection_script)

    @property
    def remediation_content(self) -> str:
        return self._render(self.remediation_script)

    @property
    def content_hash(self) -> str:
        content = {
            "id": self.id,
            "version": self.version,
            "detection": self.detection_content,
            "remediation": self.remediation_content,
        }
        if self.app_id is not None:
            content["app_id"] = self.app_id
        if self.parameters:
            content["settings"] = self.settings
        encoded = json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    def graph_payload(self) -> dict[str, Any]:
        """Render the Learn-documented deviceHealthScript create representation."""

        description = self.description
        if self.app_id is not None:
            description = f"{description}\nApp: {self.app_id}"
        if self.parameters:
            chosen = ", ".join(f"{name}={value}" for name, value in self.settings.items())
            description = f"{description}\nSettings: {chosen}"
        return {
            "@odata.type": "#microsoft.graph.deviceHealthScript",
            "publisher": "msx-agent curated fixes",
            "version": self.version,
            "displayName": self.display_name,
            "description": f"{description}\n[{_CONTENT_MARKER}{self.content_hash}]",
            "detectionScriptContent": base64.b64encode(self.detection_content.encode()).decode(),
            "remediationScriptContent": base64.b64encode(
                self.remediation_content.encode()
            ).decode(),
            "runAsAccount": "system",
            "enforceSignatureCheck": False,
            "runAs32Bit": False,
            # No roleScopeTagIds: Intune assigns the creating admin's scope tags (Default
            # for an admin with none), and an admin scoped without Default can't name "0":
            # https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags
            "isGlobalScript": False,
            "deviceHealthScriptType": "deviceHealthScript",
            "detectionScriptParameters": [],
            "remediationScriptParameters": [],
        }


FIX_PACKS: dict[str, FixPack] = {
    "win32-grs-reset": FixPack(
        id="win32-grs-reset",
        display_name="MSX · Retry stuck Win32 app (GRS reset)",
        version="1.0.0",
        description=(
            "Clears the Intune Management Extension GRS cooldown only for the one Win32 "
            "app the operator names (its Intune app id) and restarts the extension so "
            "that app can retry."
        ),
        symptom_classes=("stuck-install", "grs-cooldown", "company-portal-retry"),
        observed_symptoms=(
            "A Win32 app install on a managed Windows device is stuck, failed, or pending "
            "in Company Portal or Intune, and retrying does nothing (Intune waits about "
            "24 hours before it retries a failed Win32 install)."
        ),
        detection_script=(
            f"$appId = '{APP_ID_TOKEN}'\n"
            "$grs = 'HKLM:\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps'\n"
            "$matches = Get-ChildItem $grs -Recurse -ErrorAction SilentlyContinue | "
            "Where-Object PSChildName -eq $appId\n"
            "if ($matches) { exit 1 }\n"
            "exit 0\n"
        ),
        remediation_script=(
            f"$appId = '{APP_ID_TOKEN}'\n"
            "$grs = 'HKLM:\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps'\n"
            "Get-ChildItem $grs -Recurse -ErrorAction SilentlyContinue | "
            "Where-Object PSChildName -eq $appId | "
            "Remove-Item -Recurse -Force -ErrorAction Stop\n"
            "Restart-Service IntuneManagementExtension -Force -ErrorAction Stop\n"
        ),
        source_urls=(
            "https://call4cloud.nl/retry-win32app-installation/",
            "https://deploymentresearch.com/force-application-reinstall-in-microsoft-intune-win32-apps/",
        ),
        acts_on_app=True,
    ),
    "disk-cleanup": FixPack(
        id="disk-cleanup",
        display_name="MSX · Reclaim Windows temporary storage",
        # 1.1.0: the free-space trigger and file age became operator settings.
        version="1.1.0",
        description=(
            "Detects less free space on the system drive than the operator's trigger and "
            "removes only files in the Windows temporary directory older than the operator's "
            "age."
        ),
        symptom_classes=("low-disk", "disk-cleanup", "storage-pressure"),
        observed_symptoms=(
            "A Windows device is low on disk space: the system drive is nearly full, "
            "storage warnings appear, or temporary files are consuming free space."
        ),
        detection_script=(
            "$minFreeGB = __MSX_MIN_FREE_GB__\n"
            "$free = (Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free\n"
            "if ($free -lt ($minFreeGB * 1GB)) { exit 1 }\n"
            "exit 0\n"
        ),
        remediation_script=(
            "$minAgeDays = __MSX_MIN_AGE_DAYS__\n"
            "$cutoff = (Get-Date).AddDays(-$minAgeDays)\n"
            "Get-ChildItem $env:windir\\Temp -Force -ErrorAction SilentlyContinue | "
            "Where-Object LastWriteTime -lt $cutoff | "
            "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue\n"
        ),
        source_urls=(
            "https://learn.microsoft.com/windows-server/administration/windows-commands/cleanmgr",
        ),
        # Microsoft documents neither value; the defaults are this pack's own starting
        # points, and the operator sees and sets both.
        parameters=(
            FixPackParameter(
                name="min_free_gb",
                label="Free-space trigger",
                unit="GB",
                description=(
                    "The detection reports an issue when the system drive has less free "
                    "space than this."
                ),
                default=5,
                default_source="this pack's default; Microsoft documents no threshold",
            ),
            FixPackParameter(
                name="min_age_days",
                label="Temporary file age",
                unit="days",
                description=(
                    "The remediation removes only files in the Windows temporary directory "
                    "last written longer ago than this."
                ),
                default=7,
                default_source="this pack's default; Microsoft documents no age",
            ),
        ),
    ),
}


def _pack(pack_id: str) -> FixPack:
    try:
        return FIX_PACKS[pack_id]
    except KeyError as exc:
        raise ValueError(f"unknown curated fix pack {pack_id!r}") from exc


def bind_pack(
    pack: FixPack, app_id: str | None, parameters: Mapping[str, Any] | None = None
) -> FixPack:
    """The pack bound to the operator's app and settings; an app-scoped pack needs one named."""
    if app_id is not None:
        pack = pack.with_app_id(app_id)
    elif pack.acts_on_app:
        raise ValueError(
            f"fix pack {pack.id} resets one Win32 app: name that app's Intune id (app_id)"
        )
    return pack.with_parameters(parameters) if pack.parameters or parameters else pack


def _app_output(pack: FixPack) -> dict[str, Any]:
    output: dict[str, Any] = {} if pack.app_id is None else {"app_id": pack.app_id}
    if pack.parameters:
        output["parameters"] = pack.settings
    return output


def _scripts_url() -> str:
    return f"{sources.GRAPH}/beta/deviceManagement/deviceHealthScripts"


class PreconditionResult(BaseModel):
    """How one remediation requirement stood for one device when msx checked it."""

    key: str
    satisfied: bool
    answered_by: Literal["tenant", "attestation"]
    detail: str


def check_preconditions(
    client: GraphPort,
    device_id: str,
    attested: dict[str, Any] | FixPackPreconditions | None,
) -> tuple[list[PreconditionResult], list[Receipt]]:
    """Each requirement in REMEDIATION_PRECONDITIONS for this device: read, or attested.

    Reads the managed device (its user and last check-in) and that user's licences;
    nothing else. The device's online state is never inferred from its last check-in."""

    attestations = FixPackPreconditions.model_validate(attested or {})
    device_url = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices/{odata.segment(device_id)}"
    device = client.get(
        device_url, purpose="read the device's user and last check-in for remediation requirements"
    )
    user_id = str(device.get("userId") or "") or None
    last_sync = device.get("lastSyncDateTime")
    receipts = [
        Receipt(
            claim=(
                f"Managed device {device_id} last completed an Intune sync at "
                f"{last_sync or 'no recorded time'}"
            ),
            call=ApiCall(method="GET", url=device_url),
            evidence={"userId": user_id, "lastSyncDateTime": last_sync},
            source=sources.MANAGED_DEVICE_RESOURCE,
        )
    ]
    if user_id is None:
        licence = PreconditionResult(
            key="windows_enterprise_or_education_e3",
            satisfied=attestations.windows_enterprise_or_education_e3,
            answered_by="attestation",
            detail=(
                "Intune associates no user with this device, so its licence is "
                + ("attested" if attestations.windows_enterprise_or_education_e3 else "unattested")
            ),
        )
    else:
        licence_url = f"{sources.GRAPH}/v1.0/users/{odata.segment(user_id)}/licenseDetails"
        licences = client.get(licence_url, purpose="read the device user's licences")["value"]
        carrying = sorted(
            {
                WINDOWS_REMEDIATION_SERVICE_PLANS[str(plan.get("servicePlanId", "")).lower()]
                for item in licences
                for plan in item.get("servicePlans", [])
                if str(plan.get("servicePlanId", "")).lower() in WINDOWS_REMEDIATION_SERVICE_PLANS
                # servicePlanInfo: Success is "fully provisioned"; Disabled, Error and
                # the Pending states are not (sources.LICENSE_DETAILS_LIST).
                and plan.get("provisioningStatus") == "Success"
            }
        )
        skus = sorted(str(item.get("skuPartNumber")) for item in licences)
        licence = PreconditionResult(
            key="windows_enterprise_or_education_e3",
            satisfied=bool(carrying),
            answered_by="tenant",
            detail=(
                f"user {user_id} holds {', '.join(carrying)}"
                if carrying
                else (
                    f"user {user_id} holds no provisioned Windows Enterprise/Education E3+ or "
                    f"VDA service plan (licences: {', '.join(skus) or 'none'})"
                )
            ),
        )
        receipts.append(
            Receipt(
                claim=f"Licences of user {user_id}, the device's user, read for Remediations",
                call=ApiCall(method="GET", url=licence_url),
                evidence={"skuPartNumbers": skus, "windows_service_plans": carrying},
                source=sources.LICENSE_DETAILS_LIST,
            )
        )
    results = [
        licence,
        PreconditionResult(
            key="intune_management_extension",
            satisfied=attestations.intune_management_extension,
            answered_by="attestation",
            detail="attested" if attestations.intune_management_extension else "unattested",
        ),
        PreconditionResult(
            key="device_online",
            satisfied=attestations.device_online,
            answered_by="attestation",
            detail=(
                f"last check-in {last_sync or 'not recorded'}; "
                + ("attested online" if attestations.device_online else "unattested")
            ),
        ),
    ]
    return results, receipts


def _unmet(results: list[PreconditionResult], *, attestations: bool = True) -> str | None:
    unmet = [
        result
        for result in results
        if not result.satisfied and (attestations or result.answered_by == "tenant")
    ]
    if not unmet:
        return None
    return "remediation requirements not met: " + "; ".join(
        f"{result.key} ({result.detail})" for result in unmet
    )


def _require_attestations(value: Any) -> None:
    """Every attestation, for a plan built before msx read requirements from the tenant."""
    observed = FixPackPreconditions.model_validate(value or {})
    missing = [name for name, present in observed.model_dump().items() if not present]
    if missing:
        raise RuntimeError("remediation preconditions not attested: " + ", ".join(missing))


def state_updated_at(item: dict[str, Any]) -> datetime:
    """When a deviceRunStates entry last changed (its lastStateUpdateDateTime), in UTC."""
    raw = item.get("lastStateUpdateDateTime")
    if not raw:
        return datetime.min.replace(tzinfo=UTC)
    parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


RunOutcome = Literal["passed", "failed", "not_reported"]


def run_outcome(item: dict[str, Any] | None) -> RunOutcome:
    """What one deviceRunStates entry says about a run, and nothing it doesn't.

    remediationState (sources.REMEDIATION_STATE_ENUM): success remediated the device;
    remediationFailed and scriptError are failures; skipped means the remediation
    didn't run. detectionState (sources.RUN_STATE_ENUM): success ran; fail ("failed to
    run"), scriptError and notApplicable mean the detection didn't; pending and unknown
    mean no result yet. So skipped passes only after a detection that ran and found
    nothing to fix; anything unreported is not a failure."""

    if item is None:
        return "not_reported"
    remediation = item.get("remediationState")
    detection = item.get("detectionState")
    if remediation in {"remediationFailed", "scriptError"}:
        return "failed"
    if remediation == "success":
        return "passed"
    if detection in {"fail", "scriptError", "notApplicable"}:
        return "failed"
    if remediation == "skipped" and detection == "success":
        return "passed"
    return "not_reported"


def _script_hash(script: dict[str, Any]) -> str | None:
    description = str(script.get("description", ""))
    marker = f"[{_CONTENT_MARKER}"
    if marker not in description:
        return None
    return description.split(marker, 1)[1].split("]", 1)[0]


class PublishFixPack(Verb):
    name = "publish_fix_pack"

    def run(
        self,
        client: GraphPort,
        *,
        mode: Mode = "dry_run",
        pack_id: str,
        preconditions: dict[str, Any] | FixPackPreconditions | None = None,
        app_id: str | None = None,
        parameters: dict[str, Any] | None = None,
        device_id: str | None = None,
        **params: Any,
    ) -> VerbResult:
        pack = bind_pack(_pack(pack_id), app_id, parameters)
        checked: list[PreconditionResult] = []
        precondition_receipts: list[Receipt] = []
        if device_id is not None:
            # Before the plan's first write: a refusal here sends nothing.
            checked, precondition_receipts = check_preconditions(client, device_id, preconditions)
            if mode == "dry_run" and (refusal := _unmet(checked, attestations=False)):
                raise ValueError(refusal)
            if mode == "execute" and (refusal := _unmet(checked)):
                raise RuntimeError(refusal)
        elif mode == "execute":
            _require_attestations(preconditions)
        requirements = {
            "preconditions": [result.model_dump(mode="json") for result in checked]
            if checked
            else FixPackPreconditions.model_validate(preconditions or {}).model_dump(mode="json")
        }
        url = _scripts_url()
        scripts = client.get(url, purpose="reuse curated fix pack by content hash")["value"]
        existing = next((item for item in scripts if _script_hash(item) == pack.content_hash), None)
        if existing is not None:
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"Reused published fix pack {pack.display_name}",
                receipts=precondition_receipts,
                output={
                    "script_policy_id": existing["id"],
                    "fix_pack_id": pack.id,
                    "content_hash": pack.content_hash,
                    **requirements,
                    **_app_output(pack),
                },
            )

        payload = pack.graph_payload()
        request = PlannedRequest(method="POST", url=url, payload=payload)
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"DRY-RUN: would publish curated fix pack {pack.display_name}",
                predicted_effect="One version-pinned Intune Remediations package becomes available",
                planned_writes=[request],
                receipts=precondition_receipts,
                output={
                    "fix_pack_id": pack.id,
                    "content_hash": pack.content_hash,
                    **requirements,
                    **_app_output(pack),
                },
            )

        created = client.post(url, payload, purpose="publish curated remediation fix pack")
        delete = PlannedRequest(method="DELETE", url=f"{url}/{created['id']}", payload=None)
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=f"Published curated fix pack {pack.display_name}",
            predicted_effect="The package can be dispatched through the on-demand action",
            planned_writes=[request],
            executed_writes=[request],
            receipts=[
                *precondition_receipts,
                Receipt(
                    claim=f"Intune created fix pack {created['id']} with reviewed content hash",
                    call=ApiCall(method="POST", url=url),
                    evidence={"id": created["id"], "content_hash": pack.content_hash},
                    source=sources.DEVICE_HEALTH_SCRIPT_CREATE,
                ),
            ],
            compensating_action=CompensatingAction(
                description=f"Delete published fix pack {created['id']}", requests=[delete]
            ),
            output={
                "script_policy_id": created["id"],
                "fix_pack_id": pack.id,
                "content_hash": pack.content_hash,
                **requirements,
                **_app_output(pack),
            },
        )


class RunFixPack(Verb):
    """Ask Intune to run a published pack on one device, and return once it accepts.

    Learn gives no completion time: the device runs the pack only once the push
    reaches it, and reports the result after it runs (sources.DEPLOY_REMEDIATIONS,
    "Client policy retrieval and client reporting"). Reading that result is
    verification (remediation_dispatch.verify), never part of this write."""

    name = "run_fix_pack"
    _locks_guard = threading.Lock()
    _device_locks: dict[str, threading.Lock] = {}

    @classmethod
    def _device_lock(cls, device_id: str) -> threading.Lock:
        # Learn: only one Run remediation action at a time per device; several sent
        # in a short period can overwrite each other (sources.DEPLOY_REMEDIATIONS).
        with cls._locks_guard:
            return cls._device_locks.setdefault(device_id, threading.Lock())

    def run(
        self,
        client: GraphPort,
        *,
        mode: Mode = "dry_run",
        device_id: str,
        script_policy_id: str,
        preconditions: dict[str, Any] | FixPackPreconditions | None = None,
        **params: Any,
    ) -> VerbResult:
        action_url = (
            f"{sources.GRAPH}/beta/deviceManagement/managedDevices/{odata.segment(device_id)}/"
            "initiateOnDemandProactiveRemediation"
        )
        payload = {"scriptPolicyId": script_policy_id}
        request = PlannedRequest(method="POST", url=action_url, payload=payload)
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"DRY-RUN: would run fix pack {script_policy_id} on {device_id}",
                predicted_effect=(
                    "Intune sends the run to the device; the Intune Management Extension "
                    "runs it once the device receives it and then reports its result"
                ),
                planned_writes=[request],
                output={"device_id": device_id, "script_policy_id": script_policy_id},
            )

        checked, receipts = check_preconditions(client, device_id, preconditions)
        if refusal := _unmet(checked):
            raise RuntimeError(refusal)
        with self._device_lock(device_id):
            dispatched_at = datetime.now(UTC)
            client.post(action_url, payload, purpose="run one on-demand remediation per device")
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=(
                f"Intune accepted fix pack {script_policy_id} for {device_id}; "
                "no result reported yet"
            ),
            predicted_effect=(
                "The device runs the pack once it receives the push and reports its result "
                "to deviceRunStates, which verification reads"
            ),
            planned_writes=[request],
            executed_writes=[request],
            receipts=[
                *receipts,
                Receipt(
                    claim=f"Intune accepted on-demand remediation for managed device {device_id}",
                    call=ApiCall(method="POST", url=action_url),
                    evidence={
                        "scriptPolicyId": script_policy_id,
                        "dispatched_at": dispatched_at.isoformat(),
                    },
                    source=sources.ON_DEMAND_PROACTIVE_REMEDIATION,
                ),
            ],
            output={
                "device_id": device_id,
                "script_policy_id": script_policy_id,
                "dispatched_at": dispatched_at.isoformat(),
                "preconditions": [result.model_dump(mode="json") for result in checked],
            },
        )


class SetAppAssignment(Verb):
    name = "set_app_assignment"

    def run(
        self,
        client: GraphPort,
        *,
        mode: Mode = "dry_run",
        app_id: str,
        target_group_id: str,
        install_intent: InstallIntent,
        device_ids: list[str],
        **params: Any,
    ) -> VerbResult:
        if install_intent not in {"required", "uninstall"}:
            raise ValueError("install_intent must be 'required' or 'uninstall'")
        device_ids = sorted(set(device_ids))
        if not device_ids:
            raise ValueError("app assignment activation requires at least one managed device")
        assignments_url = (
            f"{sources.GRAPH}/v1.0/deviceAppManagement/mobileApps/{odata.segment(app_id)}"
            "/assignments"
        )
        assign_url = (
            f"{sources.GRAPH}/v1.0/deviceAppManagement/mobileApps/{odata.segment(app_id)}/assign"
        )
        current = client.get(assignments_url, purpose="snapshot reversible app assignment")["value"]
        target = next(
            (item for item in current if item.get("target", {}).get("groupId") == target_group_id),
            None,
        )
        if target is None:
            target = {
                "@odata.type": "#microsoft.graph.mobileAppAssignment",
                "id": f"msx-{app_id}-{target_group_id}",
                "intent": install_intent,
                "target": {
                    "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                    "groupId": target_group_id,
                },
                "settings": None,
            }
            desired = [*current, target]
        else:
            desired = [
                {**item, "intent": install_intent} if item is target else item for item in current
            ]
        before_payload = {"mobileAppAssignments": current}
        desired_payload = {"mobileAppAssignments": desired}
        if target.get("intent") == install_intent and target in current:
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"App {app_id} assignment is already {install_intent} — no-op",
                output={
                    "app_id": app_id,
                    "target_group_id": target_group_id,
                    "install_intent": install_intent,
                },
            )

        assign_request = PlannedRequest(method="POST", url=assign_url, payload=desired_payload)
        sync_results = (
            [
                SyncDevice().run(
                    client,
                    mode="dry_run" if mode == "dry_run" else "execute",
                    device_id=device_id,
                    force_activation=True,
                )
                for device_id in device_ids
            ]
            if mode == "dry_run"
            else []
        )
        sync_requests = [write for result in sync_results for write in result.planned_writes]
        compensation_requests = [
            PlannedRequest(method="POST", url=assign_url, payload=before_payload),
            *[
                PlannedRequest(
                    method="POST",
                    url=(
                        f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices/"
                        f"{odata.segment(device_id)}/syncDevice"
                    ),
                    payload=None,
                )
                for device_id in device_ids
            ],
        ]
        compensation = CompensatingAction(
            description=f"Restore prior assignment intent for app {app_id} and resync devices",
            requests=compensation_requests,
        )
        if mode == "dry_run":
            return VerbResult(
                verb=self.name,
                mode=mode,
                changed=False,
                summary=f"DRY-RUN: would set app {app_id} assignment to {install_intent}",
                predicted_effect=(
                    "The assignment intent changes and devices immediately sync policy"
                ),
                planned_writes=[assign_request, *sync_requests],
                compensating_action=compensation,
                output={
                    "app_id": app_id,
                    "target_group_id": target_group_id,
                    "install_intent": install_intent,
                    "device_ids": device_ids,
                },
            )

        client.post(assign_url, desired_payload, purpose=f"set app assignment to {install_intent}")
        executed = [assign_request]
        receipts = [
            Receipt(
                claim=f"App {app_id} assignment intent changed to {install_intent}",
                call=ApiCall(method="POST", url=assign_url),
                evidence={"target_group_id": target_group_id, "intent": install_intent},
                source=sources.MOBILE_APP_ASSIGN,
            )
        ]
        for device_id in device_ids:
            synced = SyncDevice().run(
                client,
                mode="execute",
                device_id=device_id,
                force_activation=True,
            )
            executed.extend(synced.executed_writes)
            receipts.extend(synced.receipts)
        return VerbResult(
            verb=self.name,
            mode=mode,
            changed=True,
            summary=(
                f"Set app {app_id} assignment to {install_intent} and synced "
                f"{plural(len(device_ids), 'device')}"
            ),
            predicted_effect="The assignment takes effect at the managed devices' next check-in",
            planned_writes=[assign_request, *executed[1:]],
            executed_writes=executed,
            receipts=receipts,
            compensating_action=compensation,
            output={
                "app_id": app_id,
                "target_group_id": target_group_id,
                "install_intent": install_intent,
                "device_ids": device_ids,
            },
        )


REMEDIATION_VERBS: dict[str, Verb] = {
    verb.name: verb for verb in (PublishFixPack(), RunFixPack(), SetAppAssignment())
}

__all__ = [
    "FIX_PACKS",
    "REMEDIATION_PRECONDITIONS",
    "REMEDIATION_VERBS",
    "WINDOWS_REMEDIATION_SERVICE_PLANS",
    "FixPack",
    "FixPackParameter",
    "FixPackPrecondition",
    "FixPackPreconditions",
    "PreconditionResult",
    "PublishFixPack",
    "RunFixPack",
    "SetAppAssignment",
    "bind_pack",
    "check_preconditions",
    "run_outcome",
    "state_updated_at",
]
