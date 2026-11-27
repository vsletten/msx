"""Shared tenant state and domain stores over the selected persistence backend."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from msx_agent import persistence
from msx_agent.chassis.diagnosis import Diagnosis
from msx_agent.chassis.patch_exposure import ExposureTargetKind, PatchExposureRun
from msx_agent.fleet.snapshot import FleetSnapshot
from msx_agent.graph.port import GraphPort
from msx_agent.m365.context import acting_connection
from msx_agent.persistence import Backend
from msx_agent.plan.artifact import PlanArtifact
from msx_agent.plan.policy import ApprovalStore, ClassApproval, GrantScope
from msx_agent.state_paths import default_portal_data_dir, default_state_path, state_root

if TYPE_CHECKING:
    from msx_agent.m365.runtime import M365Runtime

__all__ = [
    "GRANT_NEEDS_TENANT_TIME",
    "TENANT_TIMEZONE_UNSET",
    "MicrosoftNotConnected",
    "TenantStore",
    "TenantUnavailable",
    "default_portal_data_dir",
    "default_state_path",
    "state_root",
]


class TenantUnavailable(RuntimeError):
    """This deployment has no Microsoft tenant (e.g. a laptop)."""

    def __init__(self) -> None:
        super().__init__("This deployment isn't connected to a Microsoft tenant.")


class MicrosoftNotConnected(RuntimeError):
    """A deployment connected to a tenant was asked for data without a Microsoft sign-in."""

    def __init__(self) -> None:
        super().__init__(
            "Sign in to Microsoft to use msx: this deployment works only on its Microsoft tenant."
        )


# Change windows and daily caps are tenant-local (plan.policy.GrantScope), and msx
# never assumes a tenant lives in UTC: until the zone is set, they are refused.
TENANT_TIMEZONE_UNSET = (
    "The tenant's time zone isn't set: set MSX_TENANT_TIMEZONE to the IANA zone its "
    "admins keep time in, such as Europe/London"
)
GRANT_NEEDS_TENANT_TIME = (
    f"{TENANT_TIMEZONE_UNSET}. A standing grant's change window and daily cap are read "
    "on the tenant's clock, so msx refuses them until then; grant without either, or "
    "set the zone first."
)


def reads_tenant_time(scope: GrantScope | None) -> bool:
    """A grant whose change window or daily cap is read on the tenant's clock."""
    return scope is not None and (
        scope.change_window is not None or scope.max_targets_per_day is not None
    )


def _iana_zone(name: str | None) -> str | None:
    if not name:
        return None
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None
    return name


class _TenantApprovals(ApprovalStore):
    """Standing grants that refuse tenant-local bounds while the tenant's zone is unknown."""

    def __init__(self, *args, tenant_timezone: str | None, **kwargs):
        super().__init__(*args, **kwargs)
        self.tenant_timezone = tenant_timezone

    def grant(self, class_key: str, by: str, **kwargs) -> ClassApproval:
        scope = kwargs.get("granted_scope")
        if isinstance(scope, dict):
            scope = GrantScope.model_validate(scope)
        if self.tenant_timezone is None and reads_tenant_time(scope):
            raise ValueError(GRANT_NEEDS_TENANT_TIME)
        return super().grant(class_key, by, **kwargs)


class TenantStore:
    def __init__(
        self,
        data_dir: Path | None = None,
        tenant_timezone: str | None = None,
        state_path: Path | None = None,
        backend: Backend | None = None,
        plans_dir: Path | None = None,
    ):
        self.data_dir = (
            Path(data_dir).expanduser() if data_dir is not None else default_portal_data_dir()
        )
        self.plans_dir = Path(plans_dir) if plans_dir is not None else self.data_dir / "plans"
        self.patch_exposure_dir = self.data_dir / "patch_exposure_runs"
        configured_state = os.environ.get("MSX_STATE")
        # Relative MSX_STATE values are ignored (see msx_agent.state_paths) so
        # they can neither write beside the CWD nor shadow an explicit store.
        configured_state_path = Path(configured_state).expanduser() if configured_state else None
        if state_path is not None:
            self.state_path = Path(state_path).expanduser()
        elif configured_state_path is not None and configured_state_path.is_absolute():
            self.state_path = configured_state_path
        elif data_dir is not None:
            # Explicit stores (tests, embedded callers) remain self-contained.
            self.state_path = self.data_dir / "tenant_state.json"
        else:
            self.state_path = default_state_path()
        self.approvals_path = self.data_dir / "class_approvals.json"
        self.schedules_path = self.data_dir / "schedules.json"
        self.execution_runs_path = self.data_dir / "execution-runs.json"
        self.execution_lock_path = self.data_dir / ".execution.lock"
        self.dispatch_lock_path = self.data_dir / ".tenant-dispatch.lock"
        # The tenant's IANA zone: an explicit value, else MSX_TENANT_TIMEZONE. No default.
        self._tenant_timezone = tenant_timezone
        self.latest_diagnosis_path = self.data_dir / "latest_access_diagnosis.json"
        self.backend = backend or persistence.select_backend(
            self.data_dir, self.state_path, plans_dir=self.plans_dir
        )
        # Installed by the portal when D7's deployment conditions hold.
        self.m365: M365Runtime | None = None

    def client(self, *, writes: bool = False) -> GraphPort:
        """The tenant this request or run acts on (D7): the only source of tenant data.

        Live Graph only when the portal installed an ``M365Runtime`` and the
        acting connection satisfies D7; ``writes`` is then the client's
        ``allow_writes`` (only the execution coordinator asks for it). Without a
        runtime (e.g. a laptop) there is no tenant:
        ``TenantUnavailable``. With one but no live connection:
        ``MicrosoftNotConnected``."""
        runtime = self.m365
        if runtime is None:
            raise TenantUnavailable()
        connection = acting_connection.get()
        if connection is not None and runtime.live(connection):
            return runtime.client(connection, allow_writes=writes)
        raise MicrosoftNotConnected()

    def tenant_live(self, connection) -> bool:
        """This deployment has a tenant and ``connection`` is live on it (D7)."""
        runtime = self.m365
        return runtime is not None and connection is not None and runtime.live(connection)

    @property
    def live_capable(self) -> bool:
        """This deployment is connected to a Microsoft tenant (D7's deployment half)."""
        return self.m365 is not None

    def acting_tenant(self) -> str | None:
        """The Entra tenant the current context acts on; None without a live connection."""
        runtime = self.m365
        connection = acting_connection.get()
        if runtime is not None and connection is not None and runtime.live(connection):
            return connection.tenant_id
        return None

    @property
    def tenant_timezone(self) -> str | None:
        """The tenant's IANA time zone, or None until it is set (and valid)."""
        if self._tenant_timezone is not None:
            return _iana_zone(self._tenant_timezone)
        return _iana_zone(os.environ.get("MSX_TENANT_TIMEZONE", "").strip())

    def grant_timezone(self, grant: ClassApproval | None) -> str:
        """The zone a standing grant's change window and daily cap are read in.

        Unset, a grant with either is refused (``ExecutionRefused``). A grant with
        neither reads no local time: its reservations carry UTC's date."""
        zone = self.tenant_timezone
        if zone is not None:
            return zone
        if grant is not None and reads_tenant_time(grant.granted_scope):
            from msx_agent.plan.execution import ExecutionRefused

            raise ExecutionRefused(GRANT_NEEDS_TENANT_TIME)
        return "UTC"

    def tenant_today(self):
        """Today's date on the tenant's clock; ValueError until its zone is set."""
        zone = self.tenant_timezone
        if zone is None:
            raise ValueError(TENANT_TIMEZONE_UNSET)
        return datetime.now(ZoneInfo(zone)).date()

    def approvals(self) -> ApprovalStore:
        return _TenantApprovals(
            self.approvals_path,
            self.execution_lock_path,
            repo=self.backend.grants,
            locks=self.backend.locks,
            tenant_timezone=self.tenant_timezone,
        )

    def schedules(self):
        from msx_agent.schedule.store import ScheduleStore

        return ScheduleStore(
            self.schedules_path,
            repo=self.backend.schedules,
            locks=self.backend.locks,
        )

    # Tests inject a fake transport here; production posts to the configured URLs.
    notify_transport = None

    def notifier(self, config=None):
        from msx_agent.monitor.notify import Notifier

        # No recipients until an operator sets them.
        return Notifier(
            self.data_dir,
            config=config,
            backend=self.backend,
            tenant_timezone=self.tenant_timezone,
            transport=self.notify_transport,
        )

    def execution(self):
        """Return the canonical plan execution coordinator for this tenant."""

        from msx_agent.plan.execution import PlanExecutionCoordinator

        return PlanExecutionCoordinator(self)

    # -- access diagnosis persistence ---------------------------------------

    def _latest_diagnosis_key(self) -> str:
        # One latest answer per tenant: another tenant's answer never replaces it.
        tenant = self.acting_tenant()
        return "latest" if tenant is None else f"latest-{tenant}"

    def save_diagnosis(self, diagnosis: Diagnosis) -> Path:
        """Persist the latest causal answer so both portals can resume after reload."""
        self.backend.docs.put(
            "diagnoses", self._latest_diagnosis_key(), diagnosis.model_dump(mode="json")
        )
        return self.latest_diagnosis_path

    def load_latest_diagnosis(self) -> Diagnosis | None:
        try:
            payload = self.backend.docs.get("diagnoses", self._latest_diagnosis_key())
            return Diagnosis.model_validate(payload) if payload is not None else None
        except (OSError, ValueError):
            # A killed writer must not make the whole portal unavailable.
            return None

    # -- plan persistence --------------------------------------------------

    def save(self, plan: PlanArtifact) -> Path:
        from msx_agent.plan.execution import run_id_for_plan
        from msx_agent.workflow import emit

        # Postgres put is a revision compare-and-set. A concurrent save after
        # the validation read is rejected by SQL; files retain their mutex.
        with self.backend.locks.read("execution"):
            payload = self.backend.plans.get(plan.plan_id)
            if payload is None and plan.tenant_id is None:
                # Bind a new plan to the tenant its dry run read. A plan saved
                # without one is refused at every decision ("built without a tenant").
                plan.tenant_id = self.acting_tenant()
            if payload is not None:
                current = PlanArtifact.model_validate(payload)
                terminal = {"rejected", "verified", "failed"}
                order = {
                    "proposed": 0,
                    "dry_run": 1,
                    "approved": 2,
                    "executed": 3,
                    "verified": 4,
                    "failed": 4,
                    "rejected": 4,
                }
                if (current.status.value in terminal and plan.status != current.status) or order[
                    current.status.value
                ] > order[plan.status.value]:
                    raise ValueError(
                        f"stale plan write would regress {current.status.value} "
                        f"to {plan.status.value}"
                    )
                if plan.revision != current.revision:
                    raise ValueError(
                        f"stale plan revision {plan.revision}; current revision is "
                        f"{current.revision}"
                    )
            plan.revision += 1
            self.backend.plans.put(plan.plan_id, plan.model_dump(mode="json"))
            related = [f"run:{run_id_for_plan(plan.plan_id)}"]
            if plan.approval_basis and plan.approval_basis.grant_id:
                related.append(f"grant:{plan.approval_basis.grant_id}")
            if payload is None:
                emit("plan.proposed", plan.plan_id, related=related)
            previous = len(payload.get("transitions", [])) if payload else 0
            for transition in plan.transitions[previous:]:
                status = transition.to_status.value
                if status != "proposed":  # the initial durable save emits this once above
                    emit(f"plan.{status}", plan.plan_id, related=related, failed=status == "failed")
            return Path(self.backend.plans.reference(plan.plan_id))

    def save_patch_exposure_run(self, run: PatchExposureRun) -> Path:
        self.backend.docs.put(
            "patch_exposure", run.run_id, run.model_dump(mode="json"), create=True
        )
        return Path(self.backend.docs.reference("patch_exposure", run.run_id))

    def load(self, plan_id: str) -> PlanArtifact:
        with self.backend.locks.read("execution"):
            payload = self.backend.plans.get(plan_id)
            if payload is None:
                raise KeyError(plan_id)
            return PlanArtifact.model_validate(payload)

    def list_plans(self) -> list[PlanArtifact]:
        plans: list[PlanArtifact] = []
        for payload in self.backend.plans.list():
            try:
                plans.append(PlanArtifact.model_validate(payload))
            except Exception:  # a half-written or foreign file shouldn't break the list
                continue
        return sorted(plans, key=lambda p: p.created_at, reverse=True)

    def load_patch_exposure_run(self, run_id: str) -> PatchExposureRun:
        payload = self.backend.docs.get("patch_exposure", run_id)
        if payload is None:
            raise KeyError(run_id)
        return PatchExposureRun.model_validate(payload)

    def list_patch_exposure_runs(self) -> list[PatchExposureRun]:
        runs: list[PatchExposureRun] = []
        for payload in self.backend.docs.list("patch_exposure"):
            try:
                runs.append(PatchExposureRun.model_validate(payload))
            except Exception:
                continue
        return sorted(runs, key=lambda run: run.observed_at, reverse=True)

    def latest_patch_exposure_run(
        self, target: str | None = None, kind: ExposureTargetKind | None = None
    ) -> PatchExposureRun | None:
        if kind is ExposureTargetKind.AUTO:
            kind = None
        for run in self.list_patch_exposure_runs():
            if target is not None and run.target_id != target:
                continue
            if kind is not None and run.target_kind != kind:
                continue
            return run
        return None

    # -- fleet snapshot (the reconciliation baseline) ----------------------

    @property
    def fleet_snapshot_path(self) -> Path:
        return self.data_dir / "fleet_snapshot.json"

    def save_fleet_snapshot(self, snap: FleetSnapshot) -> datetime:
        saved_at = datetime.now(tz=UTC)
        payload = {"saved_at": saved_at.isoformat(), "snapshot": snap.model_dump(mode="json")}
        self.backend.docs.put("fleet", "latest", payload)
        return saved_at

    def load_fleet_snapshot(self) -> tuple[FleetSnapshot, datetime] | None:
        payload = self.backend.docs.get("fleet", "latest")
        if payload is None:
            return None
        return (
            FleetSnapshot.model_validate(payload["snapshot"]),
            datetime.fromisoformat(payload["saved_at"]),
        )
