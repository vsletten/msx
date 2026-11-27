"""FastAPI portal — the product surface.

A thin HTTP adapter over the agent: every endpoint takes the tenant client and calls
the same domain functions the MCP tools call, then serializes the pydantic result. The safety
contract lives in the domain layer (the artifact's guarded lifecycle), so the web
tier cannot weaken it — an illegal transition surfaces as 409, not a bypass.
"""

from __future__ import annotations

import html
import json
import logging
import math
import os
import re
from collections import OrderedDict
from collections.abc import Callable
from contextlib import asynccontextmanager, nullcontext
from datetime import UTC, date, datetime
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Annotated, Any, Literal, cast

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from mcp.server.auth.provider import TokenVerifier
from psycopg import Error as DatabaseError
from psycopg.errors import LockNotAvailable
from psycopg_pool import PoolTimeout
from pydantic import AfterValidator, BaseModel, Field, StrictInt, ValidationError
from starlette.concurrency import run_in_threadpool

from msx_agent import __version__, last_runs, sources
from msx_agent.catalog import CATALOG, Scenario
from msx_agent.chassis.cve_fix import cve_fix
from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.chassis.leaver import assure_leaver, list_leavers, notifications_for
from msx_agent.chassis.patch_exposure import (
    ExposureTargetKind,
    list_recommendations,
)
from msx_agent.chassis.patch_exposure import (
    run as patch_exposure_run,
)
from msx_agent.chassis.provisioning import diagnose_provisioning_failure, list_autopilot_events
from msx_agent.chassis.receipts import ApiCall
from msx_agent.chassis.subjects import (
    ExposedCve,
    kept_exposed_cves,
    read_exposed_cves,
    search_users,
)
from msx_agent.fleet import inventory, inventory_out, signin_history
from msx_agent.fleet.inventory_read import KeptInventory
from msx_agent.fleet.posture import KeptDay, NotificationMode, PostureBrief, build_posture_brief
from msx_agent.fleet.snapshot import ChangeBrief, FleetSnapshot, diff_briefs, snapshot
from msx_agent.gates.compiler import (
    create_review_bundle,
    discard_draft,
    sign_draft,
)
from msx_agent.gates.models import PolicyThresholds
from msx_agent.gates.presentation import (
    policy_decision_line,
    policy_gate_lines,
    thresholds_basis,
)
from msx_agent.gates.replay import replay as replay_gates
from msx_agent.gates.storage import (
    EffectivePolicy,
    PolicyLoadError,
    load_effective_policy,
    policy_scenarios,
)
from msx_agent.graph import odata
from msx_agent.graph.live import (
    EDGE_DEADLINE_WHY,
    EDGE_REQUEST_TIMEOUT_S,
    GraphDeadlineExceeded,
    GraphRequestError,
    deadline,
)
from msx_agent.graph.port import GraphRouteError
from msx_agent.hosting import SHUTDOWN_S
from msx_agent.jobs import Job, JobKind, JobRefused, failure, load_job, shared_job, start_job
from msx_agent.judgment.backends import (
    JudgmentError,
    LLMBackend,
    anthropic_model,
    backend_from_name,
    compiler_backend_from_name,
    ollama_model,
)
from msx_agent.judgment.typesafe import TypeSafeClientProtocol, typesafe_model
from msx_agent.last_runs import LastRunKey
from msx_agent.m365.context import acting_connection
from msx_agent.m365.mode import BLOCKER_TEXT, readiness
from msx_agent.m365.runtime import (
    FLOW_COOKIE,
    FLOW_MAX_AGE_S,
    PAUSE_COOKIE,
    PAUSE_S,
    Connected,
    SignInError,
    install_m365,
)
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired, TokenUnavailable
from msx_agent.mcp.server import create_mcp_server
from msx_agent.monitor.notify import NO_DELIVERING_CHANNEL, NotificationSettings
from msx_agent.monitor.rca import diagnose_update_failure
from msx_agent.monitor.rollout import DeviceRow
from msx_agent.persistence.pg import MaskedDocument
from msx_agent.plan.artifact import (
    ApprovalBasis,
    IllegalTransition,
    MicrosoftIdentity,
    PlanArtifact,
)
from msx_agent.plan.execution import ExecutionRefused, ExecutionStatus
from msx_agent.plan.policy import (
    AutonomyLevel,
    GrantScope,
    NotifyWindow,
    TrustPolicy,
    class_key,
    grant_refusal,
    plan_target_count,
)
from msx_agent.playbooks import (
    compliance_rescue,
    remediation_dispatch,
    vra_expedite,
)
from msx_agent.portal.auth import (
    TENANT_WIDE_REFUSAL,
    Actor,
    Role,
    _actor,
    current_actor,
    hosted,
    own_origin,
    portal_origin,
    required_role,
    resolve_actor,
    sign_out_url,
    tenant_refusal_first,
)
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import (
    ScheduleCreate,
    ScheduleRunStatus,
    ScheduleService,
    ScheduleStore,
    ScheduleTimer,
)
from msx_agent.schedule.model import Schedule
from msx_agent.schedule.runner import HEARTBEAT_SECONDS
from msx_agent.store import GRANT_NEEDS_TENANT_TIME, MicrosoftNotConnected, TenantUnavailable
from msx_agent.verbs.remediation import FIX_PACKS, FixPackPreconditions
from msx_agent.verbs.vra import FORCED_REBOOT_DAYS
from msx_agent.watchdog.expiry import DEFAULT_WINDOW, NotifyMode, run_watchdog

_REACT_WEB_DIR = Path(__file__).resolve().parent / "web_dist"
# The streamable-HTTP MCP and its RFC 9728 metadata, as the MCP SDK serves them.
MCP_BEARER_PATHS = frozenset({"/mcp", "/.well-known/oauth-protected-resource/mcp"})
_PERSON_ACTIVITY_INTERVAL = 300.0
_PERSON_ACTIVITY_CACHE_SIZE = 1024
# A user search term gets the bound graph.odata puts on a UPN (_UPN_MAX): lenient, it
# only stops absurd input.
_SEARCH_MAX = 256


def _validate_ui_mode() -> None:
    mode = os.environ.get("MSX_UI", "react").strip().lower()
    if mode != "react":
        raise RuntimeError(f"Invalid MSX_UI={mode!r}; React is the only supported portal UI")


def _validated_react_index(web_dir: Path) -> str:
    index_path = web_dir / "index.html"
    assets_dir = web_dir / "assets"
    fonts_dir = web_dir / "fonts"
    if not index_path.is_file() or not assets_dir.is_dir() or not fonts_dir.is_dir():
        raise RuntimeError(
            f"React portal requires a complete packaged build at {web_dir}; run `make ui-build`"
        )

    index_html = index_path.read_text(encoding="utf-8")
    asset_refs = set(re.findall(r'["\'](/assets/[^"\']+)["\']', index_html))
    script_refs = {ref for ref in asset_refs if ref.endswith(".js")}
    style_refs = {ref for ref in asset_refs if ref.endswith(".css")}
    hashed_name = re.compile(r"-[A-Za-z0-9_-]{8,}\.(?:js|css)$")
    if (
        '<div id="root"></div>' not in index_html
        or not script_refs
        or not style_refs
        or any(not hashed_name.search(ref) for ref in script_refs | style_refs)
    ):
        raise RuntimeError(
            f"React build index at {index_path} must bind the root plus hashed JS and CSS assets"
        )
    missing = [ref for ref in sorted(asset_refs) if not (web_dir / ref.removeprefix("/")).is_file()]
    if missing:
        raise RuntimeError(f"React build index references missing assets: {', '.join(missing)}")

    css = "\n".join(
        (web_dir / ref.removeprefix("/")).read_text(encoding="utf-8") for ref in style_refs
    )
    font_refs = set(re.findall(r"url\([\"']?(/fonts/[^)\"']+)", css))
    if len({ref for ref in font_refs if ref.endswith(".woff2")}) < 2:
        raise RuntimeError("React build CSS must bind both packaged WOFF2 font families")
    missing_fonts = [
        ref for ref in sorted(font_refs) if not (web_dir / ref.removeprefix("/")).is_file()
    ]
    if missing_fonts:
        raise RuntimeError(f"React build CSS references missing fonts: {', '.join(missing_fonts)}")
    return index_html


# A request's UPN reaches tenant URLs, so it is checked before any Graph call (422).
Upn = Annotated[str, AfterValidator(odata.upn)]


class DiagnoseRequest(BaseModel):
    upn: Upn


class ProvisioningDiagnoseRequest(BaseModel):
    device: str


class PatchExposureRunRequest(BaseModel):
    target: str
    kind: ExposureTargetKind = ExposureTargetKind.AUTO
    notify: NotificationMode = NotificationMode.DIGEST


class LeaverRunRequest(BaseModel):
    upn: Upn
    notify: NotificationMode = NotificationMode.DIGEST


class FleetRunRequest(BaseModel):
    notify: NotificationMode = NotificationMode.DIGEST


class SigninHistoryRequest(BaseModel):
    # True: read the sign-in log nightly as the person asking; False: stop.
    keep: bool


class InventoryRequest(BaseModel):
    # True: sync the tenant's inventory as the person asking; False: stop, letting go of it.
    keep: bool


class WatchdogRunRequest(BaseModel):
    # None: the watchdog's own default (watchdog.expiry.DEFAULT_WINDOW).
    within_days: int | None = None
    as_of: str | None = None
    notify: NotifyMode = NotifyMode.DIGEST


class PlanRequest(BaseModel):
    cve_id: str
    # None: the release that fixes the CVE (GET /api/vuln-remediation/options names it).
    release: str | None = None
    # The operator's choice within Intune's range; an expedite refuses to plan without it.
    days_until_forced_reboot: StrictInt | None = None
    judgment: str = "rules"


class ComplianceRescuePlanRequest(BaseModel):
    upn: Upn
    # A patch-age rescue's expedite: the operator's days before a forced restart
    # (verbs.vra.forced_reboot_days holds them to Intune's range).
    days_until_forced_reboot: StrictInt | None = None


def _known_fix_pack(pack_id: str | None) -> str | None:
    if pack_id is not None and pack_id not in FIX_PACKS:
        raise ValueError(f"unknown fix pack {pack_id!r}; choose one of: {', '.join(FIX_PACKS)}")
    return pack_id


class RemediationDispatchPlanRequest(BaseModel):
    # The plan record and the judgment backend take any length (Jev falls back to rules).
    symptom: str = Field(min_length=1)
    # Opaque tenant ids, checked by looking them up in the tenant, not by shape: Graph
    # says not to rely on an id being a GUID
    # (https://learn.microsoft.com/graph/api/resources/directoryobject?view=graph-rest-1.0).
    device_id: str = Field(min_length=1)
    # The operator's pack (pack_id) is used as named; without one, typesafe asks Jev to
    # map the symptom and rules refuses: msx never picks a pack from symptom words.
    judgment: Literal["rules", "typesafe"] = "rules"
    # One of the server's own curated packs, checked against that list, not a length.
    pack_id: Annotated[str | None, AfterValidator(_known_fix_pack)] = None
    preconditions: FixPackPreconditions = Field(default_factory=FixPackPreconditions)
    # The operator's settings per fix pack id; the verb checks each value.
    pack_parameters: dict[str, dict[str, Any]] | None = None
    # The Win32 app (Intune mobileApp id) and Entra group the operator chose; the group
    # is used only when the operator turns the escalation on. Opaque ids, like device_id.
    app_id: str | None = None
    escalate_to_required: bool = False
    target_group_id: str | None = None


class ScheduleCreateRequest(BaseModel):
    scenario_id: str = "remediation-dispatch"
    params: dict[str, Any]
    cadence: str
    # The IANA zone the cadence is read in; the UI sends the operator's own.
    timezone: str
    binding: str | None = None
    notify: Literal["per_event", "digest"] = "digest"
    enabled: bool = True
    run_now: bool = False


class SchedulePauseRequest(BaseModel):
    enabled: bool = False


class ScheduleCancelRequest(BaseModel):
    pass


# When the dispatch lock (or a pooled connection) frees isn't knowable here: a plan
# holds dispatch across as many Microsoft calls as it has steps. The holder's
# remaining time is: a request holding it is done within the edge's 60 s, and each
# call of a plan that outlives its request within graph.live's per-call bound, the
# same 60 s (hosting.EDGE_REQUEST_TIMEOUT_S, deadline.default_deadline). A retry after
# that finds a holding request gone; a long plan may answer busy again, saying the same.
BUSY_RETRY_AFTER = str(math.ceil(EDGE_REQUEST_TIMEOUT_S))


class ApproveRequest(BaseModel):
    autonomy: AutonomyLevel = AutonomyLevel.APPROVE_EACH
    granted_scope: GrantScope | None = None
    # A standing grant's expiry and cancel window are the grantor's to choose. The
    # cancel window's bounds are NotifyWindow's; the portal shows its refusal.
    expires_at: datetime | None = None
    notify_window_minutes: int | None = None
    # Set when the approval comes through a relayed approval link (lifecycle.approval_link).
    approval_link_expires_at: datetime | None = None


class RejectRequest(BaseModel):
    # Kept on the plan record, which takes any length.
    reason: str = Field(min_length=1)


class GatesCompileRequest(BaseModel):
    # The compiler backend answers for its own input limit.
    prose: str = Field(min_length=1)
    # The caller chooses: the Gates page offers only compilers /api/status reports.
    backend: Literal["ollama", "anthropic"]


# create_review_bundle names a draft "<scenario id>-<sha256 policy hash>".
_DRAFT_ID = r"^[a-z0-9-]+-[0-9a-f]{64}$"


class GatesSignRequest(BaseModel):
    draft_id: str = Field(pattern=_DRAFT_ID)
    # Set by the reviewer against the draft's replay; required when it has judgment gates.
    thresholds: PolicyThresholds | None = None


class GatesDiscardRequest(BaseModel):
    draft_id: str = Field(pattern=_DRAFT_ID)


def _plan_gate_summary(plan: PlanArtifact) -> dict[str, Any]:
    if plan.gate_results is None:
        return {
            "disposition": None,
            "composition_score": None,
            "confidence": plan.confidence,
            "fired_hard_gates": [],
            "fired_judgment_gates": [],
            "fired_gates": [],
        }
    raw = (
        plan.gate_results.model_dump(mode="json")
        if isinstance(plan.gate_results, BaseModel)
        else plan.gate_results
    )
    fired = list(raw.get("fired_gate_ids", []))
    fired_set = set(fired)
    hard = [
        result["gate_id"] for result in raw.get("hard_gate_results", []) if result.get("matched")
    ]
    judgment = [
        result["gate_id"]
        for result in raw.get("judgment_results", [])
        if result.get("gate_id") in fired_set
    ]
    return {
        "disposition": raw.get("disposition"),
        "composition_score": raw.get("composition_score"),
        "confidence": raw.get("confidence", plan.confidence),
        "fired_hard_gates": hard,
        "fired_judgment_gates": judgment,
        "fired_gates": fired,
    }


def _plan_summary(plan: PlanArtifact) -> dict[str, Any]:
    return {
        "plan_id": plan.plan_id,
        "scenario_id": plan.scenario_id,
        "trigger": plan.trigger,
        "decision": plan.decision,
        "status": plan.status.value,
        "judgment_source": plan.judgment_source,
        "confidence": plan.confidence,
        "signals": plan.signals,
        "policy_hash": plan.policy_hash,
        "gate_summary": _plan_gate_summary(plan),
        "approved_by": plan.approved_by,
        "created_at": plan.created_at.isoformat(),
        "n_steps": len(plan.steps),
    }


def _dump(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json")


def _patch_exposure_payload(run: Any) -> dict[str, Any]:
    payload = _dump(run)
    payload["notifications_recorded"] = len(payload.get("notifications", []))
    return payload


def _schedule_summary(schedule: Schedule, schedule_store: ScheduleStore) -> dict[str, Any]:
    payload = _dump(schedule)
    payload["run_count"] = len(schedule_store.list_runs(schedule.id))
    return payload


_log = logging.getLogger(__name__)

_SIGN_IN_FAILED = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Microsoft sign-in</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family: system-ui, sans-serif; max-width: 36rem; margin: 4rem auto;
padding: 0 1rem; line-height: 1.5">
<h1>Microsoft sign-in didn't finish</h1>
<p>msx shows the tenant only once you're signed in to Microsoft.
Microsoft answered <code>{code}</code>.</p>
<p><a href="/auth/m365/start?interactive=true">Sign in to Microsoft</a>
&middot; <a href="/">Back to msx</a></p>
</body></html>
"""


def _sign_in_failed_page(code: str) -> str:
    return _SIGN_IN_FAILED.format(code=html.escape(code))


def create_app(
    store: PortalStore | None = None,
    *,
    mcp_token_verifier: TokenVerifier | None = None,
    mcp_mode: str | None = None,
) -> FastAPI:
    store = store or PortalStore()
    # D7, deployment half: production edge sign-in plus valid Entra settings.
    # A store that arrives with a runtime (tests) keeps it.
    ready = readiness()
    install_m365(store, ready)
    _log.info(
        "graph mode: %s",
        "live-capable" if store.m365 is not None else "unavailable",
        extra={"m365_blockers": [b.value for b in ready.blockers]},
    )
    execution = store.execution()
    mcp_server = create_mcp_server(
        store,
        token_verifier=mcp_token_verifier,
        mode=mcp_mode,
    )
    schedule_service = ScheduleService(store)
    schedule_store = schedule_service.store
    schedule_timer = ScheduleTimer(schedule_service)
    # App-local, bounded cache: polling and assets must not refresh last_seen
    # on every request. Only successful writes start the five-minute window.
    remembered_people: OrderedDict[str, float] = OrderedDict()
    person_activity_locks: dict[str, Lock] = {}
    person_activity_users: dict[str, int] = {}
    person_activity_state_lock = Lock()

    def remember_person(actor: Actor) -> None:
        person = str(actor.id)

        def recently_seen() -> bool:
            with person_activity_state_lock:
                seen = remembered_people.get(person)
                return seen is not None and monotonic() - seen < _PERSON_ACTIVITY_INTERVAL

        if recently_seen():
            return
        # Coalesce only this person's misses. A database stall for one identity
        # must not serialize unrelated people or consume their retry budget.
        with person_activity_state_lock:
            person_lock = person_activity_locks.setdefault(person, Lock())
            person_activity_users[person] = person_activity_users.get(person, 0) + 1
        try:
            # Run in the threadpool so same-person waiters do not block event loops.
            with person_lock:
                if recently_seen():
                    return
                store.backend.remember_person(person, actor.email, actor.name)
                with person_activity_state_lock:
                    remembered_people[person] = monotonic()
                    remembered_people.move_to_end(person)
                    if len(remembered_people) > _PERSON_ACTIVITY_CACHE_SIZE:
                        evicted, _ = remembered_people.popitem(last=False)
                        if person_activity_users.get(evicted, 0) == 0:
                            person_activity_locks.pop(evicted, None)
                            person_activity_users.pop(evicted, None)
        finally:
            with person_activity_state_lock:
                remaining = person_activity_users[person] - 1
                if remaining:
                    person_activity_users[person] = remaining
                else:
                    person_activity_users.pop(person, None)
                    if person not in remembered_people:
                        person_activity_locks.pop(person, None)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # Mounted Starlette sub-app lifespans are not run by the parent. Own the
        # FastMCP session manager here so `uv run msx serve` starts both surfaces.
        if not store.backend.uses_postgres:
            from msx_agent.workflow import workflow_events

            with workflow_events():
                execution.recover()
            schedule_timer.start()
        try:
            async with mcp_server.session_manager.run():
                yield
        finally:
            # A run-now under way pauses before its next write and gets the pod's
            # in-flight budget to finish; past it, its lease hands it to the worker.
            await run_in_threadpool(schedule_timer.close, SHUTDOWN_S)

    app = FastAPI(title="msx-agent portal", version=__version__, lifespan=lifespan)

    @app.exception_handler(MaskedDocument)
    async def masked_document(_request: Request, exc: MaskedDocument):
        return JSONResponse({"detail": str(exc)}, status_code=410)

    def busy_response():
        return JSONResponse(
            {"detail": "Another operation is using the database; retry shortly."},
            status_code=503,
            headers={"Retry-After": BUSY_RETRY_AFTER},
        )

    @app.exception_handler(LockNotAvailable)
    @app.exception_handler(PoolTimeout)
    async def database_busy(_request: Request, _exc):
        return busy_response()

    @app.exception_handler(AuthorizationExpired)
    async def microsoft_sign_in_lapsed(_request: Request, _exc: AuthorizationExpired):
        # The token provider has marked the roles unconfirmed, so a reload prompts.
        return JSONResponse(
            {"detail": "Your Microsoft sign-in has lapsed. Reload the app to sign in again."},
            status_code=409,
        )

    def entra_unavailable_response():
        # No Retry-After: Entra gives no figure for when it answers again.
        return JSONResponse(
            {"detail": "Microsoft sign-in didn't answer; retry shortly."},
            status_code=503,
        )

    @app.exception_handler(TokenUnavailable)
    async def microsoft_unavailable(_request: Request, _exc: TokenUnavailable):
        return entra_unavailable_response()

    def api_not_granted_response(exc: ApiNotGranted):
        # Not a lapsed sign-in and not worth a retry: the connection and its roles
        # are kept, and only a tenant admin can fix it.
        return JSONResponse({"detail": f"{exc}."}, status_code=409)

    @app.exception_handler(ApiNotGranted)
    async def microsoft_api_not_granted(_request: Request, exc: ApiNotGranted):
        return api_not_granted_response(exc)

    @app.exception_handler(MicrosoftNotConnected)
    async def microsoft_not_connected(_request: Request, exc: MicrosoftNotConnected):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(TenantUnavailable)
    async def tenant_unavailable(_request: Request, exc: TenantUnavailable):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(inventory_out.Refused)
    async def inventory_refused(_request: Request, exc: inventory_out.Refused):
        return JSONResponse({"detail": f"{exc}."}, status_code=400)

    @app.exception_handler(inventory_out.NotKept)
    @app.exception_handler(inventory_out.ReadAgain)
    async def inventory_unanswerable(_request: Request, exc: Exception):
        # INV-12: never an empty list an agent would read as "no devices".
        return JSONResponse({"detail": f"{exc}."}, status_code=409)

    @app.exception_handler(GraphRouteError)
    async def tenant_resource_missing(_request: Request, exc: GraphRouteError):
        # A subject that isn't in the acting tenant (a mistyped UPN, a deleted
        # device) is the operator's to correct, not a server fault.
        message = exc.args[0] if exc.args else "not found"
        return JSONResponse({"detail": f"Not in this tenant: {message}."}, status_code=404)

    @app.exception_handler(httpx.TransportError)
    async def tenant_unanswered(_request: Request, exc: httpx.TransportError):
        # A read that got no answer in time (or no connection): say so, never a bare 500.
        # Method and path only: the query carries user names.
        try:
            call = f"{exc.request.method} {exc.request.url.path}: "
        except RuntimeError:  # no request attached
            call = ""
        return JSONResponse(
            {"detail": f"Microsoft didn't answer in time ({call}{type(exc).__name__}). Try again."},
            status_code=504,
        )

    @app.exception_handler(GraphDeadlineExceeded)
    async def tenant_past_deadline(_request: Request, exc: GraphDeadlineExceeded):
        # Not a refusal: Microsoft's answer (or its Retry-After) would arrive after
        # this request's deadline. The message names the wait and the deadline.
        return JSONResponse({"detail": f"{exc}. Try again."}, status_code=504)

    @app.exception_handler(GraphRequestError)
    async def tenant_request_failed(_request: Request, exc: GraphRequestError):
        # Method, redacted path, status and Graph's error code only: never a body.
        return JSONResponse({"detail": f"Microsoft refused the request: {exc}."}, status_code=502)

    app.state.mcp_server = mcp_server
    app.state.schedule_service = schedule_service
    app.state.schedule_timer = schedule_timer

    def _judgment(name: str) -> Any:
        return None if name == "rules" else backend_from_name(name)

    @app.middleware("http")
    async def within_the_edge_timeout(request: Request, call_next) -> Response:
        # Every Microsoft call, database wait and notification send this request
        # makes ends before the sign-in proxy stops waiting for the answer
        # (hosting.EDGE_REQUEST_TIMEOUT_S); a busy lock answers 503 within it.
        with deadline(EDGE_REQUEST_TIMEOUT_S, EDGE_DEADLINE_WHY):
            return await identity_and_origin(request, call_next)

    async def identity_and_origin(request: Request, call_next) -> Response:
        path = request.url.path
        if path == "/api/health":
            return await call_next(request)
        # The MCP and its protected-resource metadata authenticate by Entra bearer token
        # (mcp/entra.py), never by the proxy: the proxy passes these paths without its
        # sign-in, so any identity header on them is not trusted.
        bearer = path in MCP_BEARER_PATHS
        actor = None if bearer else resolve_actor(request)
        if actor is None and not bearer and (hosted() or path.startswith("/api/")):
            return JSONResponse({"detail": "Sign in first."}, status_code=401)
        runtime = store.m365
        connection = None
        unconfirmed = False
        if runtime is not None and actor is not None:
            # Live authority comes only from the Entra roles claim (D2/§6).
            # Store reads: off the event loop, and a busy database is a 503 here
            # too (middleware errors bypass the app's exception handlers).
            try:
                stored = await run_in_threadpool(runtime.connection_for, actor)
                reading = request.method in {"GET", "HEAD", "OPTIONS"}
                if (
                    path.startswith("/api/")
                    and runtime.live(stored)
                    and (
                        (not reading and own_origin(request))
                        or (reading and required_role(path, request.method) > Role.viewer)
                    )
                ):
                    # A change, or a read beyond a viewer's (the inventory, INV-12), rests
                    # on a roles claim at most an hour old: past that, Entra re-issues
                    # it, or the request is refused.
                    checked = await run_in_threadpool(runtime.verified, stored)
                    unconfirmed = checked is None
                    stored = checked or stored
            except (LockNotAvailable, PoolTimeout):
                return busy_response()
            except TokenUnavailable:
                return entra_unavailable_response()
            except ApiNotGranted as exc:
                return api_not_granted_response(exc)
            if unconfirmed:
                role = Role.viewer
            else:
                role = runtime.role(stored)  # live authority: only the Entra roles claim
            actor = actor.model_copy(update={"role": role})
            if runtime.live(stored) and path.startswith("/api/"):
                # Only the portal API acts as the person: the MCP has no Microsoft
                # sign-in until its Entra on-behalf-of seam lands.
                connection = stored
            if (
                request.method == "GET"
                and path == "/"
                and "text/html" in request.headers.get("accept", "")
                and PAUSE_COOKIE not in request.cookies
                and runtime.needs_sign_in(stored)
            ):
                # First visit, or roles older than an hour: sign in to Microsoft,
                # silently when Entra still has a session.
                return RedirectResponse("/auth/m365/start?next=/", status_code=303)
        if path.startswith("/api/"):
            if (
                actor is not None
                and not unconfirmed
                and tenant_refusal_first(path, request.method, store.tenant_live(connection))
            ):
                # No tenant, or no live connection to it: the tenant refusal (409) comes
                # before any role check, on a laptop too.
                refusal = TenantUnavailable() if runtime is None else MicrosoftNotConnected()
                return JSONResponse({"detail": str(refusal)}, status_code=409)
            if actor is None or actor.role < required_role(path, request.method):
                if unconfirmed:
                    detail = (
                        "Microsoft didn't confirm your app role. Reload the app to sign in to "
                        "Microsoft again."
                    )
                else:
                    detail = "Your role cannot perform this action."
                return JSONResponse({"detail": detail}, status_code=403)
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                if not own_origin(request):
                    return JSONResponse(
                        {"detail": "Changes come from this app's own pages."}, status_code=403
                    )
                if (
                    request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    != "application/json"
                ):
                    return JSONResponse(
                        {"detail": "Send a JSON body (Content-Type: application/json)."},
                        status_code=415,
                    )
        if actor is not None:
            try:
                await run_in_threadpool(remember_person, actor)
            except (LockNotAvailable, PoolTimeout):
                return busy_response()
        actor_token = _actor.set(actor) if actor else None
        origin_token = portal_origin.set(str(request.base_url).rstrip("/"))
        connection_token = acting_connection.set(connection)
        try:
            from msx_agent.workflow import workflow_events

            with workflow_events():
                response = await call_next(request)
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response
        finally:
            acting_connection.reset(connection_token)
            if actor_token is not None:
                _actor.reset(actor_token)
            portal_origin.reset(origin_token)

    def _mode() -> tuple[str, list[str]]:
        runtime = store.m365
        if runtime is None:
            # No Microsoft tenant (e.g. a laptop).
            return "unavailable", [BLOCKER_TEXT[b] for b in ready.blockers]
        actor = current_actor()
        mode, blockers = runtime.mode(runtime.connection_for(actor))
        # Connected to a tenant but not signed in to Microsoft: nothing to show yet.
        return ("live" if mode == "live" else "signed_out"), [BLOCKER_TEXT[b] for b in blockers]

    def _acting_identity() -> MicrosoftIdentity | None:
        connection = acting_connection.get()
        if connection is None:
            return None
        return MicrosoftIdentity(
            connection_id=str(connection.connection_id),
            tenant_id=connection.tenant_id,
            oid=str(connection.oid),
            upn=connection.upn,
        )

    def _require_acting_tenant(plan: PlanArtifact, verb: str) -> None:
        """A plan's approvals and rejection come from someone acting in its tenant."""
        if plan.tenant_id != store.acting_tenant():
            raise HTTPException(
                409,
                f"{verb} this plan while signed in to Microsoft in the tenant it was built for"
                if plan.tenant_id is not None
                else "this plan was built without a tenant; build a new one",
            )

    def _host(request: Request) -> str:
        host = request.headers.get("host", "")
        if not re.fullmatch(r"[A-Za-z0-9.-]+(?::\d{1,5})?", host):
            raise HTTPException(400, "unusable Host header")
        return host

    def _flow_cookie(response: Response, value: str) -> None:
        response.set_cookie(
            FLOW_COOKIE,
            value,
            max_age=FLOW_MAX_AGE_S,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )

    @app.get("/auth/m365/start")
    def m365_start(request: Request, next: str = "/", interactive: bool = False) -> Response:
        runtime = store.m365
        if runtime is None:
            raise HTTPException(404, "Microsoft sign-in is not configured for this deployment.")
        redirect = runtime.start(
            current_actor(), host=_host(request), next_path=next, interactive=interactive
        )
        response = RedirectResponse(redirect.url, status_code=303)
        _flow_cookie(response, redirect.cookie)
        return response

    @app.get("/auth/m365/callback")
    def m365_callback(request: Request) -> Response:
        runtime = store.m365
        if runtime is None:
            raise HTTPException(404, "Microsoft sign-in is not configured for this deployment.")
        try:
            outcome = runtime.finish(
                current_actor(),
                cookie=request.cookies.get(FLOW_COOKIE),
                params=dict(request.query_params),
                host=_host(request),
            )
        except SignInError as exc:
            response = HTMLResponse(_sign_in_failed_page(exc.code), status_code=400)
            response.delete_cookie(FLOW_COOKIE, path="/", secure=True, httponly=True)
            # Stop the first-visit redirect for a while, so a refusal can't loop.
            response.set_cookie(
                PAUSE_COOKIE,
                "1",
                max_age=PAUSE_S,
                path="/",
                secure=True,
                httponly=True,
                samesite="lax",
            )
            return response
        if isinstance(outcome, Connected):
            response = RedirectResponse(outcome.next_path, status_code=303)
            response.delete_cookie(FLOW_COOKIE, path="/", secure=True, httponly=True)
            response.delete_cookie(PAUSE_COOKIE, path="/", secure=True, httponly=True)
            return response
        # Silent sign-in needs the person: the same flow, interactively.
        response = RedirectResponse(outcome.url, status_code=303)
        _flow_cookie(response, outcome.cookie)
        return response

    @app.get("/api/m365/connections")
    def m365_connections() -> dict[str, Any]:
        runtime = store.m365
        if runtime is None:
            return {"configured": False, "tenant_id": None, "connections": []}
        return {
            "configured": True,
            "tenant_id": runtime.settings.tenant_id,
            "connections": [c.public() for c in runtime.connections.list()],
        }

    @app.get("/api/me")
    def me() -> dict[str, Any]:
        actor = current_actor()
        mode, blockers = _mode()
        return {
            "id": str(actor.id),
            "email": actor.email,
            "name": actor.name,
            "role": actor.role.name,
            "sign_out_url": sign_out_url(),
            "mode": mode,
            "live_blockers": blockers,
            # True once this deployment is connected to a Microsoft tenant.
            "live_capable": store.live_capable,
            "microsoft": (
                {
                    key: microsoft[key]
                    for key in (
                        "upn",
                        "display_name",
                        "tenant_id",
                        "connected_at",
                        "last_used_at",
                        "roles",
                    )
                }
                if (microsoft := _microsoft_account()) is not None
                else None
            ),
        }

    def _microsoft_account() -> dict[str, Any] | None:
        runtime = store.m365
        if runtime is None:
            return None
        connection = runtime.connection_for(current_actor())
        return connection.public() if connection is not None else None

    # HOST-4: freeze health metadata at construction, with no store reads per probe.
    health_metadata = {"status": "ok", "version": __version__}

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return health_metadata

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        mode, blockers = _mode()
        connection = acting_connection.get()
        return {
            "status": "ok",
            "mode": mode,
            "tenant": (
                connection.upn.rpartition("@")[2] or connection.tenant_id
                if mode == "live" and connection is not None
                else None
            ),
            "live_blockers": blockers,
            "live_capable": store.live_capable,
            "masked_count": store.backend.masked_count,
            "worker_last_tick": store.backend.last_worker_tick(),
            # MSX_TENANT_TIMEZONE: the zone standing-grant change windows and daily caps
            # are judged in, which a schedule's own timezone doesn't change. Until it is
            # set they are refused (no silent UTC).
            "tenant_timezone": store.tenant_timezone,
            "tenant_timezone_set": store.tenant_timezone is not None,
            "tenant_timezone_note": (
                None if store.tenant_timezone is not None else GRANT_NEEDS_TENANT_TIME
            ),
            "plans": len(store.list_plans()),
            "schedules": len(schedule_store.list()),
            # key PRESENCE only, never values: a keyless backend 401s and falls
            # back to rules — surface that before the user wonders why.
            "judgment_backends": {
                "rules": True,
                "typesafe": bool(os.environ.get("TYPESAFE_API_KEY")),
                "ollama": bool(os.environ.get("OLLAMA_API_KEY")),
                # Anthropic has no default model: it needs one named as well as a key.
                "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY")) and bool(anthropic_model()),
            },
            # The model each backend would call, as configured, so labels never go stale.
            "judgment_models": {
                "typesafe": typesafe_model(),
                "ollama": ollama_model(),
                "anthropic": anthropic_model(),
            },
        }

    @app.get("/api/scenarios/users")
    def find_users(q: str = "") -> dict[str, Any]:
        """Users whose name, UPN or email starts with ``q``, read as someone types in the
        Diagnose picker: one page of matches, never the tenant's whole user list.

        Every page load used to read every user (and an update catalog no page used)
        before anyone picked one; on a tenant of tens of thousands of users that is
        dozens of Microsoft requests per page view. The CVEs on its devices are a job
        (``POST /api/scenarios/cves/jobs``)."""
        text = q.strip()
        if not text:
            return {"users": [], "more": False}
        if len(text) > _SEARCH_MAX:
            raise HTTPException(422, f"search for at most {_SEARCH_MAX} characters")
        client = store.client()
        found = search_users(client, text)
        if client.write_calls:
            raise HTTPException(500, "user search attempted a write")
        return _dump(found)

    def _effective_policy(scenario: str) -> EffectivePolicy:
        try:
            return load_effective_policy(scenario, store.state_path, backend=store.backend)
        except PolicyLoadError as exc:
            status = 404 if str(exc).startswith("no packaged default policy") else 409
            raise HTTPException(status, str(exc)) from exc

    @app.get("/api/gates")
    def list_gates() -> dict[str, Any]:
        """Scenarios with a policy: a packaged default, a customer policy, or both."""
        names = {scenario.id: scenario.name for scenario in CATALOG}
        return {
            "scenarios": [
                {"id": scenario_id, "label": names.get(scenario_id, scenario_id)}
                for scenario_id in policy_scenarios(store.state_path, backend=store.backend)
            ]
        }

    def _job_payload(job: Job) -> dict[str, Any]:
        return job.model_dump(mode="json", exclude={"started_by", "heartbeat_at"})

    # A job keeps the same liveness contract as a scheduled run: it heartbeats every
    # HEARTBEAT_SECONDS (schedule/runner.py), and one silent for longer than the lease
    # (hosting.LEASE_SECONDS: 60 s, the worker recipe's job lease) has lost its
    # process. Any web replica can read either fact.
    def _own_job(job_id: str, kinds: tuple[JobKind, ...], missing: str) -> dict[str, Any]:
        job = load_job(
            job_id,
            str(current_actor().id),
            backend=store.backend,
            lease_seconds=schedule_store.lease_seconds,
        )
        if job is None or job.kind not in kinds:
            raise HTTPException(404, missing)
        return _job_payload(job)

    def _start_job(
        kind: JobKind,
        scenario: str,
        work: Callable[[], dict[str, Any]],
        *,
        last_run: LastRunKey | None = None,
    ) -> Response:
        """Start ``work`` as a job; with ``last_run``, it is that page's last run from now
        on, so the page finds it again (following it, or showing its result)."""
        tenant = store.acting_tenant()
        try:
            job = start_job(
                kind,
                scenario,
                str(current_actor().id),
                work,
                backend=store.backend,
                heartbeat_seconds=HEARTBEAT_SECONDS,
                started_by_name=_run_by(),
            )
        except OSError as exc:
            raise HTTPException(*failure(kind, exc)) from exc
        if last_run is not None:
            try:
                last_runs.point_at_job(store.backend, last_run, tenant, job.job_id)
            except (OSError, DatabaseError):
                # The job runs regardless, and its starter follows it by id; only a
                # page opened later won't find it.
                _log.exception("%s: job %s could not be recorded as the last run", kind, job.job_id)
        return JSONResponse(_job_payload(job), status_code=202)

    def _run_by() -> str:
        actor = current_actor()
        return actor.name or actor.email

    def _last_job(page: LastRunKey, kinds: tuple[JobKind, ...]) -> dict[str, Any] | None:
        """``page``'s last job, whoever started it: running, done or failed."""
        try:
            job_id = last_runs.job_id(store.backend, page, store.acting_tenant())
            job = (
                shared_job(
                    job_id, backend=store.backend, lease_seconds=schedule_store.lease_seconds
                )
                if job_id is not None
                else None
            )
        except OSError as exc:
            raise HTTPException(409, "the last run's storage is unavailable") from exc
        return _job_payload(job) if job is not None and job.kind in kinds else None

    def _remember(page: LastRunKey, result: dict[str, Any]) -> dict[str, Any]:
        """Keep a run that finished inside its request as ``page``'s last run."""
        try:
            run = last_runs.record(store.backend, page, store.acting_tenant(), result, _run_by())
        except (OSError, DatabaseError):
            # The run itself succeeded: answer it, unrecorded, rather than lose it too.
            _log.exception("%s: the last run could not be recorded", page)
            return result | {"run_at": None, "run_by": None}
        return result | {"run_at": run.run_at.isoformat(), "run_by": run.run_by}

    def _last_result(page: LastRunKey) -> dict[str, Any] | None:
        try:
            run = last_runs.latest(store.backend, page, store.acting_tenant())
        except OSError as exc:
            raise HTTPException(409, "the last run's storage is unavailable") from exc
        if run is None:
            return None
        return run.result | {"run_at": run.run_at.isoformat(), "run_by": run.run_by}

    def _cve_picker(cve: ExposedCve) -> dict[str, Any]:
        # The list feeds a picker: the machines behind each CVE, which grow with the
        # fleet, stay out of the stored job; a run for the chosen CVE reads them live.
        return cve.model_dump(
            mode="json", exclude={"unfixed_products": {"__all__": {"machine_ids"}}}
        )

    # The tenant's CVE list reads Defender's machinesVulnerabilities whole: a row per
    # machine, software and CVE, 10,000 a request, which on a few hundred devices can
    # outlast a request (msx_agent.jobs). Both CVE pickers (Vulnerability remediation,
    # Patch exposure) follow this one job. It reads and changes nothing, so a viewer may
    # start it, as they read the users (portal.auth.required_role).
    @app.post("/api/scenarios/cves/jobs", status_code=202)
    def start_cve_list() -> Response:
        """Start reading every CVE Defender found on the tenant's devices: from what the
        inventory sync kept when it's fresh (INV-13), else from Defender."""
        client = store.client()
        kept = _kept_inventory()

        def work() -> dict[str, Any]:
            listed = (kept and kept_exposed_cves(kept)) or read_exposed_cves(client)
            if client.write_calls:
                raise JobRefused(500, "the CVE list attempted a write")
            return {"cves": [_cve_picker(cve) for cve in listed.cves], "read": _dump(listed.read)}

        return _start_job("cve-list", "vuln-remediation", work, last_run="cve-list")

    @app.get("/api/scenarios/cves/latest")
    def latest_cve_list() -> dict[str, Any] | None:
        """The tenant's last CVE list read, whoever started it: the job, or null."""
        return _last_job("cve-list", ("cve-list",))

    @app.get("/api/scenarios/cves/jobs/{job_id}")
    def get_cve_list_job(job_id: str) -> dict[str, Any]:
        return _own_job(job_id, ("cve-list",), "no such CVE list")

    @app.get("/api/gates/jobs/{job_id}")
    def get_gate_job(job_id: str) -> dict[str, Any]:
        return _own_job(job_id, ("compile", "replay"), "no such compile or replay")

    @app.get("/api/gates/{scenario}")
    def get_gates(scenario: str) -> dict[str, Any]:
        effective = _effective_policy(scenario)
        policy = effective.policy
        return {
            "scenario_id": policy.scenario_id,
            "origin": effective.origin,
            "version": policy.version,
            "status": policy.status,
            "policy_hash": policy.policy_hash,
            "decision_mode": policy_decision_line(policy),
            "provenance": policy.provenance.model_dump(mode="json"),
            "policy": policy.model_dump(mode="json"),
            "gate_lines": policy_gate_lines(policy),
            "thresholds_basis": thresholds_basis(policy, effective.origin),
            "empty_state": (
                "Package default active — no customer policy."
                if effective.origin == "default"
                else None
            ),
        }

    # Replay and compile run as background jobs: the sign-in proxy ends a request
    # after 60 s, and either can take longer (msx_agent.jobs). Everything that can
    # refuse at once (policy, keys, tenant, backends) still refuses here.
    @app.post("/api/gates/{scenario}/replay", status_code=202)
    def replay_gate_policy(scenario: str) -> Response:
        effective = _effective_policy(scenario)
        if not os.environ.get("TYPESAFE_API_KEY"):
            raise HTTPException(409, "TYPESAFE_API_KEY is not set")
        tenant = store.client()
        try:
            backend = cast(TypeSafeClientProtocol, backend_from_name("typesafe"))
        except JudgmentError as exc:
            raise HTTPException(409, str(exc)) from exc

        def work() -> dict[str, Any]:
            report = replay_gates(
                effective.policy,
                backend,
                tenant=tenant,
                state_path=store.state_path,
                active_policy=effective.policy,
                backend=store.backend,
            )
            if tenant.write_calls:  # defensive: replay only reads the tenant
                raise JobRefused(500, "policy replay attempted a write")
            return report.model_dump(mode="json") | {
                "scenario_id": effective.policy.scenario_id,
                "origin": effective.origin,
                "policy_hash": effective.policy.policy_hash,
            }

        return _start_job("replay", scenario, work)

    @app.post("/api/gates/{scenario}/compile", status_code=202)
    def compile_gate_policy(scenario: str, req: GatesCompileRequest) -> Response:
        key_name = "OLLAMA_API_KEY" if req.backend == "ollama" else "ANTHROPIC_API_KEY"
        if not os.environ.get(key_name):
            raise HTTPException(409, f"{key_name} is not set")
        if not os.environ.get("TYPESAFE_API_KEY"):
            raise HTTPException(409, "TYPESAFE_API_KEY is not set")
        _effective_policy(scenario)
        tenant = store.client()
        try:
            compiler_backend = cast(LLMBackend, compiler_backend_from_name(req.backend))
            replay_backend = cast(TypeSafeClientProtocol, backend_from_name("typesafe"))
        except (JudgmentError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc

        def work() -> dict[str, Any]:
            bundle = create_review_bundle(
                req.prose,
                scenario,
                compiler_backend,
                replay_backend,
                tenant=tenant,
                state_path=store.state_path,
                backend=store.backend,
            )
            if tenant.write_calls:  # defensive: the draft replay only reads the tenant
                raise JobRefused(500, "policy replay attempted a write")
            payload = bundle.model_dump(mode="json", exclude={"draft_path"})
            payload["gate_lines"] = policy_gate_lines(bundle.draft)
            return payload

        return _start_job("compile", scenario, work)

    @app.post("/api/gates/sign")
    def sign_gate_policy(req: GatesSignRequest) -> dict[str, Any]:
        try:
            result = sign_draft(
                req.draft_id,
                current_actor().email,
                thresholds=req.thresholds,
                state_path=store.state_path,
                backend=store.backend,
            )
        except (PolicyLoadError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(409, "policy signing storage is unavailable") from exc
        return {
            "policy": result.policy.model_dump(mode="json"),
            "active_path": result.active_path,
            "history_path": result.history_path,
            "gate_lines": policy_gate_lines(result.policy),
        }

    @app.post("/api/gates/discard")
    def discard_gate_policy(req: GatesDiscardRequest) -> dict[str, str]:
        try:
            path = discard_draft(req.draft_id, state_path=store.state_path, backend=store.backend)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(409, "policy draft storage is unavailable") from exc
        return {"discarded": str(path)}

    @app.post("/api/diagnose")
    def diagnose(req: DiagnoseRequest) -> dict[str, Any]:
        client = store.client()
        diagnosis = diagnose_blocked_user(client, req.upn)
        if client.write_calls:  # defensive: the wedge is read-only by contract
            raise HTTPException(500, "diagnosis attempted a write")
        store.save_diagnosis(diagnosis)
        return _dump(diagnosis)

    @app.get("/api/diagnose/latest")
    def latest_diagnosis() -> dict[str, Any] | None:
        diagnosis = store.load_latest_diagnosis()
        return _dump(diagnosis) if diagnosis is not None else None

    @app.get("/api/provisioning/events")
    def provisioning_events() -> list[dict[str, Any]]:
        """The provisioning health table: every Autopilot deployment, newest first."""
        client = store.client()
        events = list_autopilot_events(client)
        if client.write_calls:
            raise HTTPException(500, "provisioning events attempted a write")
        return [
            {
                "id": event.id,
                "device": event.managedDeviceName,
                "serial": event.deviceSerialNumber,
                "upn": event.userPrincipalName,
                "profile": event.windowsAutopilotDeploymentProfileDisplayName,
                "deployment_state": event.deploymentState,
                "device_setup": event.deviceSetupStatus,
                "account_setup": event.accountSetupStatus,
                "total_duration": event.deploymentTotalDuration,
                "event_at": event.eventDateTime.isoformat(),
                "failure_details": event.enrollmentFailureDetails or None,
            }
            for event in events
        ]

    @app.post("/api/provisioning/diagnose")
    def provisioning_diagnose(req: ProvisioningDiagnoseRequest) -> dict[str, Any]:
        client = store.client()
        diagnosis = diagnose_provisioning_failure(client, req.device)
        if client.write_calls:
            raise HTTPException(500, "provisioning diagnosis attempted a write")
        return _remember("provisioning", _dump(diagnosis))

    @app.get("/api/provisioning/diagnose/latest")
    def latest_provisioning_diagnosis() -> dict[str, Any] | None:
        """The last Autopilot diagnosis, whoever ran it, or null."""
        return _last_result("provisioning")

    @app.get("/api/leaver-assurance/users")
    def leaver_users() -> list[dict[str, Any]]:
        client = store.client()
        users = list_leavers(client)
        if client.write_calls:
            raise HTTPException(500, "leaver picker attempted a write")
        return [_dump(user) for user in users]

    # Declared before /{upn}, which a UPN-shaped segment would otherwise claim.
    @app.get("/api/leaver-assurance/runs/latest")
    def latest_leaver_run() -> dict[str, Any] | None:
        """The last leaver assurance run, whoever ran it, or null."""
        return _last_result("leaver")

    @app.get("/api/leaver-assurance/{upn}")
    def leaver_assurance(upn: Upn) -> dict[str, Any]:
        client = store.client()
        report = assure_leaver(client, upn)
        if client.write_calls:
            raise HTTPException(500, "leaver assurance attempted a write")
        if report.status == "not_found":
            raise HTTPException(404, report.headline)
        return _dump(report)

    @app.post("/api/leaver-assurance/runs")
    def leaver_run(req: LeaverRunRequest) -> dict[str, Any]:
        """Run GET-only assurance and record the selected cadence in the outbox."""
        client = store.client()
        report = assure_leaver(client, req.upn)
        if client.write_calls:
            raise HTTPException(500, "leaver assurance run attempted a write")
        if report.status == "not_found":
            raise HTTPException(404, report.headline)
        lines = notifications_for(report, req.notify)
        sent = store.notifier().notify(lines)
        return _remember(
            "leaver",
            _dump(report)
            | {
                "notifications": lines,
                "notifications_recorded": len(sent),
                "notify_mode": req.notify.value,
            },
        )

    def _run_date(as_of: str | None) -> date:
        """The watchdog's "today": the tenant's date, unless the operator names one."""
        if as_of is not None:
            try:
                return date.fromisoformat(as_of)
            except ValueError as exc:
                raise HTTPException(400, "as_of must be YYYY-MM-DD") from exc
        try:
            return store.tenant_today()
        except ValueError as exc:
            raise HTTPException(409, f"{exc}, or give an as-of date.") from exc

    @app.get("/api/watchdog/defaults")
    def watchdog_defaults() -> dict[str, Any]:
        """The runway the watchdog uses when none is chosen, and why: the UI shows this."""
        return _dump(DEFAULT_WINDOW)

    @app.get("/api/expiry/brief")
    def expiry_brief(within_days: int | None = None, as_of: str | None = None) -> dict[str, Any]:
        """Apple renewal runway. The payload carries both notify shapes; the UI picks."""
        if within_days is not None and within_days < 0:
            raise HTTPException(400, "within_days must be >= 0")
        run_date = _run_date(as_of)
        client = store.client()
        brief = run_watchdog(client, run_date, within_days)
        if client.write_calls:
            raise HTTPException(500, "expiry watchdog attempted a write")
        return _dump(brief)

    def _fleet_baseline() -> tuple[FleetSnapshot, dict[str, Any]]:
        """The reconciliation baseline: the operator's saved snapshot."""
        saved = store.load_fleet_snapshot()
        if saved is None:
            raise HTTPException(409, "no baseline yet: save a snapshot first")
        previous, saved_at = saved
        return previous, {"baseline": "saved", "baseline_saved_at": saved_at.isoformat()}

    @app.get("/api/fleet/baseline")
    def fleet_baseline_status() -> dict[str, Any]:
        """Which baseline the next change brief will reconcile against."""
        saved = store.load_fleet_snapshot()
        if saved is None:
            return {
                "baseline": "none",
                "baseline_saved_at": None,
                "findings": None,
                "detail": "no baseline yet: save a snapshot first",
            }
        previous, saved_at = saved
        return {
            "baseline": "saved",
            "baseline_saved_at": saved_at.isoformat(),
            "findings": len(previous.findings),
        }

    # A brief reads every Conditional Access failure in the sign-in log over the days the
    # tenant keeps, which can take longer than a request (msx_agent.jobs), so runs and
    # snapshots are jobs. What can refuse at once (no baseline, no tenant) refuses here.
    @app.post("/api/fleet/runs", status_code=202)
    def fleet_run(req: FleetRunRequest, mode: str = "posture") -> Response:
        """Start one brief run: compute it, then record its notifications in the outbox."""
        if mode not in ("posture", "changes"):
            raise HTTPException(400, "mode must be 'posture' or 'changes'")
        previous, baseline_meta = _fleet_baseline() if mode == "changes" else (None, {})
        client = store.client()
        kept = _kept_signins()
        kept_inventory = _kept_inventory()

        def work() -> dict[str, Any]:
            if previous is None:
                brief: PostureBrief | ChangeBrief = build_posture_brief(
                    client, notify=req.notify, kept=kept, inventory=kept_inventory
                )
            else:
                brief = diff_briefs(
                    previous, snapshot(client, kept, kept_inventory), notify=req.notify
                )
            if client.write_calls:
                raise JobRefused(500, "fleet run attempted a write")
            sent = store.notifier().notify(brief.notifications, scenario="fleet-posture-brief")
            return _dump(brief) | baseline_meta | {"notifications_recorded": len(sent)}

        kind: JobKind = "fleet-posture" if previous is None else "fleet-changes"
        return _start_job(kind, "fleet-posture-brief", work, last_run="fleet-brief")

    @app.get("/api/fleet/latest")
    def latest_fleet_brief() -> dict[str, Any] | None:
        """The last posture or change brief, whoever ran it: the job, or null."""
        return _last_job("fleet-brief", ("fleet-posture", "fleet-changes"))

    @app.post("/api/fleet/snapshot", status_code=202)
    def fleet_save_snapshot() -> Response:
        """Start saving the current posture as the reconciliation baseline."""
        client = store.client()
        kept = _kept_signins()
        kept_inventory = _kept_inventory()

        def work() -> dict[str, Any]:
            current = snapshot(client, kept, kept_inventory)
            if client.write_calls:
                raise JobRefused(500, "fleet snapshot attempted a write")
            saved_at = store.save_fleet_snapshot(current)
            return {
                "saved_at": saved_at.isoformat(),
                "findings": len(current.findings),
                "headline": current.headline,
            }

        return _start_job("fleet-snapshot", "fleet-posture-brief", work)

    def _kept_inventory() -> KeptInventory | None:
        """The acting tenant's kept inventory, for a reader to take what's fresh (INV-13);
        None without a tenant."""
        tenant = store.acting_tenant()
        if tenant is None:
            return None
        return KeptInventory(store.backend, tenant, lambda: datetime.now(UTC))

    def _kept_signins() -> dict[date, KeptDay]:
        """The sign-in log's days the nightly read kept; none if they can't be read now,
        and the brief reads those days from Microsoft as it did before."""
        tenant = store.acting_tenant()
        if tenant is None:
            return {}
        try:
            return signin_history.kept(store.backend, tenant)
        except (OSError, DatabaseError):
            _log.exception("fleet: the kept sign-in days could not be read")
            return {}

    def _history_tenant() -> str:
        tenant = store.acting_tenant()
        if tenant is None:
            raise TenantUnavailable() if store.m365 is None else MicrosoftNotConnected()
        return tenant

    @app.get("/api/fleet/signin-history")
    def signin_history_status() -> dict[str, Any]:
        """Whether the sign-in log is kept nightly on this tenant, as whom, and how far."""
        return signin_history.status(store.backend, _history_tenant(), datetime.now(UTC))

    @app.put("/api/fleet/signin-history")
    def keep_signin_history(req: SigninHistoryRequest) -> dict[str, Any]:
        """Keep the sign-in log nightly as the person asking, or stop keeping it."""
        tenant = _history_tenant()
        now = datetime.now(UTC)
        if req.keep:
            signin_history.keep(store.backend, tenant, str(current_actor().id), _run_by(), now)
        else:
            signin_history.stop(store.backend, tenant)
        return signin_history.status(store.backend, tenant, now)

    @app.get("/api/fleet/inventory")
    def inventory_status() -> dict[str, Any]:
        """Whether this tenant's inventory is synced, as whom, and how old each dataset is
        (docs/inventory-sync-design.md, INV-11)."""
        return inventory.status(store.backend, _history_tenant(), datetime.now(UTC))

    @app.put("/api/fleet/inventory")
    def keep_inventory(req: InventoryRequest) -> dict[str, Any]:
        """Sync the inventory as the person asking, or stop and let go of it (INV-1)."""
        tenant = _history_tenant()
        now = datetime.now(UTC)
        if req.keep:
            inventory.keep(store.backend, tenant, str(current_actor().id), _run_by(), now)
        else:
            inventory.stop(store.backend, tenant)
        return inventory.status(store.backend, tenant, now)

    # INV-15: what a request names besides its filters, by route.
    inventory_paging = frozenset({"limit", "cursor"})
    changes_asked = frozenset({"dataset", "change", "since"})

    def _inventory_asked(
        request: Request, named: frozenset[str]
    ) -> tuple[dict[str, str], dict[str, str]]:
        """A request's named parameters, and its filters: every other one (INV-15)."""
        asked: dict[str, str] = {}
        filters: dict[str, str] = {}
        for name, value in request.query_params.multi_items():
            into = asked if name in named else filters
            if name in into:
                raise HTTPException(400, f"Ask for {name} once.")
            into[name] = value
        return asked, filters

    def _inventory_limit(asked: dict[str, str]) -> int:
        try:
            return int(asked.get("limit", inventory_out.LIMIT))
        except ValueError:
            raise inventory_out.Refused("limit is a whole number") from None

    def _inventory_dataset(dataset: str) -> str:
        if dataset not in inventory.DATASETS:
            raise HTTPException(
                404, f"No such dataset: it's one of {', '.join(inventory.DATASETS)}."
            )
        return dataset

    def _inventory_file(name: str, text) -> StreamingResponse:
        return StreamingResponse(
            text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/api/inventory/changes.csv")
    def inventory_changes_file(request: Request) -> StreamingResponse:
        """The kept changes the filters select, as a CSV file (INV-16)."""
        asked, filters = _inventory_asked(request, changes_asked)
        name, text = inventory_out.changes_file(
            store.backend,
            _history_tenant(),
            asked.get("dataset"),
            filters=filters,
            now=datetime.now(UTC),
            change=asked.get("change"),
            since=asked.get("since"),
        )
        return _inventory_file(name, text)

    @app.get("/api/inventory/changes")
    def inventory_changes(request: Request) -> dict[str, Any]:
        """A page of the kept changes, newest first (INV-12, INV-15)."""
        asked, filters = _inventory_asked(request, changes_asked | inventory_paging)
        return inventory_out.changes(
            store.backend,
            _history_tenant(),
            filters=filters,
            now=datetime.now(UTC),
            dataset=asked.get("dataset"),
            change=asked.get("change"),
            since=asked.get("since"),
            limit=_inventory_limit(asked),
            cursor=asked.get("cursor"),
        ).answer()

    @app.get("/api/inventory/{dataset}.csv")
    def inventory_file(dataset: str, request: Request) -> StreamingResponse:
        """Every kept row of a dataset the filters select, as a CSV file (INV-16)."""
        _, filters = _inventory_asked(request, frozenset())
        name, text = inventory_out.rows_file(
            store.backend,
            _history_tenant(),
            _inventory_dataset(dataset),
            filters=filters,
            now=datetime.now(UTC),
        )
        return _inventory_file(name, text)

    @app.get("/api/inventory/{dataset}")
    def inventory_rows(dataset: str, request: Request) -> dict[str, Any]:
        """A page of a dataset's kept rows, in key order (INV-12, INV-15)."""
        asked, filters = _inventory_asked(request, inventory_paging)
        return inventory_out.rows(
            store.backend,
            _history_tenant(),
            _inventory_dataset(dataset),
            filters=filters,
            now=datetime.now(UTC),
            limit=_inventory_limit(asked),
            cursor=asked.get("cursor"),
        ).answer()

    @app.get("/api/fleet/jobs/{job_id}")
    def get_fleet_job(job_id: str) -> dict[str, Any]:
        return _own_job(
            job_id,
            ("fleet-posture", "fleet-changes", "fleet-snapshot"),
            "no such brief or snapshot",
        )

    @app.post("/api/watchdog/runs")
    def watchdog_run(req: WatchdogRunRequest) -> dict[str, Any]:
        """One watchdog run: compute the runway, then record the chosen cadence's
        notification lines in the outbox."""
        if req.within_days is not None and req.within_days < 0:
            raise HTTPException(400, "within_days must be >= 0")
        run_date = _run_date(req.as_of)
        client = store.client()
        brief = run_watchdog(client, run_date, req.within_days)
        if client.write_calls:
            raise HTTPException(500, "watchdog run attempted a write")
        lines = [line.text for line in brief.notify.for_mode(req.notify)]
        sent = store.notifier().notify(lines, scenario="expiry-watchdog")
        return _remember(
            "watchdog",
            _dump(brief)
            | {
                "notifications_recorded": len(sent),
                "notify_mode": req.notify.value,
            },
        )

    @app.get("/api/watchdog/runs/latest")
    def latest_watchdog_run() -> dict[str, Any] | None:
        """The last expiry watchdog run, whoever ran it, or null."""
        return _last_result("watchdog")

    @app.post("/api/plans")
    @app.post("/api/vra/plans")
    def create_plan(req: PlanRequest) -> dict[str, Any]:
        try:
            backend = _judgment(req.judgment)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        client = store.client()
        try:
            # No release: the one that fixes the CVE in the acting tenant's catalog.
            plan = vra_expedite.build_plan(
                client,
                req.cve_id,
                quality_update_release=req.release or None,
                days_until_forced_reboot=req.days_until_forced_reboot,
                judgment=backend,
                state_path=store.state_path,
                effective_policy=_effective_policy("vuln-remediation"),
            )
        except (PolicyLoadError, JudgmentError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        if plan.steps:
            vra_expedite.run_dry_run(client, plan)
            if client.write_calls:
                raise HTTPException(500, "dry-run attempted a write")
        store.save(plan)
        return _dump(plan)

    @app.get("/api/vuln-remediation/options")
    def expedite_options(cve_id: str) -> dict[str, Any]:
        """What an expedite for ``cve_id`` can name: the releases that fix it (or, with no
        confirmed fix, every security release and no target), newest first, why those, and
        Intune's range for the forced-restart deadline. When no quality update fixes it
        (Defender names no fixing KB), no release at all, and the software to update."""
        client = store.client()
        fix = cve_fix(client, cve_id)
        if client.write_calls:
            raise HTTPException(500, "expedite options attempted a write")
        return {
            "cve_id": fix.cve_id,
            "fixing_kbs": fix.fixing_kbs,
            "fixing_release": fix.fixing_release,
            # False: no release is shown to fix the CVE, so target is None and the
            # operator must pick one explicitly.
            "confirmed": fix.confirmed,
            # False: no Windows quality update fixes the CVE, so releases is empty, no
            # expedite can be planned, and basis names the software to update.
            "fixable_by_quality_update": fix.fixable_by_quality_update,
            "unfixed_products": [_dump(item) for item in fix.unfixed_products],
            "releases": [_dump(release) for release in fix.releases],
            "target": fix.target,
            "basis": fix.basis,
            "forced_reboot_days": list(FORCED_REBOOT_DAYS),
        }

    @app.post("/api/compliance-rescue/plans")
    def create_compliance_rescue_plan(req: ComplianceRescuePlanRequest) -> dict[str, Any]:
        client = store.client()
        diagnosis = diagnose_blocked_user(client, req.upn)
        store.save_diagnosis(diagnosis)
        try:
            plan = compliance_rescue.build_plan(
                diagnosis, days_until_forced_reboot=req.days_until_forced_reboot, client=client
            )
            compliance_rescue.run_dry_run(client, plan)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        if client.write_calls:
            raise HTTPException(500, "compliance rescue dry-run attempted a write")
        store.save(plan)
        return _dump(plan)

    @app.get("/api/remediation-dispatch/options")
    def remediation_dispatch_options() -> dict[str, Any]:
        client = store.client()
        devices = client.get(
            f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices",
            purpose="select a managed device for remediation dispatch",
        )["value"]
        if client.write_calls:
            raise HTTPException(500, "remediation options attempted a write")
        try:
            min_confidence = remediation_dispatch.dispatch_min_confidence()
        except ValueError as exc:
            raise HTTPException(500, str(exc)) from exc
        packs = (
            [
                {
                    "id": pack.id,
                    "display_name": pack.display_name,
                    "version": pack.version,
                    "description": pack.description,
                    "symptom_classes": list(pack.symptom_classes),
                    "content_hash": pack.content_hash,
                    "preconditions": [item.model_dump(mode="json") for item in pack.preconditions],
                    "needs_app": pack.acts_on_app,
                    "parameters": [item.model_dump(mode="json") for item in pack.parameters],
                    "class_key": remediation_dispatch.standing_class_key(pack.id),
                }
                for pack in FIX_PACKS.values()
            ]
            if devices
            else []
        )
        now = datetime.now(UTC)
        return {
            "devices": [
                {
                    "id": device["id"],
                    "device_name": device.get("deviceName", device["id"]),
                    "operating_system": device.get("operatingSystem"),
                    "compliance_state": device.get("complianceState"),
                    # The user Intune associates with the device (managedDevice.userId):
                    # whose licences the Remediations requirement is read from.
                    "user_id": device.get("userId") or None,
                    "user_principal_name": device.get("userPrincipalName") or None,
                    # managedDevice.lastSyncDateTime: the last completed sync with Intune.
                    "last_sync_date_time": device.get("lastSyncDateTime"),
                }
                for device in devices
            ],
            "fix_packs": packs,
            # Only grants that can still bind a schedule or approve a plan.
            "grants": [_dump(grant) for grant in store.approvals().list() if grant.is_active(now)],
            "dispatch_min_confidence": min_confidence,
            "dispatch_min_confidence_basis": remediation_dispatch.dispatch_min_confidence_basis(),
        }

    @app.get("/api/role-scope-tags")
    def role_scope_tags() -> list[dict[str, Any]]:
        """The tenant's Intune role scope tags, for a standing grant's scope."""
        client = store.client()
        try:
            tags = client.get(
                f"{sources.GRAPH}/beta/deviceManagement/roleScopeTags",
                purpose="list role scope tags a standing grant can be scoped to",
            )["value"]
        except GraphRequestError as exc:
            if exc.status != 403:
                raise
            # Beta only, and its least delegated permission is DeviceManagementRBAC.Read.All
            # (sources.ROLE_SCOPE_TAG_LIST). Graph's 403 also covers a person whose role
            # can't read it (https://learn.microsoft.com/graph/errors).
            raise HTTPException(
                403,
                "Microsoft Graph refused to list the tenant's role scope tags (403). msx's app "
                "registration needs the delegated Microsoft Graph permission "
                "DeviceManagementRBAC.Read.All, and a tenant admin must grant consent for it. "
                "If it already has consent, your Intune role can't read scope tags.",
            ) from exc
        if client.write_calls:
            raise HTTPException(500, "role scope tag read attempted a write")
        return [
            {
                "id": str(tag["id"]),
                "display_name": tag.get("displayName") or str(tag["id"]),
                "description": tag.get("description"),
                "is_built_in": tag.get("isBuiltIn"),
            }
            for tag in tags
        ]

    @app.post("/api/remediation-dispatch/plans")
    def create_remediation_dispatch_plan(req: RemediationDispatchPlanRequest) -> dict[str, Any]:
        try:
            client = store.client()
            devices = client.get(
                f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices",
                purpose="ground remediation dispatch judgment in managed-device facts",
            )["value"]
            device = next((item for item in devices if str(item.get("id")) == req.device_id), None)
            if device is None:
                raise ValueError(f"managed device {req.device_id!r} was not found")
            plan = remediation_dispatch.build_plan(
                req.symptom,
                req.device_id,
                pack_id=req.pack_id,
                judgment=cast(TypeSafeClientProtocol | None, _judgment(req.judgment)),
                device_facts={
                    "device_name": device.get("deviceName"),
                    "operating_system": device.get("operatingSystem"),
                    "compliance_state": device.get("complianceState"),
                },
                preconditions=req.preconditions,
                pack_parameters=req.pack_parameters,
                app_id=(req.app_id or "").strip() or None,
                escalate_to_required=req.escalate_to_required,
                target_group_id=(req.target_group_id or "").strip() or None,
                client=client,
            )
            remediation_dispatch.run_dry_run(client, plan)
        except (TypeError, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        if client.write_calls:
            raise HTTPException(500, "remediation dispatch dry-run attempted a write")
        store.save(plan)
        return _dump(plan)

    @app.get("/api/grants")
    def list_grants() -> list[dict[str, Any]]:
        """Every standing grant recorded, expired ones included, each marked active or not.

        Only active grants approve a plan or bind a schedule (the remediation options
        list only those); this is the record."""
        now = datetime.now(UTC)
        return [
            _dump(grant) | {"active": grant.is_active(now)} for grant in store.approvals().list()
        ]

    @app.get("/api/schedules")
    def list_schedules() -> list[dict[str, Any]]:
        return [_schedule_summary(schedule, schedule_store) for schedule in schedule_store.list()]

    @app.post("/api/schedules")
    def create_schedule(req: ScheduleCreateRequest) -> dict[str, Any]:
        if req.scenario_id != "remediation-dispatch":
            raise HTTPException(
                409,
                "remediation-dispatch is the only scheduled scenario in this slice",
            )
        try:
            # Validate the judgment seam now rather than creating a schedule that can
            # only fail later in the timer.
            candidate = remediation_dispatch.build_plan(**req.params)
            immediate_grant = req.run_now and req.binding is not None
            with store.backend.locks.mutex("dispatch") if immediate_grant else nullcontext():
                # A tick holds dispatch through its run, so under it every claimed run
                # has reserved its capacity; work still queued hasn't, and counts here.
                if immediate_grant and store.execution().store.daily_capacity_exhausted(
                    candidate,
                    req.binding,
                    tenant_timezone=store.grant_timezone(store.approvals().find(req.binding)),
                    pending_targets=_queued_targets(req.binding),
                ):
                    raise ValueError(
                        "The standing grant daily capacity is exhausted; nothing was scheduled "
                        "or executed. Create without run-now, or retry when capacity is available."
                    )
                schedule = schedule_store.add(
                    ScheduleCreate(**req.model_dump(), created_by=current_actor().email),
                    now=datetime.now(UTC),
                )
        except (TypeError, ValueError, ExecutionRefused) as exc:
            raise HTTPException(409, str(exc)) from exc
        if req.run_now:
            # The run can outlast the edge's 60 s for HTTP/1.1 (hosting.
            # EDGE_REQUEST_TIMEOUT_S), so it runs off this request, which answers at
            # once; the Schedules page follows the run's state.
            schedule_timer.run_soon(schedule.id)
        return _schedule_summary(schedule, schedule_store)

    def _queued_targets(binding: str) -> int:
        """Targets of this grant's runs that are due or claimed but not yet reserved."""
        now = datetime.now(UTC)
        bound = {item.id: item for item in schedule_store.list() if item.binding == binding}
        queued = [item for item in bound.values() if item.enabled and item.next_run <= now]
        queued += [
            bound[run.schedule_id]
            for run in schedule_store.list_runs()
            if run.schedule_id in bound
            and (
                run.status is ScheduleRunStatus.CLAIMED
                or (run.status is ScheduleRunStatus.PROCESSING and run.execution_run_id is None)
            )
        ]
        return sum(
            plan_target_count(remediation_dispatch.build_plan(**item.params)) for item in queued
        )

    @app.post("/api/schedules/{schedule_id}/pause")
    def pause_schedule(schedule_id: str, req: SchedulePauseRequest) -> dict[str, Any]:
        try:
            schedule = schedule_store.pause(
                schedule_id,
                enabled=req.enabled,
                now=datetime.now(UTC),
            )
        except KeyError as exc:
            raise HTTPException(404, f"no schedule {schedule_id}") from exc
        return _schedule_summary(schedule, schedule_store)

    @app.delete("/api/schedules/{schedule_id}")
    def remove_schedule(schedule_id: str) -> dict[str, Any]:
        try:
            schedule_store.remove(schedule_id, now=datetime.now(UTC), by=current_actor().email)
        except KeyError as exc:
            raise HTTPException(404, f"no schedule {schedule_id}") from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"status": "removed", "schedule_id": schedule_id}

    @app.get("/api/schedules/{schedule_id}/runs")
    def list_schedule_runs(schedule_id: str) -> list[dict[str, Any]]:
        # Run history intentionally survives schedule removal, so no schedule
        # existence check belongs here.
        return [_dump(run) for run in schedule_store.list_runs(schedule_id)]

    @app.post("/api/schedules/{schedule_id}/runs/{run_id}/cancel")
    def cancel_schedule_run(
        schedule_id: str,
        run_id: str,
        req: ScheduleCancelRequest,
    ) -> dict[str, Any]:
        try:
            canceled = schedule_service.cancel_pending(
                schedule_id, run_id, by=current_actor().email
            )
            run = schedule_store.get_run(run_id)
        except KeyError as exc:
            raise HTTPException(404, f"no schedule run {run_id}") from exc
        if not canceled:
            raise HTTPException(409, f"schedule run {run_id} is no longer waiting")
        return _dump(run)

    @app.get("/api/plans")
    @app.get("/api/vra/plans")
    def list_plans(schedule_id: str | None = None) -> list[dict[str, Any]]:
        plans = store.list_plans()
        if schedule_id is not None:
            plans = [plan for plan in plans if plan.provenance == f"schedule:{schedule_id}"]
        return [_plan_summary(p) for p in plans]

    @app.get("/api/plans/{plan_id}")
    @app.get("/api/vra/plans/{plan_id}")
    def get_plan(plan_id: str) -> dict[str, Any]:
        try:
            return _dump(store.load(plan_id))
        except KeyError as exc:
            raise HTTPException(404, f"no plan {plan_id}") from exc

    @app.post("/api/plans/{plan_id}/approve")
    @app.post("/api/vra/plans/{plan_id}/approve")
    def approve(plan_id: str, req: ApproveRequest) -> dict[str, Any]:
        # One consent operation: no concurrent plan writer may invalidate the
        # revision between granting standing authority and retaining approval.
        with store.backend.locks.mutex("execution"):
            plan = _approve_under_lock(plan_id, req)
        schedule_store.reconcile_plan(plan.plan_id, plan.status.value, now=datetime.now(UTC))
        return _dump(plan)

    def _approve_under_lock(plan_id: str, req: ApproveRequest) -> PlanArtifact:
        try:
            plan = store.load(plan_id)
        except KeyError as exc:
            raise HTTPException(404, f"no plan {plan_id}") from exc
        _require_acting_tenant(plan, "approve")
        _refuse_expired_link(req)
        acting = _acting_identity()
        try:
            refusal = grant_refusal(plan)
            if refusal is not None and req.autonomy is not AutonomyLevel.APPROVE_EACH:
                raise HTTPException(409, refusal)
            confidence_basis = TrustPolicy().confidence_basis(plan)
            if req.autonomy is AutonomyLevel.AUTONOMOUS:
                raise HTTPException(409, "the portal does not create unbounded autonomous grants")
            if req.autonomy is AutonomyLevel.APPROVE_EACH:
                basis = (
                    ApprovalBasis(kind="human", reason=confidence_basis)
                    if confidence_basis is not None
                    else None
                )
                plan.approve(current_actor().email, basis=basis)
                plan.approved_as = acting
            else:
                if acting is None:
                    # Standing authority is only ever granted from a live connection.
                    raise HTTPException(403, TENANT_WIDE_REFUSAL)
                if plan.scenario_id == "remediation-dispatch" and req.granted_scope is None:
                    raise HTTPException(
                        409,
                        "remediation-dispatch standing grants require explicit scope and caps",
                    )
                now = datetime.now(UTC)
                if req.expires_at is None:
                    raise HTTPException(409, "choose when the standing grant expires")
                if req.expires_at <= now:
                    raise HTTPException(409, "standing grant expiry must be in the future")
                notify_window = None
                if req.autonomy is AutonomyLevel.NOTIFY_WINDOW:
                    if req.notify_window_minutes is None:
                        raise HTTPException(409, "choose the notify window's cancel window")
                    notify_window = _notify_window(req.notify_window_minutes)
                    if not store.notifier().ready_channels():
                        raise HTTPException(409, NO_DELIVERING_CHANNEL)
                # Validate the lifecycle before any standing authority persists.
                plan.approve(current_actor().email)
                plan.approved_as = acting
                grant = store.approvals().grant(
                    class_key(plan),
                    current_actor().email,
                    now=now,
                    autonomy=req.autonomy,
                    expires_at=req.expires_at,
                    granted_scope=req.granted_scope,
                    notify_window=notify_window,
                    note="bounded grant created via portal",
                    m365_connection_id=acting.connection_id if acting is not None else None,
                )
                plan.approval_basis = ApprovalBasis(
                    kind="grant",
                    grant_id=grant.grant_id,
                    grant_version=grant.version,
                    class_key=grant.class_key,
                )
        except (IllegalTransition, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        store.save(plan)
        return plan

    def _notify_window(minutes: int) -> NotifyWindow:
        try:
            return NotifyWindow(minutes=minutes)
        except ValidationError as exc:
            raise HTTPException(409, f"cancel window minutes: {exc.errors()[0]['msg']}") from exc

    def _refuse_expired_link(req: ApproveRequest) -> None:
        expires = req.approval_link_expires_at
        if expires is None:
            return
        if expires.tzinfo is None or expires.utcoffset() is None:
            raise HTTPException(422, "approval_link_expires_at must carry a timezone")
        if expires <= datetime.now(UTC):
            # A stale request for approval approves nothing (lifecycle.approval_link).
            raise HTTPException(
                409,
                f"this approval link expired at {expires.astimezone(UTC).isoformat()}; ask "
                "for a new one, or open the plan from Plans to decide afresh",
            )

    @app.post("/api/plans/{plan_id}/reject")
    @app.post("/api/vra/plans/{plan_id}/reject")
    def reject(plan_id: str, req: RejectRequest) -> dict[str, Any]:
        with store.backend.locks.mutex("dispatch"):
            try:
                plan = store.load(plan_id)
            except KeyError as exc:
                raise HTTPException(404, f"no plan {plan_id}") from exc
            run = execution.find_by_plan(plan_id)
            if run is not None and run.status is not ExecutionStatus.QUEUED:
                raise HTTPException(
                    409,
                    f"execution run {run.run_id} is {run.status.value}; "
                    "rejection lost the claim race",
                )
            _require_acting_tenant(plan, "reject")
            try:
                plan.reject(current_actor().email, req.reason)
                store.save(plan)
            except (IllegalTransition, ValueError) as exc:
                raise HTTPException(409, str(exc)) from exc
        schedule_store.reconcile_plan(plan.plan_id, plan.status.value, now=datetime.now(UTC))
        return _dump(plan)

    @app.post("/api/plans/{plan_id}/steps/{step_index}/approve")
    def approve_plan_step(plan_id: str, step_index: int, req: ApproveRequest) -> dict[str, Any]:
        try:
            plan = store.load(plan_id)
        except KeyError as exc:
            raise HTTPException(404, f"no plan {plan_id}") from exc
        _require_acting_tenant(plan, "approve a step of")
        _refuse_expired_link(req)
        try:
            plan.approve_step(step_index, current_actor().email, approved_as=_acting_identity())
        except (IllegalTransition, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        store.save(plan)
        return _dump(plan)

    @app.post("/api/plans/{plan_id}/execute")
    @app.post("/api/vra/plans/{plan_id}/execute")
    def execute(plan_id: str) -> dict[str, Any]:
        try:
            plan = store.load(plan_id)
        except KeyError as exc:
            raise HTTPException(404, f"no plan {plan_id}") from exc
        # Who may run it, even when a standing grant decides whose account runs it.
        _require_acting_tenant(plan, "execute")
        try:
            run = execution.execute(plan_id, source="portal")
        except (AuthorizationExpired, TokenUnavailable, ApiNotGranted):
            raise  # "sign in again" (409), "retry" (503) or the admin's fix (409), above
        except (ExecutionRefused, RuntimeError, IllegalTransition, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        if run.status in {ExecutionStatus.FAILED, ExecutionStatus.UNCERTAIN}:
            raise HTTPException(409, f"{run.error}; next: {run.legal_next_step}")
        plan = store.load(plan_id)
        schedule_store.reconcile_plan(plan.plan_id, plan.status.value, now=datetime.now(UTC))
        return _dump(plan) | {"run_id": run.run_id, "run": _dump(run)}

    @app.post("/api/plans/{plan_id}/verify")
    @app.post("/api/vra/plans/{plan_id}/verify")
    def verify(plan_id: str) -> dict[str, Any]:
        try:
            plan = store.load(plan_id)
        except KeyError as exc:
            raise HTTPException(404, f"no plan {plan_id}") from exc
        _require_acting_tenant(plan, "verify")
        try:
            run = execution.verify(plan_id, source="portal")
        except (AuthorizationExpired, TokenUnavailable, ApiNotGranted):
            raise  # "sign in again" (409), "retry" (503) or the admin's fix (409), above
        except (ExecutionRefused, RuntimeError, IllegalTransition, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        plan = store.load(plan_id)
        schedule_store.reconcile_plan(plan.plan_id, plan.status.value, now=datetime.now(UTC))
        return _dump(plan) | {"run_id": run.run_id, "run": _dump(run)}

    # -- monitoring / notifications / RCA -----------------------------------

    @app.get("/api/notifications/config")
    def get_notification_config() -> dict[str, Any]:
        # Webhook URLs carry their signatures: viewers see only where each goes.
        return store.notifier().public_config()

    @app.put("/api/notifications/config")
    def put_notification_config(change: NotificationSettings) -> dict[str, Any]:
        notifier = store.notifier()
        try:
            notifier.update_config(change)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return notifier.public_config()

    @app.get("/api/notifications/outbox")
    def get_outbox() -> list[dict[str, Any]]:
        return [_dump(entry) for entry in reversed(store.notifier().outbox())]

    @app.get("/api/patch-exposure/options")
    def patch_exposure_options() -> dict[str, Any]:
        """Defender's recommendations for the tenant. The CVE targets are the tenant's CVE
        list, a job (``POST /api/scenarios/cves/jobs``)."""
        client = store.client()
        recommendations = list_recommendations(client)
        if client.write_calls:
            raise HTTPException(500, "patch exposure options attempted a write")
        return {"recommendations": [_dump(rec) for rec in recommendations]}

    @app.post("/api/patch-exposure/run")
    def patch_exposure_run_endpoint(req: PatchExposureRunRequest) -> dict[str, Any]:
        client = store.client()
        previous = store.latest_patch_exposure_run(req.target, req.kind)
        run = patch_exposure_run(
            client,
            req.target,
            kind=req.kind,
            notify=req.notify,
            previous=previous,
        )
        if client.write_calls:
            raise HTTPException(500, "patch exposure run attempted a write")
        store.save_patch_exposure_run(run)
        sent = store.notifier().notify(run.notifications, scenario="patch-exposure")
        return _patch_exposure_payload(run) | {"notifications_recorded": len(sent)}

    @app.post("/api/patch-exposure/runs")
    def patch_exposure_runs_endpoint(req: PatchExposureRunRequest) -> dict[str, Any]:
        """REST-friendly alias for run that matches list/create conventions."""
        return patch_exposure_run_endpoint(req)

    @app.get("/api/patch-exposure/history")
    def patch_exposure_history() -> list[dict[str, Any]]:
        return [_patch_exposure_payload(run) for run in store.list_patch_exposure_runs()]

    @app.get("/api/patch-exposure/runs")
    def patch_exposure_run_history() -> list[dict[str, Any]]:
        """REST-friendly list endpoint alias for patch-exposure history."""
        return patch_exposure_history()

    @app.get("/api/patch-exposure/history/{run_id}")
    def patch_exposure_history_detail(run_id: str) -> dict[str, Any]:
        try:
            return _patch_exposure_payload(store.load_patch_exposure_run(run_id))
        except KeyError as exc:
            raise HTTPException(404, f"no patch exposure run {run_id}") from exc

    @app.get("/api/patch-exposure/runs/{run_id}")
    def patch_exposure_run_detail(run_id: str) -> dict[str, Any]:
        """REST-friendly detail endpoint alias for patch-exposure history."""
        try:
            return _patch_exposure_payload(store.load_patch_exposure_run(run_id))
        except KeyError as exc:
            raise HTTPException(404, f"no patch exposure run {run_id}") from exc

    @app.post("/api/rca/update-failure")
    def rca_update_failure(row: DeviceRow) -> dict[str, Any]:
        """Agent-assisted RCA on a failed report row (read-only)."""
        client = store.client()
        diagnosis = diagnose_update_failure(
            client, row, received=ApiCall(method="POST", url="/api/rca/update-failure")
        )
        if client.write_calls:
            raise HTTPException(500, "RCA attempted a write")
        return _dump(diagnosis)

    @app.get("/api/catalog", response_model=list[Scenario])
    def catalog() -> list[Scenario]:
        return CATALOG

    # -- static portal -----------------------------------------------------
    #
    # Two guards against version skew (a cached app.js paired with a newer
    # index.html renders new views whose buttons have no listeners — the page
    # sits there dead):
    #   1. index.html is served no-store with asset URLs stamped by content
    #      hash, so a new deploy is a new URL and can never hit a stale entry.
    #   2. /assets responses are no-cache, so even direct fetches revalidate
    #      (cheap 304s via the ETags StaticFiles already sends).

    _validate_ui_mode()
    web_dir = _REACT_WEB_DIR
    react_index = _validated_react_index(web_dir)
    app.mount("/assets", StaticFiles(directory=web_dir / "assets"), name="assets")
    app.mount("/fonts", StaticFiles(directory=web_dir / "fonts"), name="fonts")

    @app.middleware("http")
    async def asset_cache_policy(request: Request, call_next) -> Response:
        response = await call_next(request)
        if request.url.path.startswith(("/assets/", "/fonts/")):
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/")
    def index() -> HTMLResponse:
        return HTMLResponse(react_index, headers={"Cache-Control": "no-store"})

    # Last route wins only for otherwise-unmatched paths: /api, /assets, and /
    # remain portal-owned, while FastMCP serves /mcp and protected-resource metadata.
    app.mount("/", mcp_server.streamable_http_app(), name="mcp")
    return app


# Module-level app for `uvicorn msx_agent.portal.app:app`.
app = create_app()


def _print_openapi() -> None:  # tiny helper for docs/debugging
    print(json.dumps(app.openapi(), indent=2))
