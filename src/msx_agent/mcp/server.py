"""FastMCP streamable-HTTP adapter over msx-agent's typed domain functions.

The server exposes only task-level reads. Hosted, it is an OAuth resource server for
Microsoft Entra (``mcp/entra.py``): an MCP client signs its person in to Entra and sends
the access token issued for msx's API. Every tenant tool reads through
``store.client()``: with no live Microsoft connection it refuses rather than answering.
"""

from __future__ import annotations

import getpass
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, NoReturn

import pydantic_core
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl

from msx_agent.chassis.context import ContextDossier, get_context
from msx_agent.chassis.cve_fix import NoQualityUpdateFixes
from msx_agent.chassis.diagnosis import Diagnosis, diagnose_blocked_user
from msx_agent.chassis.patch_exposure import (
    ExposureTargetKind,
    PatchExposureRun,
)
from msx_agent.chassis.patch_exposure import (
    run as assess_patch_exposure,
)
from msx_agent.chassis.receipts import ApiCall
from msx_agent.fleet import inventory_out
from msx_agent.m365.roles import role_for
from msx_agent.m365.settings import LOGIN, entra_settings
from msx_agent.mcp.entra import EntraTokenVerifier
from msx_agent.mcp.execution import execute_plan as execute_plan_via_coordinator
from msx_agent.mcp.execution import verify_plan as verify_plan_via_coordinator
from msx_agent.monitor.rca import diagnose_update_failure
from msx_agent.monitor.rollout import DeviceRow
from msx_agent.plan.artifact import PlanArtifact
from msx_agent.plan.execution import ExecutionRefused, ExecutionRun
from msx_agent.plan.lifecycle import (
    ApprovalRequest,
    ApprovalResult,
    PlanCreated,
    PlanLifecycleService,
    ScheduleOperation,
    SchedulesResult,
    StandingApprovalsResult,
)
from msx_agent.portal.auth import Role, hosted
from msx_agent.schedule.model import ScheduleCreate

if TYPE_CHECKING:
    from msx_agent.store import TenantStore

_READ_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_ARTIFACT_WRITE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
_GATE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
_EXECUTE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=True,
    openWorldHint=False,
)
_MANAGEMENT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
_REQUIRED_SCOPE = "msx.read"
_GUARDED_SCOPE = "msx.write"
# INV-17: an inventory answer stops adding rows before its text passes this. Claude Code
# saves a text result over 50,000 characters to a file and warns past 10,000 tokens
# (https://code.claude.com/docs/en/mcp, MCP output limits). Anthropic's token counting on
# claude-opus-5-5 (2026-10-28): dense vulnerability rows run 1.90 characters a token, and
# values all hex ids and GUIDs 1.58, so 15,000 characters is about 9,500 tokens at worst.
# Measured on the text FastMCP sends (its JSON, indented by 2).
INVENTORY_ANSWER_CHARS = 15_000


class MCPToolExecutionError(ValueError):
    """Expected tool failure carrying an executable recovery instruction."""


def fail_tool(problem: str, *, next_step: str) -> NoReturn:
    raise MCPToolExecutionError(f"{problem}. Legal next step: {next_step}.")


class RefuseEveryBearer:
    """The hosted ``/mcp`` with no Entra app registration configured: no token is good."""

    async def verify_token(self, token: str) -> AccessToken | None:
        return None


def hosted_verifier() -> TokenVerifier:
    """Entra validation when this deployment has its Entra settings; otherwise refuse all."""
    settings = entra_settings()
    if settings is None:
        return RefuseEveryBearer()
    return EntraTokenVerifier.for_settings(settings)


# The tenant a local stdio process is bound to when MSX_MCP_TENANT_ID names none.
LOCAL_TENANT = "local"


class LocalOperatorVerifier:
    """Bind stdio requests to the operator running this local process."""

    def __init__(self, tenant_id: str = LOCAL_TENANT, operator: str | None = None):
        self.tenant_id = tenant_id
        self.operator = operator or getpass.getuser()

    def access_token(self) -> AccessToken:
        """Return the identity carried by this local process."""
        return AccessToken(
            token="",
            client_id="local-operator",
            scopes=[_REQUIRED_SCOPE, _GUARDED_SCOPE],
            subject=f"local:{self.operator}",
            claims={
                "tenant_id": self.tenant_id,
                "auth_mode": "local-operator",
                "operator": self.operator,
            },
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        """Accept the tokenless stdio identity; never accept a bearer value."""
        if token:
            return None
        return self.access_token()


def _current_tenant_id(local_access_token: AccessToken | None = None) -> str:
    access_token = get_access_token() or local_access_token
    tenant_id = (access_token.claims or {}).get("tenant_id") if access_token else None
    if not isinstance(tenant_id, str) or not tenant_id:
        fail_tool(
            "the authenticated bearer has no tenant binding",
            next_step="authenticate with a bearer configured for this tenant",
        )
    return tenant_id


def _require_guarded_scope(local_access_token: AccessToken | None = None) -> None:
    access_token = get_access_token() or local_access_token
    if access_token is None or _GUARDED_SCOPE not in _scope_names(access_token):
        fail_tool(
            "the authenticated bearer lacks the guarded lifecycle scope",
            next_step="authenticate with a bearer granted msx.write, then retry",
        )


def _inventory_tenant(local_access_token: AccessToken | None = None) -> str:
    """The tenant whose kept inventory a tool reads. msx keeps no inventory for a local
    process bound to no tenant, so it says how to bind one rather than that the sync is
    off (INV-12, INV-17)."""
    tenant = _current_tenant_id(local_access_token)
    if tenant == LOCAL_TENANT:
        fail_tool(
            "this local msx mcp is bound to no Microsoft tenant, so it has no inventory",
            next_step="set MSX_MCP_TENANT_ID to the tenant ID whose inventory msx keeps "
            "and start msx mcp again",
        )
    return tenant


def _require_operator(local_access_token: AccessToken | None = None) -> None:
    """INV-17: the inventory in bulk is for msx's Operator role or higher, read from the
    bearer's ``roles`` claim, as the portal reads the same app roles from its sign-in: Entra
    puts a user's app roles in access tokens for the app's own API as well as in its ID
    tokens (learn.microsoft.com/entra/identity-platform/howto-add-app-roles-in-apps). Local
    stdio acts as the person running it, as the portal does on a laptop."""
    access_token = get_access_token() or local_access_token
    claims = (access_token.claims or {}) if access_token else {}
    if claims.get("auth_mode") == "local-operator":
        return
    roles = claims.get("roles")
    if role_for(roles if isinstance(roles, list) else []) < Role.operator:
        fail_tool(
            "the bearer has no msx Operator role (MSX.Operator, MSX.Approver or MSX.Admin)",
            next_step=(
                "ask an Entra admin to assign you MSX.Operator on msx's enterprise "
                "application, then sign in again"
            ),
        )


@contextmanager
def _inventory_answer() -> Iterator[None]:
    try:
        yield
    except inventory_out.Refused as exc:
        fail_tool(str(exc), next_step="change the call as that says, then call again")
    except inventory_out.NotKept as exc:
        fail_tool(str(exc), next_step="tell the person asking; msx can't answer from it yet")
    except inventory_out.ReadAgain as exc:
        fail_tool(str(exc), next_step="call again without cursor")


def _within(page: inventory_out.Page) -> dict[str, Any]:
    """The page with as many items as fit ``INVENTORY_ANSWER_CHARS``, and never fewer
    than one: a match is never withheld (INV-17)."""

    def size(count: int) -> int:
        return len(pydantic_core.to_json(page.answer(count), fallback=str, indent=2))

    fits, over = 1, len(page.items)
    if over <= fits or size(over) <= INVENTORY_ANSWER_CHARS:
        return page.answer()
    while fits < over - 1:
        middle = (fits + over) // 2
        fits, over = (middle, over) if size(middle) <= INVENTORY_ANSWER_CHARS else (fits, middle)
    return page.answer(fits)


def _server_mode(mode: str | None) -> str:
    """The one owner of the MCP mode's default: read-only, unless guarded is asked for."""
    selected = (mode or os.environ.get("MSX_MCP_MODE", "read_only")).strip().lower()
    selected = {"read": "read_only", "readonly": "read_only", "read-only": "read_only"}.get(
        selected, selected
    )
    if selected not in {"read_only", "guarded"}:
        raise ValueError("MSX_MCP_MODE must be 'read' (read_only) or 'guarded'")
    return selected


def _read_only(client, operation: str) -> None:
    if client.write_calls:
        fail_tool(
            f"{operation} attempted a tenant write",
            next_step="report the adapter defect; do not retry this tool",
        )


def _scope_names(access_token: AccessToken) -> set[str]:
    """Scope names without the Application ID URI an Entra client puts before them."""
    return {scope.rsplit("/", 1)[-1] for scope in access_token.scopes}


def _resource_url() -> str | None:
    """This server's own address, which protected-resource metadata names as the resource."""
    base = os.environ.get("MSX_PORTAL_URL", "").strip().rstrip("/")
    if base:
        return f"{base}/mcp"
    if hosted():
        return None  # no address to publish: clients can't discover the server until it's set
    from msx_agent.cli import SERVE_HOST, SERVE_PORT

    return f"http://{SERVE_HOST}:{SERVE_PORT}/mcp"


def _auth_settings(verifier: TokenVerifier) -> AuthSettings:
    resource = _resource_url()
    if isinstance(verifier, EntraTokenVerifier) and resource is not None:
        # The MCP spec's discovery: a 401 points at protected-resource metadata
        # (/.well-known/oauth-protected-resource/mcp), which names Entra's tenant-specific
        # v2.0 authority and the scope a client asks for, in full.
        return AuthSettings(
            issuer_url=AnyHttpUrl(verifier.issuer),
            resource_server_url=AnyHttpUrl(resource),
            required_scopes=[verifier.scope(_REQUIRED_SCOPE)],
        )
    # No authorization server to name (no Entra settings, no address, or a test's verifier):
    # no metadata is published. The SDK still requires an issuer; it appears nowhere.
    return AuthSettings(
        issuer_url=AnyHttpUrl(LOGIN),
        resource_server_url=None,
        required_scopes=[_REQUIRED_SCOPE],
    )


def _transport_security() -> TransportSecuritySettings:
    if hosted():
        # Hosted /mcp authenticates by bearer only (EntraTokenVerifier), and a
        # cross-site page can't attach one: a page reaching this server through a
        # rebinding name gets 401, with or without a Host check. That is why the
        # check can go. Route only this app's own host name to it at the proxy.
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    # A laptop serves loopback only: refuse any other Host or Origin, so a web
    # page can't reach this server through a rebinding DNS name.
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
    )


def create_mcp_server(
    store: TenantStore,
    *,
    token_verifier: TokenVerifier | None = None,
    mode: str | None = None,
    transport: Literal["streamable-http", "stdio"] = "streamable-http",
) -> FastMCP:
    """Build the default seven-tool server or the explicit guarded lifecycle mode."""
    selected_mode = _server_mode(mode)
    local_verifier = token_verifier if isinstance(token_verifier, LocalOperatorVerifier) else None
    if local_verifier is not None and transport != "stdio":
        raise ValueError("LocalOperatorVerifier is permitted only with stdio transport")
    if transport == "stdio" and local_verifier is None:
        raise ValueError("stdio transport requires LocalOperatorVerifier")
    local_access_token = local_verifier.access_token() if local_verifier is not None else None
    configured_token_verifier = token_verifier or hosted_verifier()
    lifecycle = PlanLifecycleService(store)
    server = FastMCP(
        "msx-agent operations tasks",
        instructions=(
            "Task-level operations tools. Raw Graph tools are absent; guarded mode exposes "
            "only the shared durable plan execution coordinator."
        ),
        token_verifier=configured_token_verifier,
        auth=_auth_settings(configured_token_verifier),
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=_transport_security(),
    )

    @server.tool(
        name="msx_diagnose_access",
        description="Diagnose a user's access block and return findings with receipts.",
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def diagnose_access(upn: str) -> Diagnosis:
        _current_tenant_id(local_access_token)
        client = store.client()
        diagnosis = diagnose_blocked_user(client, upn)
        _read_only(client, "access diagnosis")
        return diagnosis

    @server.tool(
        name="msx_diagnose_device",
        description="Run Monitor's cross-silo root-cause analysis for a failed device row.",
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def diagnose_device(row: DeviceRow) -> Diagnosis:
        _current_tenant_id(local_access_token)
        client = store.client()
        try:
            diagnosis = diagnose_update_failure(
                client, row, received=ApiCall(method="tools/call", url="msx_diagnose_device")
            )
        except (KeyError, RuntimeError, ValueError) as exc:
            fail_tool(
                f"device diagnosis could not evaluate {row.device_name}: {exc}",
                next_step="refresh the deployment report row and call msx_diagnose_device again",
            )
        _read_only(client, "device diagnosis")
        return diagnosis

    @server.tool(
        name="msx_assess_exposure",
        description="Assess a CVE or recommendation and return affected-device exposure evidence.",
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def assess_exposure(
        target: str,
        kind: ExposureTargetKind = ExposureTargetKind.AUTO,
    ) -> PatchExposureRun:
        _current_tenant_id(local_access_token)
        client = store.client()
        try:
            report = assess_patch_exposure(client, target, kind=kind)
        except (KeyError, RuntimeError, ValueError) as exc:
            fail_tool(
                f"exposure assessment could not resolve {target}: {exc}",
                next_step=(
                    "name a CVE or recommendation the tenant has and retry msx_assess_exposure"
                ),
            )
        _read_only(client, "exposure assessment")
        return report

    @server.tool(
        name="msx_get_context",
        description="Return a compact user/device dossier for the caller's reasoning context.",
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def context(upn: str) -> ContextDossier:
        tenant_id = _current_tenant_id(local_access_token)
        client = store.client()
        dossier = get_context(client, upn, tenant_id=tenant_id)
        _read_only(client, "context dossier")
        return dossier

    @server.tool(
        name="msx_get_plan",
        description="Return a full persisted plan artifact by id for lifecycle polling.",
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def get_plan(plan_id: str) -> PlanArtifact:
        _current_tenant_id(local_access_token)
        try:
            return store.load(plan_id)
        except KeyError:
            fail_tool(
                f"plan {plan_id} does not exist",
                next_step=(
                    "create a plan in the app, signed in to Microsoft, then call "
                    "msx_get_plan with its id"
                ),
            )

    @server.tool(
        name="msx_inventory",
        description=(
            "Read the fleet inventory msx keeps: Intune's devices, Defender's "
            "vulnerabilities or Defender's software, a page at a time in key order, with "
            "when msx asked Microsoft for it (produced_at) and read it (read_at). Filter by "
            'column, exactly but ignoring case: {"cveId": "CVE-2025-21298"}, {"Primary '
            'user UPN": "ann@contoso.com"}; a column it can\'t filter by gets the list '
            "of those it can. Pass next back as cursor for more. Filter rather than page "
            "through a whole dataset; for everything, a person downloads the CSV on msx's "
            "Inventory page. Needs msx's Operator role."
        ),
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def inventory_rows(
        dataset: Literal["devices", "vulnerabilities", "software"],
        filters: dict[str, str] | None = None,
        limit: int = inventory_out.LIMIT,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        # The bearer's tenant, which Entra pinned to this deployment's: the tenant its
        # sign-ins, and so the inventory sync, are on.
        tenant = _inventory_tenant(local_access_token)
        _require_operator(local_access_token)
        with _inventory_answer():
            page = inventory_out.rows(
                store.backend,
                tenant,
                dataset,
                filters=filters or {},
                now=datetime.now(UTC),
                limit=limit,
                cursor=cursor,
            )
        return _within(page)

    @server.tool(
        name="msx_inventory_changes",
        description=(
            "Read the changes msx kept between its inventory reads (30 days), newest "
            "first: devices and software added, removed or changed (with the columns that "
            "changed and their values before), and Defender's vulnerabilities new, fixed "
            "or updated. Filter by dataset, change, since (ISO 8601 with its offset) and, "
            "with a dataset, its columns. Each dataset's read_at says how far its changes "
            "go: none after it means msx hasn't read it since, not that nothing changed. "
            "Pass next back as cursor for more. Filter rather than page through every "
            "change; for everything, a person downloads a dataset's changes as CSV on "
            "msx's Inventory page. To follow the changes, ask since 12 hours before the "
            "produced_at your last answer carried and drop changes already seen by "
            "dataset, key, change and at: a vulnerability change can be kept a read after "
            "later ones. Needs msx's Operator role."
        ),
        annotations=_READ_ANNOTATIONS,
        structured_output=True,
    )
    def inventory_changes(
        dataset: Literal["devices", "vulnerabilities", "software"] | None = None,
        change: Literal["added", "removed", "changed", "new", "fixed", "updated"] | None = None,
        since: str | None = None,
        filters: dict[str, str] | None = None,
        limit: int = inventory_out.LIMIT,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        tenant = _inventory_tenant(local_access_token)
        _require_operator(local_access_token)
        with _inventory_answer():
            page = inventory_out.changes(
                store.backend,
                tenant,
                filters=filters or {},
                now=datetime.now(UTC),
                dataset=dataset,
                change=change,
                since=since,
                limit=limit,
                cursor=cursor,
            )
        return _within(page)

    if selected_mode == "guarded":

        @server.tool(
            name="msx_plan",
            description=(
                "Mint a scenario plan artifact, render its dry-run, and return the full "
                "payload preview. It builds the plan from the tenant, so it refuses until "
                "the MCP has a Microsoft sign-in: build plans in the app, signed in to "
                "Microsoft."
            ),
            annotations=_ARTIFACT_WRITE_ANNOTATIONS,
            structured_output=True,
        )
        def plan(scenario: str, params: dict[str, Any]) -> PlanCreated:
            tenant_id = _current_tenant_id(local_access_token)
            _require_guarded_scope(local_access_token)
            try:
                return lifecycle.create_plan(
                    scenario,
                    params,
                    provenance=f"mcp:tenant:{tenant_id}",
                )
            except NoQualityUpdateFixes as exc:
                # No parameter makes this plan: the fix is the software Defender names.
                fail_tool(str(exc).rstrip("."), next_step=exc.next_step)
            except (AssertionError, TypeError, ValueError) as exc:
                fail_tool(
                    f"scenario plan could not be created: {exc}",
                    next_step="correct the scenario parameters and call msx_plan again",
                )

        @server.tool(
            name="msx_request_approval",
            description="Return the portal URL for a plan's human approval ceremony.",
            annotations=_READ_ANNOTATIONS,
            structured_output=True,
        )
        def request_approval(plan_id: str) -> ApprovalRequest:
            _current_tenant_id(local_access_token)
            try:
                return lifecycle.request_approval(plan_id)
            except KeyError:
                fail_tool(
                    f"plan {plan_id} does not exist",
                    next_step="call msx_plan before requesting approval",
                )
            except ValueError as exc:
                fail_tool(
                    str(exc),
                    next_step="call msx_get_plan and follow the legal lifecycle transition",
                )

        @server.tool(
            name="msx_approve_plan",
            description=(
                "Return who approved a plan. It never approves one: a person approves in "
                "the app, signed in to Microsoft (msx_request_approval returns the link), "
                "and a plan not yet approved is refused with that step."
            ),
            annotations=_READ_ANNOTATIONS,
            structured_output=True,
        )
        def approve_plan(plan_id: str) -> ApprovalResult:
            _current_tenant_id(local_access_token)
            _require_guarded_scope(local_access_token)
            try:
                return lifecycle.approve(plan_id)
            except KeyError:
                fail_tool(
                    f"plan {plan_id} does not exist",
                    next_step="call msx_plan before approval",
                )
            except (PermissionError, ValueError) as exc:
                fail_tool(
                    f"plan {plan_id} was not approved: {exc}",
                    next_step="call msx_request_approval and poll msx_get_plan",
                )

        @server.tool(
            name="msx_standing_approvals",
            description="List standing grants with class, scope, caps, autonomy, and expiry.",
            annotations=_READ_ANNOTATIONS,
            structured_output=True,
        )
        def standing_approvals() -> StandingApprovalsResult:
            _current_tenant_id(local_access_token)
            return lifecycle.standing_approvals()

        @server.tool(
            name="msx_schedules",
            description=(
                "List, create, or pause schedules; mutations require an existing grant binding."
            ),
            annotations=_MANAGEMENT_ANNOTATIONS,
            structured_output=True,
        )
        def schedules(
            operation: ScheduleOperation = ScheduleOperation.LIST,
            request: ScheduleCreate | None = None,
            schedule_id: str | None = None,
            enabled: bool = False,
        ) -> SchedulesResult:
            _current_tenant_id(local_access_token)
            if operation is not ScheduleOperation.LIST:
                _require_guarded_scope(local_access_token)
            try:
                return lifecycle.manage_schedules(
                    operation,
                    request=request,
                    schedule_id=schedule_id,
                    enabled=enabled,
                    now=datetime.now(UTC),
                )
            except KeyError as exc:
                fail_tool(
                    f"schedule {exc.args[0]} does not exist",
                    next_step="call msx_schedules with operation=list and choose an existing id",
                )
            except (PermissionError, TypeError, ValueError) as exc:
                fail_tool(
                    f"schedule operation {operation.value} was refused: {exc}",
                    next_step=(
                        "complete the portal standing-grant ceremony, then retry with its "
                        "exact class binding"
                    ),
                )

        @server.tool(
            name="msx_execute_plan",
            description=(
                "Hand an approved plan to the durable execution coordinator. The MCP has no "
                "Microsoft sign-in yet, so every tenant plan is refused: run it in the app, "
                "signed in to Microsoft."
            ),
            annotations=_EXECUTE_ANNOTATIONS,
            structured_output=True,
        )
        def execute_plan(plan_id: str) -> ExecutionRun:
            _current_tenant_id(local_access_token)
            _require_guarded_scope(local_access_token)
            try:
                run = execute_plan_via_coordinator(store, plan_id)
            except ExecutionRefused as exc:
                fail_tool(
                    f"plan {plan_id} cannot execute: {exc}",
                    next_step=(
                        "call msx_request_approval to request fresh approval, then poll "
                        "msx_get_plan until approved"
                    ),
                )
            except (KeyError, RuntimeError, ValueError) as exc:
                fail_tool(
                    f"plan {plan_id} cannot execute: {exc}",
                    next_step=(
                        "call msx_request_approval to request fresh approval, then poll "
                        "msx_get_plan until approved"
                    ),
                )
            if run.error:
                fail_tool(
                    f"canonical run {run.run_id} was refused: {run.error}",
                    next_step=run.legal_next_step or "inspect the plan and request fresh approval",
                )
            return run

        @server.tool(
            name="msx_get_run_status",
            description="Return the canonical execution receipt for lifecycle polling.",
            annotations=_READ_ANNOTATIONS,
            structured_output=True,
        )
        def get_run_status(run_id: str) -> ExecutionRun:
            _current_tenant_id(local_access_token)
            try:
                return store.execution().store.get(run_id)
            except KeyError:
                fail_tool(
                    f"run {run_id} does not exist",
                    next_step="use the run_id returned by msx_execute_plan",
                )

        @server.tool(
            name="msx_verify_plan",
            description=(
                "Return the run receipt of a plan already verified. Verifying an executed "
                "plan reads the tenant, so it is refused: verify it in the app, signed in "
                "to Microsoft."
            ),
            annotations=_GATE_ANNOTATIONS,
            structured_output=True,
        )
        def verify_plan(plan_id: str) -> ExecutionRun:
            _current_tenant_id(local_access_token)
            _require_guarded_scope(local_access_token)
            try:
                return verify_plan_via_coordinator(store, plan_id)
            except (KeyError, RuntimeError, ValueError) as exc:
                fail_tool(
                    f"plan {plan_id} cannot be verified: {exc}",
                    next_step="execute the plan successfully, then retry msx_verify_plan",
                )

    return server
