"""The deployment numbers that size msx's processes: one owner for each.

The sign-in proxy in front of the web process (how long a request may take,
keep-alive), the process's shutdown, and the worker recipe every background loop
follows (poll, back off, lease). The defaults suit a Traefik-style reverse proxy and
a container orchestrator's usual termination grace; a deployment with longer limits
is still correct under these.
"""

from __future__ import annotations

# A reverse proxy's request timeout bounds a portal request. Traefik's entry point
# readTimeout, 60 s by default, is "the maximum duration for reading the entire
# request, including the body"; writeTimeout defaults to 0, no limit
# (https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/,
# transport.respondingTimeouts). The read timeout still ends a slow HTTP/1.1 request:
# Go's net/http, Traefik's server, keeps that whole-request read deadline on the
# connection while the handler runs; the connection's background read then times out
# and cancels the request's context, and Traefik drops the proxied request with it.
# HTTP/2 takes no such path (a browser request on a pilot deployment ran 135 s and got
# its answer, measured 2026-10-15). MCP and CLI clients speak HTTP/1.1, so 60 s from
# the request's arrival stays the bound a portal request must finish within.
EDGE_REQUEST_TIMEOUT_S = 60.0
EDGE_DEADLINE_WHY = (
    f"the sign-in proxy cancels an HTTP/1.1 request {EDGE_REQUEST_TIMEOUT_S:.0f} s after it arrives"
)

# Traefik keeps an idle connection to the app for 90 s (serversTransport
# forwardingTimeouts.idleConnTimeout, default 90s:
# https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/serverstransport/).
# uvicorn holds it a second longer, so the proxy always closes first and never
# sends a request on a connection uvicorn has just closed (a 502).
TRAEFIK_IDLE_CONN_S = 90
KEEP_ALIVE_S = TRAEFIK_IDLE_CONN_S + 1
# A web container usually gets 30 s after SIGTERM (Kubernetes'
# terminationGracePeriodSeconds default); msx budgets 25 s of it for in-flight work,
# leaving a 5 s margin before SIGKILL.
SHUTDOWN_S = 25

# The worker recipe: poll every 10 s while there is work, double the wait after each
# empty or failed poll, at most 10 minutes, so an idle or broken loop lets a
# serverless database suspend and doesn't flood the log.
POLL_SECONDS = 10.0
IDLE_CEILING = 600.0
# The recipe leases a job for 60 s; its owner renews the lease while it works.
LEASE_SECONDS = 60
# The worker container is given 60 s after SIGTERM before SIGKILL; set the
# orchestrator's termination grace for the worker to at least this.
POD_GRACE_SECONDS = 60.0


def backoff(previous: float) -> float:
    """The recipe's next wait after ``previous``: the first poll, then double, capped."""
    return min(IDLE_CEILING, max(POLL_SECONDS, 2 * previous))
