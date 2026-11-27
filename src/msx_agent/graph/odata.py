"""Put caller values into Graph and Defender URLs without changing their meaning.

Live mode sends these URLs to a real tenant, so a value from a request or a
response must never widen a ``$filter`` or step into another path. OData
string literals double their single quotes (OData ABNF ``SQUOTE-in-string``);
path segments are percent-encoded; UPNs keep to the characters Entra allows.
"""

from __future__ import annotations

import re
from urllib.parse import quote

# userPrincipalName allows only A-Z a-z 0-9 ' . - _ ! # ^ ~ in the alias, then
# @ and a verified domain (guests carry #EXT# in the alias):
# https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0
_UPN = re.compile(r"[A-Za-z0-9'._\-!#^~]+@[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?")
# Learn caps a UPN at 113 characters (64 before the @, 48 after) for synced and
# cloud-only accounts (https://learn.microsoft.com/entra/identity/authentication/concept-sspr-policy#username-policies).
# This bound stays lenient: Learn doesn't say the guest UPNs Entra builds from an
# outside address (alias_domain#EXT#@tenant) obey it, and a too-strict check would
# refuse a real guest. 256 only stops absurd input.
_UPN_MAX = 256


def literal(value: str) -> str:
    """The body of an OData string literal: ``eq '{literal(v)}'``.

    Quotes double; ``%``, ``&``, ``#`` and ``+`` are percent-encoded so the
    query string can't decode a value into a quote, a new parameter or a
    fragment (``%27`` reaches the server as ``'`` otherwise)."""
    return quote(value.replace("'", "''"), safe="'@:/ =,;!$()*~")


def segment(value: str) -> str:
    """One URL path segment: ``/managedDevices/{segment(id)}``."""
    if value in {"", ".", ".."}:
        # URL parsers resolve these against the path: never a resource id.
        raise ValueError(f"not a URL path segment: {value!r}")
    return quote(value, safe="@")


def upn(value: str) -> str:
    """The UPN unchanged, or ValueError when it isn't one."""
    if len(value) > _UPN_MAX or not _UPN.fullmatch(value):
        raise ValueError(f"not a user principal name: {value[:120]!r}")
    return value


# An id an operator types for a live tenant (an Intune app, an Entra group) is held to
# the GUID form those ids take. Learn calls a directoryObject id "often but not
# exclusively" a GUID, so ids Graph itself returns stay opaque and are never checked:
# https://learn.microsoft.com/graph/api/resources/directoryobject?view=graph-rest-1.0
# https://learn.microsoft.com/graph/api/resources/intune-apps-mobileapp?view=graph-rest-1.0
_GUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def guid(value: str, what: str = "id") -> str:
    """The GUID lower-cased, or ValueError naming ``what`` when it isn't one."""
    if not isinstance(value, str) or not _GUID.fullmatch(value):
        raise ValueError(f"{what} must be a GUID, not {str(value)[:80]!r}")
    return value.lower()
