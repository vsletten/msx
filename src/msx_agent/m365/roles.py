"""Live-mode authority: the Entra app roles in the ID token's ``roles`` claim.

Define these app roles on the app registration (Allowed member types: Users/
Groups) and assign them under Enterprise applications
(https://learn.microsoft.com/entra/identity-platform/howto-add-app-roles-in-apps).
A connected person with none of them is a viewer. Email never grants a role.
"""

from __future__ import annotations

from collections.abc import Iterable

from msx_agent.portal.auth import Role

APP_ROLES = {
    "MSX.Viewer": Role.viewer,
    "MSX.Operator": Role.operator,
    "MSX.Approver": Role.approver,
    "MSX.Admin": Role.admin,
}


def role_for(claims: Iterable[str]) -> Role:
    granted = [APP_ROLES[value] for value in claims if value in APP_ROLES]
    return max(granted, default=Role.viewer)
