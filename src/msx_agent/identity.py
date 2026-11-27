"""Stable person identifiers shared by the portal and retained audit records."""

from uuid import NAMESPACE_URL, UUID, uuid5


def person_id(email: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"msx:person:{email.strip().lower()}")


def audit_actor_id(actor: str) -> str | None:
    """Resolve the existing audit actor grammar without changing display labels.

    Plain actors are named people (including local OS usernames); OBO actors
    delegate that same person's identity. Reserved lifecycle labels and policy
    actors are services, even when policy prose mentions a human grantor.
    """
    identity = actor.strip()
    if identity.lower().startswith("obo:"):
        identity = identity[4:].strip()
    if identity.lower() in {"agent", "schedule removal"} or identity.lower().startswith("policy:"):
        return None
    return str(person_id(identity)) if identity else None
