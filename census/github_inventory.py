"""Resolve the organization identity before locking repository pagination."""
from __future__ import annotations

import urllib.parse
from typing import Any

from .common import paginate_json, request_json

API = "https://api.github.com"


def reconcile_owned_inventory(metadata: Any, observed: int | None) -> dict[str, Any]:
    """Bind completeness to this collection's owned counters, not pagination.

    A terminated listing can still be limited by installation visibility. The
    quota-shaped total_private_repos counter cannot prove owned completeness;
    a wrapper's earlier validation also cannot attest a later collection.
    """
    evidence: dict[str, Any] = {
        "state": "UNAVAILABLE",
        "observed_repository_count": observed,
        "expected_owned_repository_count": None,
        "counter": "public_repos+owned_private_repos",
    }
    if not isinstance(metadata, dict) or type(observed) is not int or observed < 0:
        return evidence
    public = metadata.get("public_repos")
    private = metadata.get("owned_private_repos")
    if any(type(value) is not int or value < 0 for value in (public, private)):
        return evidence
    expected = public + private
    evidence["expected_owned_repository_count"] = expected
    evidence["state"] = "MATCHED" if observed == expected else "MISMATCH"
    return evidence


def discover_repositories(
    org: str, *, headers: dict[str, str], timeout: float, retries: int,
    max_pages: int = 20,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None, str | None]:
    metadata, _, error = request_json(
        f"{API}/orgs/{urllib.parse.quote(org, safe='')}",
        headers=headers, timeout=timeout, retries=retries,
    )
    if error:
        return None, None, error
    if not isinstance(metadata, dict):
        return None, None, "organization identity unavailable"
    identifier = metadata.get("id")
    login = metadata.get("login")
    if (
        type(identifier) is not int or identifier <= 0
        or not isinstance(login, str) or login.casefold() != org.casefold()
    ):
        return None, None, "organization identity mismatch"
    # GitHub emits numeric organization URLs in Link, even for named requests.
    # Start on that authenticated identity so the generic exact-path lock holds.
    rows, error = paginate_json(
        f"{API}/organizations/{identifier}/repos"
        "?type=all&sort=full_name&direction=asc&per_page=100",
        headers=headers, timeout=timeout, retries=retries, max_pages=max_pages,
    )
    if error or rows is None:
        return None, metadata, error or "repository inventory unavailable"
    names: set[str] = set()
    identifiers: set[int] = set()
    for row in rows:
        name = row.get("full_name")
        identifier = row.get("id")
        if (
            not isinstance(name, str) or name.count("/") != 1
            or name.split("/")[0].casefold() != org.casefold()
            or not name.split("/")[1] or name.casefold() in names
            or type(identifier) is not int or identifier <= 0 or identifier in identifiers
        ):
            return None, metadata, "repository inventory has foreign or duplicate identity"
        names.add(name.casefold())
        identifiers.add(identifier)
    return rows, metadata, None
