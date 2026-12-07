#!/usr/bin/env python3
"""Validate the revision-bound SZL frontier asset ledger.

This validator is deliberately offline and dependency-free. It validates identity,
revision shape, provenance states, evidence presence, and duplicate typed identities.
It never contacts GitHub/Hugging Face/Cloudflare/PyPI and never grants authority.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "szl.frontier.asset-ledger/v1"
KINDS = {"model", "dataset", "space", "kernel"}
PROVENANCE = {
    "no_hint",
    "legacy_hint_unverified",
    "candidate",
    "producer_verified",
    "producer_rejected",
    "not_assessed",
}
STATUSES = {"RECONCILED", "SOURCE_REVIEW_REQUIRED", "UNKNOWN", "INVALID"}
HEX40 = re.compile(r"^[0-9a-f]{40}$")
ID = re.compile(r"^[^/\s]+/[^/\s]+$")
REPO = re.compile(r"^szl-holdings/[^/\s]+$")
SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")


def _timestamp(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value:
        errors.append(f"{path}: expected an ISO-8601 timestamp")
        return
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        errors.append(f"{path}: invalid ISO-8601 timestamp")
        return
    if parsed.tzinfo is None:
        errors.append(f"{path}: timestamp must include a timezone")


def _object(value: Any, path: str, errors: list[str]) -> bool:
    if not isinstance(value, dict):
        errors.append(f"{path}: expected an object")
        return False
    return True


def validate_document(document: Any) -> list[str]:
    errors: list[str] = []
    if not _object(document, "$", errors):
        return errors
    if document.get("schema") != SCHEMA:
        errors.append(f"$.schema: expected {SCHEMA!r}")
    _timestamp(document.get("observed_at"), "$.observed_at", errors)
    assets = document.get("assets")
    if not isinstance(assets, list):
        errors.append("$.assets: expected an array")
        return errors

    seen: set[tuple[str, str]] = set()
    for index, asset in enumerate(assets):
        path = f"$.assets[{index}]"
        if not _object(asset, path, errors):
            continue
        kind = asset.get("kind")
        ident = asset.get("id")
        key = (kind, ident)
        if not isinstance(kind, str) or kind not in KINDS:
            errors.append(f"{path}.kind: unsupported kind")
        if not isinstance(ident, str) or not ID.fullmatch(ident):
            errors.append(f"{path}.id: expected namespace/name")
        if key in seen:
            errors.append(f"{path}: duplicate typed identity {key!r}")
        seen.add(key)

        revision = asset.get("hub_revision")
        if not isinstance(revision, str) or not HEX40.fullmatch(revision):
            errors.append(f"{path}.hub_revision: expected a 40-character lowercase commit")
        provenance = asset.get("provenance_state")
        if provenance not in PROVENANCE:
            errors.append(f"{path}.provenance_state: unsupported state")
        status = asset.get("status")
        if status not in STATUSES:
            errors.append(f"{path}.status: unsupported status")
        _timestamp(asset.get("observed_at"), f"{path}.observed_at", errors)

        evidence = asset.get("evidence")
        if not isinstance(evidence, list) or not evidence or any(
            not isinstance(item, str) or not item for item in evidence
        ):
            errors.append(f"{path}.evidence: expected one or more non-empty strings")

        source = asset.get("source")
        if source is not None:
            if not _object(source, f"{path}.source", errors):
                source = None
            else:
                if not isinstance(source.get("repository"), str) or not REPO.fullmatch(source["repository"]):
                    errors.append(f"{path}.source.repository: expected szl-holdings/repository")
                if not isinstance(source.get("commit"), str) or not HEX40.fullmatch(source["commit"]):
                    errors.append(f"{path}.source.commit: expected a 40-character lowercase commit")
        artifact = asset.get("artifact")
        if artifact is not None:
            if not _object(artifact, f"{path}.artifact", errors):
                artifact = None
            elif not isinstance(artifact.get("sha256"), str) or not SHA256.fullmatch(artifact["sha256"]):
                errors.append(f"{path}.artifact.sha256: expected sha256:<64 lowercase hex>")
            elif "bytes" in artifact and (
                not isinstance(artifact["bytes"], int) or isinstance(artifact["bytes"], bool) or artifact["bytes"] < 0
            ):
                errors.append(f"{path}.artifact.bytes: expected a non-negative integer")

        attested = asset.get("producer_attestation") is True
        if provenance == "producer_verified":
            if source is None or not attested:
                errors.append(f"{path}: producer_verified requires source and producer_attestation=true")
            if status != "RECONCILED":
                errors.append(f"{path}: producer_verified requires status=RECONCILED")
        if provenance == "no_hint" and source is not None:
            errors.append(f"{path}: no_hint cannot carry a source hint")
        if provenance in {"no_hint", "not_assessed"} and status == "RECONCILED":
            errors.append(f"{path}: {provenance} cannot be RECONCILED")
        if provenance == "legacy_hint_unverified" and status == "RECONCILED":
            errors.append(f"{path}: legacy_hint_unverified cannot be RECONCILED")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()
    try:
        document = json.loads(args.path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result = {"valid": False, "errors": [f"input: {exc}"]}
    else:
        errors = validate_document(document)
        result = {"valid": not errors, "errors": errors, "asset_count": len(document.get("assets", [])) if isinstance(document, dict) and isinstance(document.get("assets"), list) else None}
    if args.as_json:
        print(json.dumps(result, sort_keys=True))
    elif result["valid"]:
        print(f"VALID ({result['asset_count']} assets)")
    else:
        for error in result["errors"]:
            print(f"ERROR: {error}", file=sys.stderr)
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
