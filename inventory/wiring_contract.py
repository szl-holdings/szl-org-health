#!/usr/bin/env python3
"""Offline role-aware classification of declared wiring signals, not live verification."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
from typing import Any

STATES = frozenset(("PRESENT", "ABSENT", "UNKNOWN", "UNAVAILABLE"))
SIGNALS = (
    "ci_rollup", "source_identity", "runtime_identity", "hf_linkage",
    "pypi_linkage", "cloudflare_linkage", "python", "rust", "lean",
    "coffeescript", "material_frontend",
)
BASE = frozenset(("ci_rollup", "source_identity"))
# Roles must be reviewed against the source; names do not establish roles.
ROLES = {
    "UNCLASSIFIED": BASE,
    "GOVERNANCE": BASE,
    "PYTHON_LIBRARY": BASE | {"python"},
    "PYTHON_PACKAGE": BASE | {"python", "pypi_linkage"},
    "PYTHON_SERVICE": BASE | {"python", "runtime_identity"},
    "HF_PYTHON_SPACE": BASE | {"python", "runtime_identity", "hf_linkage"},
    "HF_STATIC_SPACE": BASE | {"runtime_identity", "hf_linkage"},
    "RUST_KERNEL": BASE | {"rust"},
    "LEAN_PROOF": BASE | {"lean"},
    "COFFEE_MATERIAL_UI": BASE | {"coffeescript", "material_frontend", "runtime_identity"},
    "STATIC_SITE": BASE | {"runtime_identity"},
    "CLOUDFLARE_WORKER": BASE | {"runtime_identity", "cloudflare_linkage"},
    "MODEL_PRODUCER": BASE | {"python", "hf_linkage"},
    "DATASET_PRODUCER": BASE | {"hf_linkage"},
}
AUTHORITY = "evidence_only; no merge, deploy, publish, training, or promotion authority"
SCOPE = "DECLARED_SIGNAL_CLASSIFICATION_ONLY"
REPO = re.compile(r"szl-holdings/[A-Za-z0-9_.-]{1,100}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")


def _normalize(signals: dict[str, Any]) -> dict[str, str]:
    if not isinstance(signals, dict) or set(signals) - set(SIGNALS):
        raise ValueError("INVALID_SIGNAL_KEYS")
    out = {key: signals.get(key, "UNKNOWN") for key in SIGNALS}
    if any(not isinstance(v, str) or v not in STATES for v in out.values()):
        raise ValueError("INVALID_SIGNAL_STATE")
    return out


def required_for(role: str, additional_required: list[str] | tuple[str, ...] = ()) -> tuple[str, ...]:
    if not isinstance(role, str) or role not in ROLES:
        raise ValueError("INVALID_ROLE")
    if not isinstance(additional_required, (list, tuple)) or any(
        not isinstance(k, str) or k not in SIGNALS for k in additional_required
    ) or len(set(additional_required)) != len(additional_required):
        raise ValueError("INVALID_ADDITIONAL_REQUIREMENTS")
    required = ROLES[role] | BASE | set(additional_required)
    return tuple(key for key in SIGNALS if key in required)


def classify(signals: dict[str, Any], role: str = "UNCLASSIFIED",
             additional_required: list[str] | tuple[str, ...] = ()) -> tuple[str, list[str]]:
    """WIRED means role-required declared signals present, not admission."""
    normalized = _normalize(signals)
    required = required_for(role, additional_required)
    if role == "UNCLASSIFIED":
        return "UNKNOWN", ["repository_role_not_reviewed"]
    unknown = [k for k in required if normalized[k] in ("UNKNOWN", "UNAVAILABLE")]
    absent = [k for k in required if normalized[k] == "ABSENT"]
    reasons = []
    if unknown:
        reasons.append("missing_or_unavailable:" + ",".join(unknown))
    if absent:
        reasons.append("absent:" + ",".join(absent))
    if unknown:
        return "UNKNOWN", reasons
    if absent:
        return ("UNWIRED" if len(absent) == len(required) else "PARTIAL"), reasons
    return "WIRED", ["all_role_required_signals_present"]


def build_receipt(repo: str, commit: str, signals: dict[str, Any],
                  evidence: list[dict[str, Any]] | None = None, *,
                  role: str = "UNCLASSIFIED",
                  additional_required: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
    if not isinstance(repo, str) or not REPO.fullmatch(repo) or repo.rsplit("/", 1)[-1] in (".", ".."):
        raise ValueError("INVALID_REPOSITORY")
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        raise ValueError("INVALID_SOURCE_COMMIT")
    if evidence is not None and (not isinstance(evidence, list) or any(not isinstance(e, dict) for e in evidence)):
        raise ValueError("INVALID_EVIDENCE")
    normalized = _normalize(signals)
    required = required_for(role, additional_required)
    decision, reasons = classify(normalized, role, additional_required)
    return {
        "schema": "szl.repository-wiring.v1",
        "repo": repo, "source_commit": commit, "role": role,
        "additional_required": [key for key in SIGNALS if key in additional_required],
        "required_signals": list(required), "signals": normalized,
        "decision": decision, "reasons": reasons,
        "evidence": evidence if evidence is not None else [],
        "verification_scope": SCOPE, "authority": AUTHORITY,
    }


def _strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("DUPLICATE_JSON_KEY")
        out[key] = value
    return out


def _reject_constant(value):
    raise ValueError("NONFINITE_JSON")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with args.input.open(encoding="utf-8") as source:
        payload = json.load(source, object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)
    receipt = build_receipt(
        payload["repo"], payload["source_commit"], payload["signals"],
        payload.get("evidence"), role=payload.get("role", "UNCLASSIFIED"),
        additional_required=payload.get("additional_required", ()),
    )
    rendered = json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n"
    with args.output.open("x", encoding="utf-8") as target:
        target.write(rendered)
    print(json.dumps({"decision": receipt["decision"], "repo": receipt["repo"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
