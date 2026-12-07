#!/usr/bin/env python3
"""Evidence-only repository wiring classifier.

This module never fetches, publishes, deploys, or changes a repository. It
classifies observed signals and preserves UNKNOWN/UNAVAILABLE states.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

STATES = {"PRESENT", "ABSENT", "UNKNOWN", "UNAVAILABLE"}
REQUIRED_KEYS = (
    "ci_rollup", "source_identity", "runtime_identity", "hf_linkage",
    "pypi_linkage", "cloudflare_linkage", "python", "rust", "lean",
    "coffeescript", "material_frontend",
)


def _state(value: Any) -> str:
    if not isinstance(value, str) or value not in STATES:
        raise ValueError("INVALID_SIGNAL_STATE")
    return value


def classify(signals: dict[str, Any]) -> tuple[str, list[str]]:
    """Return a conservative decision and reasons for one repository."""
    normalized = {key: _state(signals.get(key, "UNKNOWN")) for key in REQUIRED_KEYS}
    if any(normalized[key] in {"UNKNOWN", "UNAVAILABLE"} for key in REQUIRED_KEYS):
        unknowns = [key for key in REQUIRED_KEYS if normalized[key] in {"UNKNOWN", "UNAVAILABLE"}]
        return "UNKNOWN", ["missing_or_unavailable:" + ",".join(unknowns)]
    present = [key for key, value in normalized.items() if value == "PRESENT"]
    absent = [key for key, value in normalized.items() if value == "ABSENT"]
    reasons: list[str] = []
    if normalized["ci_rollup"] != "PRESENT":
        reasons.append("ci_rollup_not_green")
    if absent:
        reasons.append("absent:" + ",".join(absent))
    if not present:
        return "UNWIRED", reasons or ["no_observed_integration_signals"]
    if len(present) == len(REQUIRED_KEYS):
        return "WIRED", ["all_required_signals_present"]
    return "PARTIAL", reasons or ["some_required_signals_present"]


def build_receipt(repo: str, commit: str, signals: dict[str, Any], evidence: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if not isinstance(repo, str) or not repo.strip():
        raise ValueError("INVALID_REPOSITORY")
    if not isinstance(commit, str) or len(commit) != 40:
        raise ValueError("INVALID_SOURCE_COMMIT")
    decision, reasons = classify(signals)
    return {
        "schema": "szl.repository-wiring.v1",
        "repo": repo,
        "source_commit": commit,
        "signals": {key: _state(signals.get(key, "UNKNOWN")) for key in REQUIRED_KEYS},
        "decision": decision,
        "reasons": reasons,
        "evidence": evidence or [],
        "authority": "evidence_only; no merge, deploy, publish, training, or promotion authority",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    payload = json.loads(args.input.read_text(encoding="utf-8"))
    receipt = build_receipt(payload["repo"], payload["source_commit"], payload["signals"], payload.get("evidence"))
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"decision": receipt["decision"], "repo": receipt["repo"], "output": str(args.output)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
