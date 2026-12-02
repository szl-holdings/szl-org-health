"""Offline contract-integrity checks for public Space readiness dispatch."""
import ast
from pathlib import Path

import pytest

from census import space_readiness as readiness

SOURCE = Path(readiness.__file__).read_text(encoding="utf-8")


def test_contracts_have_no_duplicate_literal_keys():
    module = ast.parse(SOURCE)
    assignments = [
        n.value for n in module.body if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "CONTRACTS" for t in n.targets)
    ]
    assert len(assignments) == 1 and isinstance(assignments[0], ast.Dict)
    keys = [ast.literal_eval(k) for k in assignments[0].keys]
    assert len(keys) == len(set(keys)), "duplicate keys silently overwrite readiness contracts"


def test_effective_anatomy_router_contracts_and_allowlist():
    assert readiness.CONTRACTS["SZLHOLDINGS/anatomy"] == (
        "/evidence", "RELEASE_EVIDENCE"
    )
    assert readiness.CONTRACTS["SZLHOLDINGS/szl-router-control"] == (
        "/readyz/inference", "INFERENCE_CONFIGURATION"
    )
    assert ("szlholdings-anatomy.hf.space", "/evidence") in readiness.VERTICAL_GET_PATHS
    assert ("szlholdings-anatomy.hf.space", "/version") in readiness.VERTICAL_GET_PATHS
    assert ("szlholdings-anatomy.hf.space", "/api/anatomy/v1/frontier/status") not in readiness.VERTICAL_GET_PATHS


@pytest.mark.parametrize("repo_id", ["SZLHOLDINGS/anatomy", "SZLHOLDINGS/szl-router-control"])
def test_critical_dispatch_and_provider_hold_do_not_make_network_calls(monkeypatch, repo_id):
    calls = []
    sentinel = {"readiness_state": "TEST_SENTINEL"}
    def fake_critical(root_url, got_id, route, scope, item, source_binding):
        calls.append((root_url, got_id, route, scope))
        return sentinel
    def fail_legacy(*_args, **_kwargs):
        raise AssertionError("legacy or network call reached")
    monkeypatch.setattr(readiness, "_critical_vertical", fake_critical)
    monkeypatch.setattr(readiness, "_anatomy", fail_legacy)
    monkeypatch.setattr(readiness, "_router_inference", fail_legacy)
    monkeypatch.setattr(readiness, "request_json", fail_legacy)
    monkeypatch.setattr(readiness, "request_bytes", fail_legacy)
    valid_sha = "a" * 40
    item = {"id": repo_id, "private": False, "sha": valid_sha,
            "runtime": {"stage": "RUNNING", "sha": valid_sha}}
    root_url = "https://" + readiness.VERTICAL_ORIGINS[repo_id]
    assert readiness.collect_space_readiness(item, root_url, {}) is sentinel
    assert calls == [(root_url, repo_id, *readiness.CONTRACTS[repo_id])]
    item["runtime"] = {"stage": "PAUSED", "sha": "b" * 40}
    held = readiness.collect_space_readiness(item, root_url, {})
    assert held["readiness_state"] == "NOT_READY"
    assert held["readiness_reason"] == "PROVIDER_NOT_RUNNING"
    assert len(calls) == 1
