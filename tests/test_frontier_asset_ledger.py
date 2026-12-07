from __future__ import annotations

import importlib.util
from pathlib import Path

_MODULE_PATH = Path(__file__).parents[1] / "tools" / "validate_frontier_asset_ledger.py"
_SPEC = importlib.util.spec_from_file_location("frontier_ledger_validator", _MODULE_PATH)
assert _SPEC and _SPEC.loader
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)


def _asset(**overrides):
    value = {
        "kind": "model",
        "id": "SZLHOLDINGS/example-model",
        "hub_revision": "a" * 40,
        "provenance_state": "producer_verified",
        "status": "RECONCILED",
        "observed_at": "2026-12-07T00:00:00Z",
        "evidence": ["hub_revision", "github_commit", "producer_attestation"],
        "source": {
            "repository": "szl-holdings/example",
            "commit": "b" * 40,
        },
        "producer_attestation": True,
    }
    value.update(overrides)
    return value


def _document(*assets):
    return {
        "schema": "szl.frontier.asset-ledger/v1",
        "observed_at": "2026-12-07T00:00:00Z",
        "assets": list(assets),
    }


def test_valid_typed_rows():
    legacy = _asset(
        kind="dataset",
        id="SZLHOLDINGS/example-dataset",
        provenance_state="legacy_hint_unverified",
        status="SOURCE_REVIEW_REQUIRED",
        source={"repository": "szl-holdings/example", "commit": "c" * 40},
        producer_attestation=False,
    )
    no_hint = _asset(
        kind="space",
        id="SZLHOLDINGS/example-space",
        provenance_state="no_hint",
        status="UNKNOWN",
        source=None,
        producer_attestation=False,
    )
    assert _MODULE.validate_document(_document(_asset(), legacy, no_hint)) == []


def test_duplicate_typed_identity_is_rejected():
    errors = _MODULE.validate_document(_document(_asset(), _asset()))
    assert any("duplicate typed identity" in error for error in errors)


def test_unverified_rows_cannot_be_reconciled():
    row = _asset(
        provenance_state="legacy_hint_unverified",
        status="RECONCILED",
        producer_attestation=False,
    )
    errors = _MODULE.validate_document(_document(row))
    assert any("legacy_hint_unverified cannot be RECONCILED" in error for error in errors)


def test_producer_verified_requires_attestation_and_source():
    row = _asset(source=None, producer_attestation=False)
    errors = _MODULE.validate_document(_document(row))
    assert any("producer_verified requires source" in error for error in errors)
