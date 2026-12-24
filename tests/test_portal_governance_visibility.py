from __future__ import annotations

import json
import unittest
from pathlib import Path

from census.governance import evaluate_report

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "static" / "data.json"
ALLOWED_STATUSES = {"PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"}


class PortalGovernanceVisibilityTests(unittest.TestCase):
    """The portal renders governance.controls; the payload must keep them honest."""

    def setUp(self) -> None:
        self.report = json.loads(SNAPSHOT.read_text(encoding="utf-8"))

    def test_snapshot_carries_governance_controls_for_the_portal(self) -> None:
        governance = self.report.get("governance")
        self.assertIsInstance(governance, dict, "portal payload lost its governance block")
        controls = governance.get("controls")
        self.assertIsInstance(controls, list, "portal payload lost governance.controls")
        self.assertTrue(controls, "portal payload carries an empty control list")
        identifiers = [control.get("id") for control in controls]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        for control in controls:
            self.assertIn(control.get("status"), ALLOWED_STATUSES, control.get("id"))
            self.assertTrue(str(control.get("summary") or "").strip(), control.get("id"))

    def test_embedded_statuses_equal_recomputed_statuses(self) -> None:
        embedded = {
            control["id"]: control["status"]
            for control in self.report["governance"]["controls"]
        }
        recomputed = {
            control["id"]: control["status"]
            for control in evaluate_report(self.report)["controls"]
        }
        self.assertEqual(embedded, recomputed)

    def test_portal_projection_keeps_governance_recomputed(self) -> None:
        from census.report import project_public_report

        projected = project_public_report(self.report)
        controls = projected.get("governance", {}).get("controls")
        self.assertIsInstance(controls, list)
        self.assertTrue(controls)
        for control in controls:
            self.assertIn(control.get("status"), ALLOWED_STATUSES, control.get("id"))


if __name__ == "__main__":
    unittest.main()
