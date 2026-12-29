"""A complete visible listing is not proof of complete owned inventory."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from census import github, governance


class CensusInventoryCompletenessTests(unittest.TestCase):
    def collect(self, metadata, observed=2):
        rows = [{"name": f"fixture-{i}", "full_name": f"szl-holdings/fixture-{i}"}
                for i in range(observed)]

        def repo(row, **_kwargs):
            return row["name"], {"archived": False, "ci": "unknown",
                                 "classification": "unclassified"}

        with patch.object(github, "github_headers", return_value={}), \
             patch.object(github, "discover_repositories", return_value=(rows, metadata, None)), \
             patch.object(github, "_repo_census", side_effect=repo), \
             patch.object(github, "_all_alerts", return_value=([], None)), \
             patch.object(github, "gh", return_value=(None, "fixture-unavailable")):
            data = github.collect_github(request_timeout=1, retries=0)
        verdict = governance._github_inventory(
            {"sources": {"github": {"ok": True, "data": data}}}, {})
        return data, verdict

    def test_short_listing_cannot_pass_inventory(self):
        data, verdict = self.collect({"public_repos": 352, "owned_private_repos": 52}, 401)
        self.assertFalse(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "UNKNOWN")
        # Keep useful observed evidence; do not replace it with the fallback list.
        self.assertEqual(data["summary"]["total"], 401)
        self.assertEqual(data["discovery"]["scope"], "organization-api")

    def test_owned_match_passes_with_aggregate_provenance(self):
        data, verdict = self.collect({"public_repos": 1, "owned_private_repos": 1})
        self.assertTrue(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "PASS")
        reconciliation = data["discovery"]["inventory_reconciliation"]
        self.assertEqual(reconciliation, {
            "state": "MATCHED", "observed_repository_count": 2,
            "expected_owned_repository_count": 2,
            "counter": "public_repos+owned_private_repos",
        })

    def test_quota_match_cannot_override_owned_mismatch(self):
        data, verdict = self.collect({"public_repos": 1, "owned_private_repos": 2,
                                      "total_private_repos": 1})
        self.assertFalse(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "UNKNOWN")

    def test_quota_only_match_does_not_prove_owned_completeness(self):
        data, verdict = self.collect({"public_repos": 1, "total_private_repos": 1})
        self.assertFalse(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "UNKNOWN")

    def test_missing_or_malformed_owned_counts_remain_unknown(self):
        for field in ("public_repos", "owned_private_repos"):
            for value in (None, True, False, -1, "1", 1.0):
                with self.subTest(field=field, value=value):
                    metadata = {"public_repos": 1, "owned_private_repos": 1, field: value}
                    data, verdict = self.collect(metadata)
                    self.assertFalse(data["discovery"]["complete"])
                    self.assertEqual(verdict["status"], "UNKNOWN")

    def test_extra_listing_also_cannot_pass(self):
        data, verdict = self.collect({"public_repos": 0, "owned_private_repos": 1})
        self.assertFalse(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "UNKNOWN")

    def test_empty_owned_estate_requires_observed_zero_counters(self):
        data, verdict = self.collect({"public_repos": 0, "owned_private_repos": 0}, 0)
        self.assertTrue(data["discovery"]["complete"])
        self.assertEqual(verdict["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
