"""Offline contract-integrity checks for public Space readiness dispatch."""
import ast
from pathlib import Path
import unittest
from unittest.mock import patch

from census import space_readiness as readiness

SOURCE = Path(readiness.__file__).read_text(encoding="utf-8")


class ContractRegistryUniquenessTests(unittest.TestCase):
    def test_contracts_have_no_duplicate_literal_keys(self):
        module = ast.parse(SOURCE)
        assignments = [
            n.value for n in module.body if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "CONTRACTS" for t in n.targets)
        ]
        self.assertTrue(len(assignments) == 1 and isinstance(assignments[0], ast.Dict))
        keys = [ast.literal_eval(k) for k in assignments[0].keys]
        self.assertEqual(
            len(keys),
            len(set(keys)),
            "duplicate keys silently overwrite readiness contracts",
        )

    def test_effective_anatomy_router_contracts_and_allowlist(self):
        self.assertEqual(
            readiness.CONTRACTS["SZLHOLDINGS/anatomy"],
            ("/evidence", "RELEASE_EVIDENCE"),
        )
        self.assertEqual(
            readiness.CONTRACTS["SZLHOLDINGS/szl-router-control"],
            ("/readyz/inference", "INFERENCE_CONFIGURATION"),
        )
        self.assertIn(
            ("szlholdings-anatomy.hf.space", "/evidence"),
            readiness.VERTICAL_GET_PATHS,
        )
        self.assertIn(
            ("szlholdings-anatomy.hf.space", "/version"),
            readiness.VERTICAL_GET_PATHS,
        )
        self.assertNotIn(
            ("szlholdings-anatomy.hf.space", "/api/anatomy/v1/frontier/status"),
            readiness.VERTICAL_GET_PATHS,
        )

    def test_critical_dispatch_and_provider_hold_do_not_make_network_calls(self):
        for repo_id in ["SZLHOLDINGS/anatomy", "SZLHOLDINGS/szl-router-control"]:
            with self.subTest(repo_id=repo_id):
                calls = []
                sentinel = {"readiness_state": "TEST_SENTINEL"}

                def fake_critical(root_url, got_id, route, scope, item, source_binding):
                    calls.append((root_url, got_id, route, scope))
                    return sentinel

                def fail_legacy(*_args, **_kwargs):
                    raise AssertionError("legacy or network call reached")

                with patch.object(readiness, "_critical_vertical", fake_critical), \
                        patch.object(readiness, "_anatomy", fail_legacy), \
                        patch.object(readiness, "_router_inference", fail_legacy), \
                        patch.object(readiness, "request_json", fail_legacy), \
                        patch.object(readiness, "request_bytes", fail_legacy):
                    valid_sha = "a" * 40
                    item = {
                        "id": repo_id,
                        "private": False,
                        "sha": valid_sha,
                        "runtime": {"stage": "RUNNING", "sha": valid_sha},
                    }
                    root_url = "https://" + readiness.VERTICAL_ORIGINS[repo_id]
                    self.assertIs(
                        readiness.collect_space_readiness(item, root_url, {}),
                        sentinel,
                    )
                    self.assertEqual(
                        calls,
                        [(root_url, repo_id, *readiness.CONTRACTS[repo_id])],
                    )
                    item["runtime"] = {"stage": "PAUSED", "sha": "b" * 40}
                    held = readiness.collect_space_readiness(item, root_url, {})
                    self.assertEqual(held["readiness_state"], "NOT_READY")
                    self.assertEqual(held["readiness_reason"], "PROVIDER_NOT_RUNNING")
                    self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
