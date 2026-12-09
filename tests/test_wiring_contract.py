import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from inventory.wiring_contract import (
    AUTHORITY, ROLES, SIGNALS, SCOPE, build_receipt, classify, required_for,
)

REPO = "szl-holdings/example"
SHA = "a" * 40
BASE = {"ci_rollup": "PRESENT", "source_identity": "PRESENT"}


class WiringContractTests(unittest.TestCase):
    def test_unclassified_never_wired(self):
        self.assertEqual(classify(dict.fromkeys(SIGNALS, "PRESENT"))[0], "UNKNOWN")

    def test_lean_library_requires_no_deployment(self):
        self.assertEqual(classify({**BASE, "lean": "PRESENT"}, "LEAN_PROOF")[0], "WIRED")

    def test_python_library_requires_no_rust_or_hub(self):
        self.assertEqual(classify({**BASE, "python": "PRESENT"}, "PYTHON_LIBRARY")[0], "WIRED")

    def test_rust_kernel_requires_rust(self):
        self.assertEqual(classify(BASE, "RUST_KERNEL")[0], "UNKNOWN")

    def test_space_requires_runtime(self):
        self.assertEqual(classify({**BASE, "python": "PRESENT", "hf_linkage": "PRESENT"}, "HF_PYTHON_SPACE")[0], "UNKNOWN")

    def test_unavailable_required_not_wired(self):
        signals = {**BASE, "python": "PRESENT", "hf_linkage": "PRESENT", "runtime_identity": "UNAVAILABLE"}
        self.assertEqual(classify(signals, "HF_PYTHON_SPACE")[0], "UNKNOWN")

    def test_unknown_and_absent_both_reported(self):
        d, reasons = classify({**BASE, "hf_linkage": "ABSENT"}, "HF_PYTHON_SPACE")
        self.assertEqual(d, "UNKNOWN")
        self.assertTrue(any(r.startswith("missing_or_unavailable:") for r in reasons))
        self.assertIn("absent:hf_linkage", reasons)

    def test_optional_unavailable_does_not_override_role(self):
        self.assertEqual(classify({**BASE, "lean": "PRESENT", "pypi_linkage": "UNAVAILABLE"}, "LEAN_PROOF")[0], "WIRED")

    def test_failed_ci_not_wired_for_every_role(self):
        for role in ROLES:
            with self.subTest(role=role):
                signals = dict.fromkeys(SIGNALS, "PRESENT")
                signals["ci_rollup"] = "ABSENT"
                self.assertNotEqual(classify(signals, role)[0], "WIRED")

    def test_partial_missing_package_link(self):
        self.assertEqual(classify({**BASE, "python": "PRESENT", "pypi_linkage": "ABSENT"}, "PYTHON_PACKAGE")[0], "PARTIAL")

    def test_all_required_absent(self):
        self.assertEqual(classify(dict.fromkeys(SIGNALS, "ABSENT"), "PYTHON_LIBRARY")[0], "UNWIRED")

    def test_additional_requirement_cannot_remove_base(self):
        self.assertEqual(set(required_for("LEAN_PROOF", ["rust"])), {"ci_rollup", "source_identity", "lean", "rust"})
        self.assertEqual(classify({**BASE, "lean": "PRESENT"}, "LEAN_PROOF", ["rust"])[0], "UNKNOWN")

    def test_unknown_role(self):
        with self.assertRaisesRegex(ValueError, "INVALID_ROLE"):
            classify(BASE, "fake")

    def test_reject_unknown_signal_or_state(self):
        for signals in ({**BASE, "bogus": "PRESENT"}, {**BASE, "lean": "N/A"}):
            with self.assertRaises(ValueError):
                classify(signals, "LEAN_PROOF")

    def test_invalid_additional_requirements(self):
        for extra in (["bad"], ["rust", "rust"], "rust", [None]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                required_for("LEAN_PROOF", extra)

    def test_strict_commit_and_repo(self):
        for bad in ("deadbeef", "z"*40, "A"*40, "a"*41):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "INVALID_SOURCE_COMMIT"):
                build_receipt(REPO, bad, BASE)
        with self.assertRaisesRegex(ValueError, "INVALID_REPOSITORY"):
            build_receipt("other/example", SHA, BASE)

    def test_receipt_discloses_scope_and_retains_observations(self):
        row = build_receipt(REPO, SHA, {**BASE, "lean": "PRESENT"}, role="LEAN_PROOF")
        self.assertEqual(row["decision"], "WIRED")
        self.assertEqual(row["verification_scope"], SCOPE)
        self.assertEqual(row["authority"], AUTHORITY)
        self.assertEqual(row["signals"]["python"], "UNKNOWN")
        self.assertEqual(set(row["required_signals"]), {"ci_rollup", "source_identity", "lean"})

    def test_invalid_evidence(self):
        with self.assertRaisesRegex(ValueError, "INVALID_EVIDENCE"):
            build_receipt(REPO, SHA, BASE, evidence=["not an object"])

    def test_cli_exclusive_output_and_strict_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            source, target = root / "input.json", root / "receipt.json"
            source.write_text(json.dumps({"repo": REPO, "source_commit": SHA, "signals": BASE, "role": "GOVERNANCE"}))
            cli = [sys.executable, "-B", "-m", "inventory.wiring_contract", str(source), str(target)]
            self.assertEqual(subprocess.run(cli, capture_output=True).returncode, 0)
            original = target.read_bytes()
            self.assertNotEqual(subprocess.run(cli, capture_output=True).returncode, 0)
            self.assertEqual(target.read_bytes(), original)
            source.write_text('{"repo":"a","repo":"b"}')
            self.assertNotEqual(subprocess.run(cli, capture_output=True).returncode, 0)
            self.assertEqual(target.read_bytes(), original)

    def test_schema_roles_and_signals_match_code(self):
        schema = json.loads((pathlib.Path(__file__).resolve().parents[1] / "schemas/szl.repository-wiring.v1.schema.json").read_text())
        self.assertEqual(set(schema["properties"]["role"]["enum"]), set(ROLES))
        self.assertEqual(set(schema["properties"]["signals"]["required"]), set(SIGNALS))
        self.assertEqual(schema["properties"]["verification_scope"]["const"], SCOPE)
        row = build_receipt(REPO, SHA, BASE, role="GOVERNANCE")
        self.assertEqual(set(row), set(schema["required"]))


if __name__ == "__main__":
    unittest.main()
