import unittest

from inventory.wiring_contract import build_receipt, classify


class WiringContractTests(unittest.TestCase):
    def test_unknown_never_becomes_wired(self):
        decision, reasons = classify({
            "ci_rollup": "PRESENT",
            "source_identity": "PRESENT",
            "runtime_identity": "UNKNOWN",
            "hf_linkage": "PRESENT",
            "pypi_linkage": "ABSENT",
            "cloudflare_linkage": "ABSENT",
            "python": "PRESENT",
            "rust": "ABSENT",
            "lean": "ABSENT",
            "coffeescript": "ABSENT",
            "material_frontend": "ABSENT",
        })
        self.assertEqual(decision, "UNKNOWN")
        self.assertTrue(any(reason.startswith("missing_or_unavailable:") for reason in reasons))

    def test_all_required_signals_and_ci_are_wired(self):
        signals = {key: "PRESENT" for key in (
            "ci_rollup", "source_identity", "runtime_identity", "hf_linkage",
            "pypi_linkage", "cloudflare_linkage", "python", "rust", "lean",
            "coffeescript", "material_frontend",
        )}
        self.assertEqual(classify(signals), ("WIRED", ["all_required_signals_present"]))

    def test_partial_is_not_green(self):
        signals = {key: "ABSENT" for key in (
            "ci_rollup", "source_identity", "runtime_identity", "hf_linkage",
            "pypi_linkage", "cloudflare_linkage", "python", "rust", "lean",
            "coffeescript", "material_frontend",
        )}
        signals["python"] = "PRESENT"
        decision, _ = classify(signals)
        self.assertEqual(decision, "PARTIAL")

    def test_receipt_requires_exact_commit(self):
        with self.assertRaises(ValueError):
            build_receipt("szl-holdings/example", "deadbeef", {})


if __name__ == "__main__":
    unittest.main()
