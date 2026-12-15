"""Contract tests for tools/estate_backlink_registry.py (offline, no network)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import estate_backlink_registry as reg  # noqa: E402

REPOS = [
    {"name": "szl-forge", "archived": False, "description": "", "homepage": "", "readme": ""},
    {"name": "szl-khipu", "archived": False, "description": "", "homepage": "https://huggingface.co/SZLHOLDINGS/szl-khipu-1.5b", "readme": ""},
    {"name": "szl-brand", "archived": False, "description": "", "homepage": "", "readme": ""},
    {"name": "cosmos", "archived": True, "description": "", "homepage": "", "readme": ""},
]


def art(kind, name, card="", downloads=0):
    return {"kind": kind, "id": f"SZLHOLDINGS/{name}", "downloads": downloads, "likes": 0, "card": card}


class BacklinkRegistryTests(unittest.TestCase):
    def run_reg(self, hf):
        return {e["artifact"].split("/")[1]: e for e in reg.analyze(REPOS, hf, "2026-12-15T00:00Z")["entries"]}

    def test_generic_link_is_not_a_specific_backlink(self):
        e = self.run_reg([art("models", "x", "see https://github.com/szl-holdings/szl-brand")])["x"]
        self.assertEqual(e["status"], "unmapped")
        self.assertEqual(e["current_generic_links"], ["szl-brand"])

    def test_existing_specific_link_is_kept(self):
        e = self.run_reg([art("models", "m", "https://github.com/szl-holdings/szl-forge")])["m"]
        self.assertEqual((e["status"], e["proposed_repo"]), ("linked", "szl-forge"))

    def test_homepage_forward_link_is_high_confidence(self):
        e = self.run_reg([art("models", "szl-khipu-1.5b")])["szl-khipu-1.5b"]
        self.assertEqual((e["status"], e["proposed_repo"], e["confidence"]), ("proposed", "szl-khipu", "high"))

    def test_gguf_variant_inherits_parent_link(self):
        hf = [art("models", "foo", "https://github.com/szl-holdings/szl-forge"), art("models", "foo-GGUF")]
        e = self.run_reg(hf)["foo-GGUF"]
        self.assertEqual((e["status"], e["proposed_repo"]), ("proposed", "szl-forge"))

    def test_no_evidence_means_unmapped(self):
        e = self.run_reg([art("datasets", "zzz-unrelated")])["zzz-unrelated"]
        self.assertEqual((e["status"], e["proposed_repo"]), ("unmapped", None))

    def test_low_evidence_is_candidate_not_proposal(self):
        reg_out = reg.analyze(REPOS, [art("datasets", "forge-notes-v1")], "t")
        self.assertEqual(reg_out["entries"][0]["status"], "candidate")
        self.assertEqual(reg.proposed_card_edits(reg_out), [])

    def test_cli_offline_replay_writes_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            snap = Path(d) / "snap"
            snap.mkdir()
            (snap / "snapshot.json").write_text(json.dumps({"generated_utc": "t", "github": REPOS, "huggingface": [art("models", "szl-khipu-1.5b")]}))
            out = Path(d) / "out"
            self.assertEqual(reg.main(["--snapshot", str(snap), "--out-dir", str(out), "--stamp", "t1"]), 0)
            data = json.loads((out / "backlink_registry_t1.json").read_text())
            self.assertEqual(data["schema"], reg.SCHEMA)
            self.assertTrue((out / "BACKLINK_REGISTRY_t1.md").read_text().startswith("# HF -> GitHub"))


if __name__ == "__main__":
    unittest.main()
