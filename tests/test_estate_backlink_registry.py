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

    def test_archived_repository_is_kept_as_evidence_only(self):
        result = reg.analyze(REPOS, [art("models", "cosmos")], "t")
        entry, = result["entries"]
        self.assertEqual(entry["status"], "candidate")
        self.assertEqual(entry["proposed_repo"], "cosmos")
        self.assertTrue(entry["repo_archived"])
        self.assertFalse(reg.proposed_card_edits(result))

    def test_archived_backlink_survives_without_an_edit(self):
        result = reg.analyze(REPOS, [art("spaces", "old", "https://github.com/szl-holdings/cosmos")], "t")
        entry, = result["entries"]
        self.assertEqual(entry["status"], "linked")
        self.assertEqual(entry["current_specific_links"], ["cosmos"])
        self.assertTrue(entry["repo_archived"])
        self.assertFalse(reg.proposed_card_edits(result))

    def test_only_explicitly_active_targets_are_editable_in_old_snapshots(self):
        result = reg.analyze(REPOS, [art("models", "szl-khipu-1.5b")], "t")
        entry, = result["entries"]
        self.assertEqual(len(reg.proposed_card_edits(result)), 1)
        for unknown in (True, None, 0, "false"):
            entry["repo_archived"] = unknown
            self.assertEqual(reg.proposed_card_edits(result), [])
        del entry["repo_archived"]
        self.assertEqual(reg.proposed_card_edits(result), [])

    def test_missing_archive_state_is_not_an_active_source(self):
        repo = dict(REPOS[1])
        del repo["archived"]
        result = reg.analyze([repo], [art("models", "szl-khipu-1.5b")], "t")
        self.assertEqual(result["entries"][0]["status"], "candidate")
        self.assertIsNone(result["entries"][0]["repo_archived"])
        self.assertFalse(reg.proposed_card_edits(result))

    def test_failed_card_read_cannot_fabricate_a_missing_link(self):
        import unittest.mock as mock

        with mock.patch.object(reg, "_get", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                reg._text("https://huggingface.co/SZLHOLDINGS/fixture/raw/main/README.md")

    def test_confirmed_missing_readme_remains_empty(self):
        import unittest.mock as mock
        from urllib.error import HTTPError

        url = "https://api.github.com/repos/szl-holdings/fixture/readme"
        for code in (401, 403, 404, 429, 503):
            with mock.patch.object(reg, "_get", side_effect=HTTPError(url, code, "", {}, None)):
                if code == 404:
                    self.assertEqual(reg._text(url), "")
                else:
                    with self.assertRaises(HTTPError):
                        reg._text(url)

    def test_archived_candidate_does_not_displace_active_edit(self):
        result = reg.analyze(REPOS, [art("models", "cosmos", downloads=100),
                                     art("models", "szl-khipu-1.5b")], "t")
        edits = reg.proposed_card_edits(result, limit=1)
        self.assertEqual([e["repo"] for e in edits], ["szl-khipu"])
        self.assertNotIn("github.com/szl-holdings/cosmos", reg.render_markdown(result, "t"))

    def test_hf_card_uses_the_listed_revision(self):
        import unittest.mock as mock

        asset = dict(id="SZLHOLDINGS/fixture", sha="b" * 40, private=False)
        with mock.patch.object(reg, "_paged_json", side_effect=[[], [asset], [], []]), \
                mock.patch.object(reg, "_text", return_value="fixture") as read:
            snapshot = reg.fetch_inputs()
        read.assert_called_once_with("https://huggingface.co/SZLHOLDINGS/fixture/raw/" + "b" * 40 + "/README.md")
        self.assertEqual(snapshot["huggingface"][0]["sha"], "b" * 40)

    def test_missing_card_pin_halts_live_snapshot(self):
        import unittest.mock as mock

        with mock.patch.object(reg, "_paged_json", side_effect=[
                [], [dict(id="SZLHOLDINGS/fixture", private=False)], [], []]), \
                mock.patch.object(reg, "_text", return_value="fixture") as read:
            with self.assertRaises(ValueError):
                reg.fetch_inputs()
            read.assert_not_called()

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
