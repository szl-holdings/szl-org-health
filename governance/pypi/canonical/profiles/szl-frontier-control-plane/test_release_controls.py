"""Offline tests for pre-publication decisions. No live approvals or upload."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import szl_owner_review as owner
import szl_release_policy as policy
from szl_reproducibility_gate import digests

SHA = "a" * 40
TAG = "v0.6.4"


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.dist = root / "dist"
        self.dist.mkdir()
        self.wheel = self.dist / "szl_frontier_control_plane-0.6.4-py3-none-any.whl"
        self.wheel.write_bytes(b"wheel")
        (self.dist / "szl_frontier_control_plane-0.6.4.tar.gz").write_bytes(b"source")
        self.files = digests(self.dist, TAG[1:])
        self.approval = {
            "state": "approved",
            "user": {"login": owner.OWNER, "id": owner.OWNER_ID},
            "environments": [{"id": owner.ENVIRONMENT_ID, "name": "pypi"}],
        }
        event = root / "event.json"
        event.write_text(json.dumps({"release": {"id": 9}}))
        env = patch.dict(
            os.environ,
            GITHUB_OUTPUT=str(root / "output"),
            VERSION=TAG[1:],
            GITHUB_EVENT_PATH=str(event),
        )
        env.start()
        self.addCleanup(env.stop)

    def test_approved_exact_bytes(self):
        owner.check([self.approval], self.files, self.dist, "1")

    def test_no_review_bypass_or_reuse(self):
        for reviews in (
            [],
            [dict(self.approval, state="rejected")],
            [dict(self.approval, user={"login": "other", "id": 1})],
            [dict(self.approval, environments=[])],
            [self.approval] * 2,
        ):
            with self.assertRaises(ValueError):
                owner.check(reviews, self.files, self.dist, "1")
        with self.assertRaises(ValueError):
            owner.check([self.approval], self.files, self.dist, "2")

    def test_changed_bytes_and_extra_file(self):
        self.wheel.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            owner.check([self.approval], self.files, self.dist, "1")
        (self.dist / "other").touch()
        with self.assertRaises(ValueError):
            digests(self.dist, TAG[1:])

    def test_immutable_same_release_only(self):
        release = {
            "id": 9,
            "immutable": True,
            "draft": False,
            "prerelease": False,
            "tag_name": TAG,
        }
        with patch.object(policy, "api", side_effect=[{"sha": SHA}, release]):
            policy.release_identity(SHA, TAG, "verify")
        for change in (
            {"immutable": False},
            {"id": 8},
            {"draft": True},
            {"prerelease": True},
        ):
            with (
                patch.object(
                    policy, "api", side_effect=[{"sha": SHA}, release | change]
                ),
                self.assertRaises(ValueError),
            ):
                policy.release_identity(SHA, TAG, "verify")

    def test_moved_tag_or_old_main(self):
        for responses in ([{"sha": "b" * 40}], [{"sha": SHA}, {"sha": "b" * 40}]):
            with (
                patch.object(policy, "api", side_effect=responses),
                self.assertRaises(ValueError),
            ):
                policy.release_identity(SHA, TAG, "draft")

    def test_checks_are_commit_specific_and_latest(self):
        runs = [
            {
                "id": i,
                "path": f".github/workflows/{name}.yml",
                "run_attempt": 1,
                "event": "push",
                "head_branch": "main",
                "head_sha": SHA,
                "conclusion": "success",
            }
            for i, name in enumerate(policy.WORKFLOWS)
        ]
        self.assertEqual(set(policy.check_runs(runs, SHA)), policy.WORKFLOWS)
        for invalid in (
            runs[:-1],
            runs + [dict(runs[0], id=100, conclusion="failure")],
            [dict(r, head_branch="other") for r in runs],
            [dict(r, head_sha="b" * 40) for r in runs],
        ):
            with self.assertRaises(ValueError):
                policy.check_runs(invalid, SHA)

    def test_receipt_must_bind_current_artifacts_and_sbom(self):
        from contextlib import chdir

        with (
            chdir(self.dist.parent),
            patch.dict(os.environ, GITHUB_REF_NAME=TAG, GITHUB_SHA=SHA),
            patch.object(policy, "release_identity"),
            patch.object(policy, "main_evidence", return_value={}),
        ):
            Path("docs").mkdir()
            Path("docs/pypi-release.md").write_text("rollback")
            policy.SBOM.write_bytes(b"sbom")
            gate = {"files": self.files, "source_sha": SHA, "version": TAG[1:]}
            Path("release-gate.json").write_text(json.dumps([gate]))
            policy.main("draft")
            Path("signed").mkdir()
            attached = Path("signed") / policy.MANIFEST
            attached.write_bytes(policy.MANIFEST.read_bytes())
            (Path("signed") / policy.SBOM).write_bytes(policy.SBOM.read_bytes())
            policy.main("verify")
            for field in ("tag", "head_sha", "files", "sbom_sha256", "rollback_sha256"):
                receipt = json.loads(policy.MANIFEST.read_bytes())
                receipt[field] = "stale"
                attached.write_text(json.dumps(receipt))
                with self.assertRaises(ValueError):
                    policy.main("verify")
            attached.write_bytes(policy.MANIFEST.read_bytes())
            (Path("signed") / policy.SBOM).write_bytes(b"changed")
            with self.assertRaises(ValueError):
                policy.main("verify")


if __name__ == "__main__":
    unittest.main()
