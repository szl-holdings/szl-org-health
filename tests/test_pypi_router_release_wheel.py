"""Exercise the generated Router verifier offline and require canonical audit parity."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from tests.test_pypi_publisher_mappings import (
    ALL_CANONICAL_PASS, GATE_BYTES, ORG, ReadbackHttp, canonical_statuses, gen, manifest_entry,
)
from tools.pypi_release_path_audit import audit_release_repo, audit_renderer, sha256

SPEC = "szl-router=.:pypi"
STEP = "      - name: Verify the Router reader from the staged distribution"
CHECKER_SHA = "1fd29a0eca66372cb44f9787ca63cad871d2a4b2d8cd47ca0d776c305e401106"


class RouterReleaseWheelTests(unittest.TestCase):
    def test_profile_is_narrow_and_precedes_both_uploads(self):
        for spec in (SPEC, " SZL.Router = . : pypi ; ", "szl_router=.:pypi"):
            text = gen.render(spec)
            self.assertLess(text.index("id: gate"), text.index(STEP))
            self.assertLess(text.index(STEP), text.index("- name: Upload release-gate receipt"))
            self.assertLess(text.index(STEP), text.index("- name: Upload distributions"))
            self.assertNotIn(STEP, text.split("\n  publish:\n")[1])
        self.assertNotIn(STEP, gen.render("other=.:pypi"))
        for spec in ("szl_router=.:other", "SZL.Router=sub:pypi", SPEC + ";other=.:pypi"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                gen.render(spec)

    def audit(self, text):
        http = ReadbackHttp("szl-router", text.encode())
        canonical = {"render": audit_renderer(gen.render), "gate_sha256": sha256(GATE_BYTES)}
        rows = []
        with contextlib.redirect_stdout(io.StringIO()):
            audit_release_repo(http, ORG, manifest_entry("szl-router"), canonical, rows, {})
        return {row["check"]: row for row in rows}

    def test_actual_audit_keeps_all_checks_and_classifies_invalid_specs(self):
        text = gen.render(SPEC)
        self.assertEqual(canonical_statuses(self.audit(text)), ALL_CANONICAL_PASS)
        for old, new in ((CHECKER_SHA, "a" * 64), (SPEC, "szl_router=sub:pypi"),
                         ("--no-index", "--no-input"), ("          check_staged_files()\n", "")):
            changed = text.replace(old, new)
            self.assertNotEqual(changed, text)
            self.assertEqual(self.audit(changed)["canonical:workflow"]["status"], "FAIL")

    def test_missing_or_empty_input_cannot_match_rejected_render(self):
        for text in ("", 'SZL_PACKAGES: ""', 'SZL_PACKAGES: "szl_router=sub:pypi"'):
            with self.subTest(text=text):
                self.assertEqual(self.audit(text)["canonical:workflow"]["status"], "FAIL")

    def run_negative(self, event, mutation):
        # Run the actual fixed Python body. Invalid inputs must refuse before
        # reaching the installed-wheel check. No checkout helper or network is needed.
        text = gen.render(SPEC)
        body = text.split("          python -I - <<'PYVERIFY'\n", 1)[1].split("          PYVERIFY\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage = root / ("dist" if event == "release" else "dist/szl-router")
            stage.mkdir(parents=True)
            wheel = stage / "szl_router-1.2.3-py3-none-any.whl"
            sdist = stage / "szl_router-1.2.3.tar.gz"
            wheel.write_bytes(b"synthetic wheel")
            sdist.write_bytes(b"synthetic sdist")
            files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (wheel, sdist)}
            receipt = {"package": "szl-router", "repository": "szl-holdings/szl-router",
                       "source_sha": "a" * 40, "run_id": "1", "event": event,
                       "environment": "pypi", "ref": "tag:v1.2.3", "files": files}
            checker = root / "scripts/check_installed_attempt_reader.py"
            checker.parent.mkdir()
            checker.write_text("raise AssertionError('unreviewed helper ran')", encoding="utf-8")
            if mutation == "receipt":
                receipt["source_sha"] = "b" * 40
            elif mutation == "wheel":
                wheel.write_bytes(b"modified wheel")
            elif mutation == "sdist":
                sdist.write_bytes(b"modified sdist")
            elif mutation == "misplaced":
                # A matching wheel elsewhere in dist must not satisfy this check.
                nested = root / "dist/stage-szl-router"
                nested.mkdir()
                wheel.rename(nested / wheel.name)
            elif mutation == "extra":
                (stage / "extra.whl").write_bytes(b"unexpected")
            (root / "release-gate.json").write_text(json.dumps([receipt]), encoding="utf-8")
            result = subprocess.run([sys.executable, "-I", "-"], input=textwrap.dedent(body), cwd=root,
                                    env=dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_SHA="a" * 40,
                                             GITHUB_RUN_ID="1", GITHUB_REF_TYPE="tag", GITHUB_REF_NAME="v1.2.3"),
                                    capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            return result.stderr

    def test_rejects_mutations_at_the_staged_artifact_boundary(self):
        for event in ("pull_request", "push", "release"):
            for mutation, reason in (("receipt", "receipt does not match"), ("wheel", "differ from"),
                                     ("sdist", "differ from"), ("extra", "too many values"),
                                     ("misplaced", "not enough values"), ("checker", "reviewed bytes")):
                with self.subTest(event=event, mutation=mutation):
                    self.assertIn(reason, self.run_negative(event, mutation))


if __name__ == "__main__":
    unittest.main()
