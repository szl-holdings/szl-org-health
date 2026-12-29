"""Owner-reviewed release profile for szl-frontier-control-plane: byte-audited, never a loosened default.

No network, no publishing. The real profile bytes under governance/pypi/canonical/profiles/ are exercised
against a fake HTTP layer; the default canonical audit for every other package must stay exactly as it was.
"""

from __future__ import annotations

import copy
import hashlib
import io
import os
import json
import re
import shutil
import tempfile
import textwrap
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.test_pypi_release_path_audit import CANONICAL_COMMIT, contents_payload
from tools.pypi_release_path_audit import GH_API, audit_release_repo, load_release_profiles, norm, sha256

ROOT = Path(__file__).resolve().parents[1]
CANON = ROOT / "governance/pypi/canonical"
PROFILE_DIR = CANON / "profiles/szl-frontier-control-plane"
ORG, PACKAGE, REPO = "szl-holdings", "szl-frontier-control-plane", "szl-frontier"
PROFILE = json.loads((PROFILE_DIR / "profile.json").read_text(encoding="utf-8"))
WORKFLOW = PROFILE["workflow"]
GATE = PROFILE["gate"]


def profile_bytes() -> dict[str, bytes]:
    return {rel: (PROFILE_DIR / entry["file"]).read_bytes() for rel, entry in PROFILE["files"].items()}


class ContentsOnlyHttp:
    """Serves immutable Contents responses; every other endpoint is not found."""

    def __init__(self, files: dict[str, bytes], repo: str = REPO):
        self.repo = repo
        self.files = files

    def get(self, url: str, accept: str | None = None, raw: bool = False):
        base = f"{GH_API}/repos/{ORG}/{self.repo}"
        if url == base:
            return 200, {"full_name": f"{ORG}/{self.repo}", "default_branch": "main"}
        if url == f"{base}/git/ref/heads/main":
            return 200, {"ref": "refs/heads/main", "object": {"type": "commit", "sha": CANONICAL_COMMIT}}
        prefix, suffix = f"{base}/contents/", f"?ref={CANONICAL_COMMIT}"
        if url.startswith(prefix) and url.endswith(suffix):
            path = url[len(prefix):-len(suffix)]
            if path in self.files:
                return 200, contents_payload(path, self.files[path])
        return 404, None


def canon_with(profiles: dict | None) -> dict:
    default_gate = (CANON / "szl_pypi_release_gate.py").read_bytes()
    canon = {
        "render": lambda spec: f'SZL_PACKAGES: "{spec}"\n',
        "gate_sha256": sha256(default_gate),
    }
    if profiles is not None:
        canon["profiles"] = profiles
    return canon


def audit(files: dict[str, bytes], canon: dict, *, name: str = PACKAGE, repo: str = REPO) -> dict[str, dict]:
    results: list[dict] = []
    with redirect_stdout(io.StringIO()):
        audit_release_repo(
            ContentsOnlyHttp(files, repo), ORG,
            {"name": name, "repo": repo, "status": "published", "github_environment": "pypi"},
            canon, results, {},
        )
    return {row["check"]: row for row in results if row["check"].startswith("canonical:")}


REAL_PROFILES = load_release_profiles(CANON)


class ProfileLoadingTests(unittest.TestCase):
    def test_real_profile_is_pinned_and_scoped(self):
        self.assertEqual(list(REAL_PROFILES), [norm(PACKAGE)])
        self.assertEqual((PROFILE["package"], PROFILE["repo"], PROFILE["environment"]), (PACKAGE, REPO, "pypi"))
        self.assertEqual(PROFILE["profile"], "szl-frontier-owner-reviewed-v2")
        self.assertEqual(PROFILE["source"]["commit"], "f6f69c90559e2c17fa3333fafb235ace4a1b580e")
        self.assertEqual(PROFILE["source"]["pull_requests"], [401, 402, 424])
        self.assertEqual(
            sorted(PROFILE["files"]),
            sorted([
                ".github/workflows/publish-pypi.yml",
                ".github/workflows/release-sign.yml",
                ".github/scripts/szl_pypi_release_gate.py",
                ".github/scripts/szl_reproducibility_gate.py",
                ".github/scripts/szl_verify_pypi_provenance.py",
                ".github/scripts/szl_release_policy.py",
                ".github/scripts/szl_owner_review.py",
                ".github/scripts/test_release_controls.py",
            ]),
        )

    def _copy(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        tmp = tempfile.TemporaryDirectory()
        canon = Path(tmp.name) / "canonical"
        shutil.copytree(CANON / "profiles", canon / "profiles")
        return tmp, canon

    def test_edited_file_without_repin_is_rejected(self):
        tmp, canon = self._copy()
        with tmp:
            target = canon / "profiles" / PACKAGE / "szl_owner_review.py"
            target.write_bytes(target.read_bytes() + b"# loosened\n")
            with self.assertRaisesRegex(ValueError, "do not match the pinned sha256"):
                load_release_profiles(canon)

    def test_unlisted_extra_file_is_rejected(self):
        tmp, canon = self._copy()
        with tmp:
            (canon / "profiles" / PACKAGE / "extra.py").write_text("print(1)\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match its file list"):
                load_release_profiles(canon)

    def test_profile_directory_must_name_its_package(self):
        tmp, canon = self._copy()
        with tmp:
            (canon / "profiles" / PACKAGE).rename(canon / "profiles" / "other-package")
            with self.assertRaisesRegex(ValueError, "not a valid release profile"):
                load_release_profiles(canon)

    def test_workflow_and_gate_must_be_admitted_files(self):
        tmp, canon = self._copy()
        with tmp:
            path = canon / "profiles" / PACKAGE / "profile.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            del data["files"][".github/scripts/szl_pypi_release_gate.py"]
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not an admitted profile file"):
                load_release_profiles(canon)

    def test_profile_bytes_are_lf_only(self):
        for rel, body in profile_bytes().items():
            with self.subTest(rel=rel):
                self.assertNotIn(b"\r", body)


class ProfileAuditTests(unittest.TestCase):
    def test_exact_profile_bytes_pass_every_canonical_row(self):
        rows = audit(profile_bytes(), canon_with(REAL_PROFILES))
        self.assertEqual({r["status"] for r in rows.values()}, {"PASS"}, rows)
        self.assertEqual(
            set(rows),
            {"canonical:workflow", "canonical:gate", "canonical:workflow-declares-package",
             "canonical:workflow-environment"}
            | {f"canonical:profile-file:{rel}" for rel in PROFILE["files"] if rel not in (WORKFLOW, GATE)},
        )

    def test_same_repo_without_the_profile_fails_as_before(self):
        rows = audit(profile_bytes(), canon_with(None))
        self.assertEqual(rows["canonical:workflow"]["status"], "FAIL")
        self.assertEqual(rows["canonical:gate"]["status"], "FAIL")
        self.assertEqual(rows["canonical:workflow-declares-package"]["status"], "FAIL")
        self.assertEqual(rows["canonical:workflow-environment"]["status"], "UNKNOWN")
        self.assertFalse(any(k.startswith("canonical:profile-file:") for k in rows))

    def test_one_byte_of_drift_in_any_profile_file_fails_its_row(self):
        for rel in PROFILE["files"]:
            with self.subTest(rel=rel):
                files = profile_bytes()
                files[rel] += b"\n"
                rows = audit(files, canon_with(REAL_PROFILES))
                label = {WORKFLOW: "canonical:workflow", GATE: "canonical:gate"}.get(rel, f"canonical:profile-file:{rel}")
                self.assertEqual(rows[label]["status"], "FAIL")
                others = {k: v["status"] for k, v in rows.items() if k != label and k != "canonical:workflow-declares-package"}
                self.assertEqual(set(others.values()), {"PASS"}, others)

    def test_missing_profile_file_is_unknown_never_pass(self):
        files = profile_bytes()
        del files[".github/scripts/szl_owner_review.py"]
        rows = audit(files, canon_with(REAL_PROFILES))
        self.assertEqual(rows["canonical:profile-file:.github/scripts/szl_owner_review.py"]["status"], "UNKNOWN")

    def test_default_gate_does_not_satisfy_the_profile(self):
        files = profile_bytes()
        files[GATE] = (CANON / "szl_pypi_release_gate.py").read_bytes()
        self.assertEqual(audit(files, canon_with(REAL_PROFILES))["canonical:gate"]["status"], "FAIL")

    def test_profile_gate_does_not_satisfy_the_default_audit(self):
        rows = audit({WORKFLOW: b'SZL_PACKAGES: "other=.:pypi"\n', GATE: profile_bytes()[GATE]},
                     canon_with(REAL_PROFILES), name="other", repo="other-repo")
        self.assertEqual(rows["canonical:gate"]["status"], "FAIL")

    def test_profile_is_bound_to_its_repository(self):
        # the same package name served from a different repository gets the default audit, not the profile
        rows = audit(profile_bytes(), canon_with(REAL_PROFILES), repo="fork-of-frontier")
        self.assertEqual(rows["canonical:workflow"]["status"], "FAIL")
        self.assertEqual(rows["canonical:gate"]["status"], "FAIL")
        self.assertFalse(any(k.startswith("canonical:profile-file:") for k in rows))

    def test_other_packages_keep_the_default_canonical_audit(self):
        rows = audit({WORKFLOW: b'SZL_PACKAGES: "other=.:pypi"\n', GATE: (CANON / "szl_pypi_release_gate.py").read_bytes()},
                     canon_with(REAL_PROFILES), name="other", repo="other-repo")
        self.assertEqual({r["status"] for r in rows.values()}, {"PASS"}, rows)
        self.assertFalse(any(k.startswith("canonical:profile-file:") for k in rows))

    def test_package_and_environment_come_from_the_observed_workflow(self):
        files = profile_bytes()
        files[WORKFLOW] = files[WORKFLOW].replace(b"pypi.org/project/szl-frontier-control-plane/", b"pypi.org/project/someone-else/")
        rows = audit(files, canon_with(REAL_PROFILES))
        self.assertEqual(rows["canonical:workflow-declares-package"]["status"], "FAIL")
        self.assertEqual(rows["canonical:workflow"]["status"], "FAIL")
        files = profile_bytes()
        files[WORKFLOW] = files[WORKFLOW].replace(b"      name: pypi\n", b"      name: staging\n", 1)
        rows = audit(files, canon_with(REAL_PROFILES))
        self.assertEqual(rows["canonical:workflow-environment"]["status"], "FAIL")
        self.assertEqual(rows["canonical:workflow"]["status"], "FAIL")

    def test_default_canonical_audit_surface_is_unchanged(self):
        # without any profile in canon the function behaves exactly as the pre-profile audit
        rows = audit({WORKFLOW: b'SZL_PACKAGES: "szl-frontier-control-plane=.:pypi"\n', GATE: (CANON / "szl_pypi_release_gate.py").read_bytes()},
                     canon_with(None))
        self.assertEqual({r["status"] for r in rows.values()}, {"PASS"}, rows)


class ProfileContractTests(unittest.TestCase):
    """Independent expectations: the pinned bytes must themselves carry the controls the profile claims."""

    @classmethod
    def setUpClass(cls):
        files = profile_bytes()
        cls.publish = files[WORKFLOW].decode("utf-8")
        cls.sign = files[".github/workflows/release-sign.yml"].decode("utf-8")
        cls.owner = files[".github/scripts/szl_owner_review.py"].decode("utf-8")
        cls.policy = files[".github/scripts/szl_release_policy.py"].decode("utf-8")
        cls.reproducibility = files[".github/scripts/szl_reproducibility_gate.py"].decode("utf-8")

    def job(self, text: str, name: str) -> str:
        match = re.search(rf"^  {name}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, re.S | re.M)
        self.assertIsNotNone(match, name)
        return match.group(1)

    def test_every_action_is_pinned_to_a_full_commit(self):
        for text in (self.publish, self.sign):
            uses = re.findall(r"^\s*(?:- )?uses: (\S+)", text, re.M)
            self.assertTrue(uses)
            for ref in uses:
                self.assertRegex(ref, r"@[0-9a-f]{40}$")

    def test_no_token_secret_and_no_manual_or_untrusted_trigger_on_publish(self):
        self.assertNotRegex(self.publish + self.sign, r"secrets\.|PYPI_API_TOKEN|PYPI_TOKEN|password:")
        self.assertNotIn("workflow_dispatch", self.publish)
        self.assertNotIn("pull_request_target", self.publish + self.sign)
        self.assertTrue(self.publish.startswith("name: publish to PyPI\n"))
        self.assertIn("\npermissions: {}\n", self.publish)
        self.assertIn("\npermissions: {}\n", self.sign)

    def test_only_the_publish_job_gets_oidc_and_it_is_release_only_in_the_pypi_environment(self):
        self.assertEqual(self.publish.count("id-token: write"), 1)
        publish = self.job(self.publish, "publish")
        self.assertIn("id-token: write", publish)
        self.assertIn("if: github.event_name == 'release'", publish)
        self.assertRegex(publish, r"environment:\n      name: pypi\n")
        for needle in ("attestations: true", "skip-existing: false", "verify-metadata: true"):
            self.assertIn(needle, publish)

    def test_publish_requires_owner_review_before_uploading(self):
        publish = self.job(self.publish, "publish")
        review = publish.index("szl_owner_review.py")
        self.assertLess(review, publish.index("Publish to PyPI"))
        self.assertLess(review, publish.index("sign-blob"))
        self.assertIn("approvals", publish)
        self.assertIn('OWNER = "stephenlutar2-hash"', self.owner)
        self.assertIn('if attempt != "1"', self.owner)
        self.assertIn("Missing unambiguous owner deployment approval", self.owner)
        self.assertIn("Downloaded bytes differ from signed hashes", self.owner)

    def test_build_verifies_the_signed_release_manifest_before_exposing_dists(self):
        build = self.job(self.publish, "build")
        self.assertIn("cosign verify-blob", build)
        self.assertIn("release-sign.yml@refs/tags/$GITHUB_REF_NAME", build)
        self.assertIn("https://token.actions.githubusercontent.com", build)
        self.assertLess(build.index("cosign verify-blob"), build.index("szl_release_policy.py verify"))
        self.assertLess(build.index("szl_release_policy.py verify"), build.index("Upload distributions (release only)"))
        self.assertIn("gh release download", build)
        self.assertIn('"publish-pypi"', self.policy)
        self.assertIn("Missing or unsuccessful main workflows", self.policy)

    def test_release_is_signed_and_staged_as_a_draft(self):
        release = self.job(self.sign, "release")
        self.assertIn("cosign sign-blob", release)
        self.assertIn("cosign verify-blob", release)
        self.assertIn("--draft", release)
        self.assertEqual(self.sign.count("contents: write"), 1)
        self.assertEqual(self.sign.count("id-token: write"), 1)
        self.assertIn("contents: write", release)
        self.assertNotIn("contents: write", self.job(self.sign, "prepare"))
        self.assertIn("refs/tags/v[0-9]+", self.sign)

    def test_post_publish_provenance_verification_runs_after_publish(self):
        verify = self.job(self.publish, "verify_pypi_provenance")
        self.assertIn("needs: [build, publish]", verify)
        self.assertIn("needs.publish.result == 'success'", verify)
        self.assertIn("szl_verify_pypi_provenance.py", verify)
        self.assertIn("if-no-files-found: error", verify)

    def test_build_is_reproducible_twice_and_gated(self):
        build = self.job(self.publish, "build")
        self.assertIn("szl_reproducibility_gate.py", build)
        self.assertIn("reproducibility-receipt", build)
        self.assertIn("release-gate-receipt", build)
        self.assertIn("test_release_controls.py", build)


class ProfileDistributionBindingTests(unittest.TestCase):
    """Exercise the admitted inline guards with synthetic files and mocked HTTP."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.workflow = profile_bytes()[WORKFLOW].decode("utf-8")
        self.bodies = {
            "example-1.0.0-py3-none-any.whl": b"synthetic wheel bytes\n",
            "example-1.0.0.tar.gz": b"synthetic source bytes\n",
        }
        self.expected = {name: hashlib.sha256(body).hexdigest() for name, body in self.bodies.items()}
        self.sizes = {name: {"sha256": self.expected[name], "size": len(body)}
                      for name, body in self.bodies.items()}
        (self.directory / "dist").mkdir()
        (self.directory / "gate").mkdir()
        for name, body in self.bodies.items():
            (self.directory / "dist" / name).write_bytes(body)
        self.write_json("release-gate.json", [{"files": self.expected}])
        self.write_json("gate/release-gate.json", [{"files": self.expected, "file_sizes": self.sizes}])
        self.write_json("pypi-provenance.json", {"schema": "synthetic-verified-provenance/v1"})

    def write_json(self, path, value):
        (self.directory / path).write_text(json.dumps(value), encoding="utf-8")

    def step(self, name):
        marker = f"      - name: {name}\n"
        self.assertEqual(self.workflow.count(marker), 1, name)
        return self.workflow.split(marker, 1)[1].split("\n      - ", 1)[0]

    def run_python_step(self, name):
        block = self.step(name)
        match = re.search(r"^          python -I - <<'PY'\n(.*?)^          PY$", block, re.M | re.S)
        self.assertIsNotNone(match, name)
        code = compile(textwrap.dedent(match.group(1)), f"<admitted profile: {name}>", "exec")
        with chdir(self.directory), redirect_stdout(io.StringIO()), patch.dict(
            os.environ, {"EXPECTED_FILES": json.dumps(self.expected), "VERSION": "1.0.0"}, clear=True
        ):
            exec(code, {"__name__": "__main__"})

    def test_staged_receipt_binds_every_distribution_digest_and_size(self):
        self.run_python_step("Bind byte size of each staged distribution")
        receipt, = json.loads((self.directory / "release-gate.json").read_bytes())
        self.assertEqual(receipt["files"], self.expected)
        self.assertEqual(receipt["file_sizes"], self.sizes)

    def test_staged_receipt_rejects_changed_missing_or_extra_artifact(self):
        name = next(iter(self.bodies))
        path = self.directory / "dist" / name
        for case in ("changed", "missing", "extra"):
            with self.subTest(case=case):
                path.write_bytes(self.bodies[name])
                extra = self.directory / "dist" / "unexpected.whl"
                extra.unlink(missing_ok=True)
                if case == "changed":
                    path.write_bytes(b"changed")
                elif case == "missing":
                    path.unlink()
                else:
                    extra.write_bytes(b"extra")
                with self.assertRaises((SystemExit, FileNotFoundError)):
                    self.run_python_step("Bind byte size of each staged distribution")

    def test_publish_recheck_accepts_exact_downloaded_bytes(self):
        self.run_python_step("Recheck downloaded distribution SHA-256 and byte size")

    def test_publish_recheck_rejects_incomplete_or_untyped_size_receipt(self):
        name = next(iter(self.bodies))
        cases = [
            None, {}, {name: self.sizes[name]}, {**self.sizes, "extra.whl": self.sizes[name]},
        ]
        for bad_size in (True, 1.0, "21", -1, self.sizes[name]["size"] + 1, None):
            changed = copy.deepcopy(self.sizes)
            changed[name]["size"] = bad_size
            cases.append(changed)
        changed = copy.deepcopy(self.sizes)
        changed[name]["sha256"] = "0" * 64
        cases.append(changed)
        for index, sizes in enumerate(cases):
            with self.subTest(case=index):
                self.write_json("gate/release-gate.json", [{"files": self.expected, "file_sizes": sizes}])
                with self.assertRaises(SystemExit):
                    self.run_python_step("Recheck downloaded distribution SHA-256 and byte size")

    def test_publish_recheck_rejects_changed_missing_or_extra_download(self):
        name = next(iter(self.bodies))
        path = self.directory / "dist" / name
        for case in ("changed", "missing", "extra"):
            with self.subTest(case=case):
                path.write_bytes(self.bodies[name])
                extra = self.directory / "dist" / "unexpected.whl"
                extra.unlink(missing_ok=True)
                if case == "changed":
                    path.write_bytes(b"changed")
                elif case == "missing":
                    path.unlink()
                else:
                    extra.write_bytes(b"extra")
                with self.assertRaises(SystemExit):
                    self.run_python_step("Recheck downloaded distribution SHA-256 and byte size")

    def run_readback(self, *, meta=None, bundles=True, status=200):
        if meta is None:
            meta = {"urls": [{"filename": name, "digests": {"sha256": entry["sha256"]}, "size": entry["size"]}
                             for name, entry in self.sizes.items()]}
        project_url = "https://pypi.org/pypi/szl-frontier-control-plane/1.0.0/json"
        expected_urls = {
            f"https://pypi.org/integrity/szl-frontier-control-plane/1.0.0/{name}/provenance"
            for name in self.sizes
        }
        calls = []

        def urlopen(url, timeout):
            self.assertEqual(timeout, 30)
            self.assertIn(url, expected_urls | {project_url})
            calls.append(url)
            payload = meta if url == project_url else {"attestation_bundles": [{"synthetic": True}] if bundles else []}
            response = unittest.mock.MagicMock()
            response.status = 200 if url == project_url else status
            response.read.return_value = json.dumps(payload).encode("utf-8")
            response.__enter__.return_value = response
            return response

        with patch("urllib.request.urlopen", side_effect=urlopen):
            self.run_python_step("Read back PEP 740 provenance and match published byte size")
        return calls, expected_urls | {project_url}

    def test_readback_records_both_matching_published_artifacts(self):
        calls, expected_urls = self.run_readback()
        self.assertEqual(set(calls), expected_urls)
        self.assertEqual(len(calls), len(expected_urls))
        result = json.loads((self.directory / "pypi-provenance-readback.json").read_bytes())
        self.assertEqual(result["schema"], "szl.pypi-provenance-readback/v1")
        self.assertEqual(result["package"], PACKAGE)
        self.assertEqual(result["source_provenance_receipt_schema"], "synthetic-verified-provenance/v1")
        self.assertEqual({row["filename"]: {"sha256": row["sha256"], "size": row["size"]}
                          for row in result["files"]}, self.sizes)

    def test_readback_rejects_missing_duplicate_or_different_published_bytes(self):
        original = {"urls": [{"filename": name, "digests": {"sha256": entry["sha256"]}, "size": entry["size"]}
                             for name, entry in self.sizes.items()]}
        for case in ("missing", "duplicate", "sha256", "size", "bundles", "http"):
            with self.subTest(case=case):
                meta = copy.deepcopy(original)
                if case == "missing":
                    meta["urls"].pop()
                elif case == "duplicate":
                    meta["urls"].append(copy.deepcopy(meta["urls"][0]))
                elif case == "sha256":
                    meta["urls"][0]["digests"]["sha256"] = "0" * 64
                elif case == "size":
                    meta["urls"][0]["size"] += 1
                with self.assertRaises(SystemExit):
                    self.run_readback(meta=meta, bundles=case != "bundles", status=503 if case == "http" else 200)
                self.assertFalse((self.directory / "pypi-provenance-readback.json").exists())

    def test_new_controls_are_ordered_before_existing_release_boundaries(self):
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n  publish:\n", 1)[0]
        publish = self.workflow.split("\n  publish:\n", 1)[1].split("\n  verify_pypi_provenance:\n", 1)[0]
        verify = self.workflow.split("\n  verify_pypi_provenance:\n", 1)[1]
        self.assertLess(build.index("Bind byte size"), build.index("Upload release-gate receipt"))
        self.assertLess(build.index("Clean-install the staged sdist"), build.index("Upload distributions"))
        clean = self.step("Clean-install the staged sdist")
        self.assertIn('python -m venv "$RUNNER_TEMP/sdist-clean"', clean)
        self.assertIn('-I -m pip install --disable-pip-version-check -q dist/*.tar.gz', clean)
        self.assertIn('-I -m pip check', clean)
        self.assertIn("importlib.import_module('szl_frontier')", clean)
        self.assertLess(publish.index("Recheck downloaded distribution SHA-256 and byte size"),
                        publish.index("Require the owner's deployment approval"))
        self.assertLess(publish.index("Require the owner's deployment approval"), publish.index("Publish to PyPI"))
        self.assertLess(verify.index("szl_verify_pypi_provenance.py"), verify.index("Read back PEP 740"))
        self.assertLess(verify.index("Read back PEP 740"), verify.index("Upload PEP 740 readback receipt"))
        for name in ("Bind byte size of each staged distribution", "Clean-install the staged sdist",
                     "Recheck downloaded distribution SHA-256 and byte size",
                     "Read back PEP 740 provenance and match published byte size"):
            with self.subTest(step=name):
                step = self.step(name)
                self.assertIn("set -euo pipefail", step)
                self.assertNotRegex(step, r"(?m)^\s+(?:if|continue-on-error):|\|\|\s*true")


if __name__ == "__main__":
    unittest.main()
