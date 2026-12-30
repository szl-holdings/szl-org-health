"""Owner-reviewed release profile for szl-frontier-control-plane: byte-audited, never a loosened default.

No network, no publishing. The real profile bytes under governance/pypi/canonical/profiles/ are exercised
against a fake HTTP layer; the default canonical audit for every other package must stay exactly as it was.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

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
        self.assertEqual(PROFILE["source"]["commit"], "48c44405f976f4934dc8437ac772df1fa8963bfe")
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


if __name__ == "__main__":
    unittest.main()
