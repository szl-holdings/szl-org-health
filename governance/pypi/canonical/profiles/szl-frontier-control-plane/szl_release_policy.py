"""Bind the signed draft to the release commit, checks, SBOM and both distributions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

from szl_reproducibility_gate import PROJECT, REPO, digests

WORKFLOWS = {
    "ci",
    "codeql",
    "edge-source-witness",
    "frontier-proof",
    "gitleaks",
    "hf-sync",
    "lockfile-registry",
    "publish-pypi",
    "repo-hygiene",
    "sbom",
    "scorecard",
    "trivy",
}
SBOM = Path("sbom.cdx.json")
MANIFEST = Path("release-manifest.json")


def api(endpoint: str) -> dict:
    return json.loads(
        subprocess.check_output(["gh", "api", f"repos/{REPO}/{endpoint}"])
    )


def check_runs(runs: list[dict], sha: str) -> dict:
    latest: dict[str, dict] = {}
    for run in runs:
        if (
            run["event"] == "push"
            and run["head_branch"] == "main"
            and run["head_sha"] == sha
        ):
            name = run["path"].removeprefix(".github/workflows/").removesuffix(".yml")
            if name in WORKFLOWS and run["id"] > latest.get(name, {}).get("id", -1):
                latest[name] = run
    failed = sorted(
        name
        for name in WORKFLOWS
        if latest.get(name, {}).get("conclusion") != "success"
    )
    if failed:
        raise ValueError(f"Missing or unsuccessful main workflows: {failed}")
    return {name: [r["id"], r["run_attempt"]] for name, r in latest.items()}


def main_evidence(sha: str, files: dict) -> dict:
    runs = api(f"actions/runs?event=push&branch=main&head_sha={sha}&per_page=100")
    checks = check_runs(runs["workflow_runs"], sha)
    archives = {}
    for workflow, name, member in [
        ("sbom", "sbom-cdx", "sbom.cdx.json"),
        ("publish-pypi", "release-gate-receipt", "release-gate.json"),
    ]:
        run_id = checks[workflow][0]
        artifacts = api(f"actions/runs/{run_id}/artifacts")["artifacts"]
        (item,) = [a for a in artifacts if a["name"] == name and a["expired"] is False]
        archive = Path(f"{name}.zip")
        with archive.open("xb") as out:
            subprocess.run(
                ["gh", "api", f"repos/{REPO}/actions/artifacts/{item['id']}/zip"],
                stdout=out,
                check=True,
            )
        if (
            "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()
            != item["digest"]
        ):
            raise ValueError(f"Artifact digest mismatch for {name}")
        archives[name] = item["digest"]
        with ZipFile(archive) as zipped:
            data = zipped.read(member)
        if workflow == "sbom":
            report = json.loads(data)
            if report["bomFormat"] != "CycloneDX" or not report["components"]:
                raise ValueError("Missing CycloneDX inventory")
            SBOM.write_bytes(data)
        else:
            (gate,) = json.loads(data)
            if gate["source_sha"] != sha or gate["files"] != files:
                raise ValueError("Main and tag distributions differ")
    return {"workflows": checks, "archives": archives}


def release_identity(sha: str, tag: str, stage: str) -> None:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected stable version tag")
    if api(f"commits/{tag}")["sha"] != sha:
        raise ValueError("Tag target changed")
    if stage == "draft":
        if api("commits/main")["sha"] != sha:
            raise ValueError("Only the current main commit may be staged")
    elif stage == "verify":
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        release = api(f"releases/tags/{tag}")
        if (
            release["id"] != event["release"]["id"]
            or release["tag_name"] != tag
            or release["immutable"] is not True
            or release["draft"]
            or release["prerelease"]
        ):
            raise ValueError("Expected this event's immutable stable release")
    else:
        raise ValueError(stage)


def main(stage: str) -> None:
    sha, tag = os.environ["GITHUB_SHA"], os.environ["GITHUB_REF_NAME"]
    release_identity(sha, tag, stage)
    version = tag[1:]
    (gate,) = json.loads(Path("release-gate.json").read_bytes())
    files = digests(Path("dist"), version)
    if (
        gate["version"] != version
        or gate["files"] != files
        or gate["source_sha"] != sha
    ):
        raise ValueError("Invalid release-gate receipt")
    evidence = main_evidence(sha, files)
    receipt = {
        "schema": "szl.release-manifest/v2",
        "repo": REPO,
        "head_sha": sha,
        "tag": tag,
        "package": PROJECT,
        "version": version,
        "files": files,
        "main": evidence,
        "sbom_sha256": hashlib.sha256(SBOM.read_bytes()).hexdigest(),
        "rollback_sha256": hashlib.sha256(
            Path("docs/pypi-release.md").read_bytes()
        ).hexdigest(),
    }
    if stage == "draft":
        MANIFEST.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    else:
        if json.loads((Path("signed") / MANIFEST).read_bytes()) != receipt:
            raise ValueError("Signed receipt differs from the release candidate")
        if (Path("signed") / SBOM).read_bytes() != SBOM.read_bytes():
            raise ValueError("Published SBOM differs from signed evidence")
        digest = hashlib.sha256((Path("signed") / MANIFEST).read_bytes()).hexdigest()
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print(f"manifest_sha256={digest}", file=out)


if __name__ == "__main__":
    main(sys.argv[1])
