"""Run the canonical release gate twice on clean exports of exactly one commit."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
from pathlib import Path

PROJECT = "szl-frontier-control-plane"
REPO = "szl-holdings/szl-frontier"
TOOLS = [
    "pip==26.3.1",
    "build==1.6.1",
    "twine==7.0.0",
    "packaging==26.4",
    "pyproject-hooks==1.3.3",
]
BACKEND = "setuptools==84.2.1"


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def digests(directory: Path, version: str) -> dict[str, str]:
    stem = f"szl_frontier_control_plane-{version}"
    names = {f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"}
    if {p.name for p in directory.iterdir()} != names:
        raise ValueError("Expected exactly the release wheel and source archive")
    return {
        name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
        for name in sorted(names)
    }


def build(root: Path, sha: str, event: str, ref: str, epoch: str) -> tuple[dict, Path]:
    root.mkdir()
    src = root / "source"
    src.mkdir()
    archive = root / "source.tar"
    subprocess.run(
        [
            "git",
            "-c",
            "tar.umask=0022",
            "archive",
            "--format=tar",
            "-o",
            str(archive),
            sha,
        ],
        check=True,
    )
    with tarfile.open(archive) as stream:
        stream.extractall(src, filter="data")
    venv.create(root / "env", with_pip=True)
    python = str(root / "env/bin/python")
    constraints = root / "build-constraints.txt"
    constraints.write_text(BACKEND + "\n", encoding="utf-8")
    env = dict(
        os.environ,
        SOURCE_DATE_EPOCH=epoch,
        TZ="UTC",
        LC_ALL="C.UTF-8",
        PYTHONHASHSEED="0",
        PYTHONNOUSERSITE="1",
        GITHUB_SHA=sha,
        PIP_BUILD_CONSTRAINT=str(constraints),
        PIP_DISABLE_PIP_VERSION_CHECK="1",
    )
    env.pop("GITHUB_OUTPUT", None)
    env.pop("PYTHONPATH", None)
    subprocess.run([python, "-m", "pip", "install", *TOOLS], check=True, env=env)
    out = root / "dist"
    subprocess.run(
        [
            python,
            ".github/scripts/szl_pypi_release_gate.py",
            "--packages",
            f"{PROJECT}=.:pypi",
            "--repo",
            REPO,
            "--event",
            event,
            "--ref-type",
            "tag" if event == "release" else "branch",
            "--ref-name",
            ref,
            "--outdir",
            str(out),
        ],
        cwd=src,
        env=env,
        check=True,
    )
    (receipt,) = json.loads((root / "release-gate.json").read_bytes())
    if event != "release":
        out = out / PROJECT
    if receipt["files"] != digests(out, receipt["version"]):
        raise ValueError("Distribution bytes differ from gate receipt")
    return receipt, out


def main() -> None:
    os.umask(0o022)
    sha = git("rev-parse", "HEAD")
    if sha != os.environ["GITHUB_SHA"] or os.environ["GITHUB_REPOSITORY"] != REPO:
        raise ValueError("Unexpected repository or checkout")
    event = os.environ["GITHUB_EVENT_NAME"]
    ref = os.environ["GITHUB_REF_NAME"]
    if (
        event in ("release", "workflow_dispatch")
        or os.environ["GITHUB_REF_TYPE"] == "tag"
    ):
        if os.environ["GITHUB_REF_TYPE"] != "tag":
            raise ValueError("Release builds require a version tag")
        event = "release"
    epoch = git("show", "-s", "--format=%ct", sha)
    with tempfile.TemporaryDirectory() as tmp:
        a, files = build(Path(tmp) / "a", sha, event, ref, epoch)
        b, _ = build(Path(tmp) / "b", sha, event, ref, epoch)
        if a != b:
            raise ValueError(f"Non-reproducible build: {a['files']} != {b['files']}")
        version = a["version"]
        if event == "release" and ref != f"v{version}":
            raise ValueError("Unexpected release tag")
        shutil.copytree(files, "dist")
        if digests(Path("dist"), version) != a["files"]:
            raise ValueError("Staged bytes changed")
    Path("release-gate.json").write_text(json.dumps([a], indent=2) + "\n")
    evidence = {
        "schema": "szl.reproducibility/v2",
        "source_sha": sha,
        "source_date_epoch": epoch,
        "python": sys.version.split()[0],
        "tools": [*TOOLS, BACKEND],
        "build_a": a["files"],
        "build_b": b["files"],
    }
    Path("reproducibility.json").write_text(json.dumps(evidence, indent=2) + "\n")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"package={PROJECT}\nversion={version}\nenvironment=pypi", file=output)
        print("files=" + json.dumps(a["files"], sort_keys=True), file=output)
    print("Both clean builds and the staged distributions match", a["files"])


if __name__ == "__main__":
    main()
