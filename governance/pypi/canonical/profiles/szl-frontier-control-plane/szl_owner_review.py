"""Require the repository owner's recorded GitHub deployment review for this run."""

import hashlib
import json
import os
import sys
from pathlib import Path

OWNER = "stephenlutar2-hash"
OWNER_ID = 270976497
ENVIRONMENT_ID = 23168274103


def check(approvals: list, files: dict, directory: Path, attempt: str) -> None:
    # The approvals API does not disambiguate attempts. Never reuse an earlier review.
    if attempt != "1":
        raise ValueError("Review required on a fresh release run")
    relevant = [
        r
        for r in approvals
        if any(
            e["id"] == ENVIRONMENT_ID and e["name"] == "pypi" for e in r["environments"]
        )
    ]
    if (
        len(relevant) != 1
        or relevant[0]["state"] != "approved"
        or relevant[0]["user"]["login"] != OWNER
        or relevant[0]["user"]["id"] != OWNER_ID
    ):
        raise ValueError("Missing unambiguous owner deployment approval")
    stem = f"szl_frontier_control_plane-{os.environ['VERSION']}"
    names = {f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"}
    if {p.name for p in directory.iterdir()} != names or set(files) != names:
        raise ValueError("Distribution inventory changed")
    if any(
        hashlib.sha256((directory / name).read_bytes()).hexdigest() != files[name]
        for name in names
    ):
        raise ValueError("Downloaded bytes differ from signed hashes")


if __name__ == "__main__":
    reviews = json.load(sys.stdin)
    files = json.loads(os.environ["EXPECTED_FILES"])
    check(
        reviews,
        files,
        Path("dist"),
        os.environ["GITHUB_RUN_ATTEMPT"],
    )
    receipt: dict = {
        "schema": "szl.deployment-review/v1",
        "repository": os.environ["GITHUB_REPOSITORY"],
        "commit": os.environ["GITHUB_SHA"],
        "tag": os.environ["GITHUB_REF_NAME"],
        "run": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "manifest_sha256": os.environ["MANIFEST_SHA256"],
        "files": files,
        "environment_id": ENVIRONMENT_ID,
        "reviewer": OWNER,
        "reviewer_id": OWNER_ID,
        "decision": "approved",
    }
    if len(receipt["manifest_sha256"]) != 64:
        raise ValueError("Missing signed manifest digest")
    Path("deployment-review.json").write_text(json.dumps(receipt, indent=2) + "\n")
