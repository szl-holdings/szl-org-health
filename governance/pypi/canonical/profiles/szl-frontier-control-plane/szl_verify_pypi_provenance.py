"""Verify both registry downloads against the staged files and Sigstore identity."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen

from pypi_attestations import Distribution, GitHubPublisher, Provenance
from sigstore.verify.policy import (
    AllOf,
    GitHubWorkflowSHA,
    GitHubWorkflowTrigger,
    Identity,
)
from szl_reproducibility_gate import PROJECT, REPO

WORKFLOW = "publish-pypi.yml"
PUBLISH = "https://docs.pypi.org/attestations/publish/v1"


def fetch(url: str) -> bytes:
    for attempt in range(6):
        try:
            with urlopen(url, timeout=25) as response:
                return response.read()
        except HTTPError as exc:
            if attempt == 5 or exc.code not in (404, 429, 502, 503, 504):
                raise
            time.sleep(2**attempt)
    raise RuntimeError("Registry unavailable")


def verify(raw: bytes, filename: str, digest: str, version: str, sha: str) -> None:
    provenance = Provenance.model_validate_json(raw)
    trusted = GitHubPublisher(repository=REPO, workflow=WORKFLOW, environment="pypi")
    workflow = (
        f"https://github.com/{REPO}/.github/workflows/{WORKFLOW}@refs/tags/v{version}"
    )
    policy = AllOf(
        [
            Identity(
                identity=workflow, issuer="https://token.actions.githubusercontent.com"
            ),
            GitHubWorkflowSHA(sha),
            GitHubWorkflowTrigger("release"),
        ]
    )
    dist = Distribution(name=filename, digest=digest)
    for bundle in provenance.attestation_bundles:
        if bundle.publisher == trusted:
            for attestation in bundle.attestations:
                predicate, _ = attestation.verify(policy, dist)
                if predicate == PUBLISH:
                    return
    raise ValueError(
        f"No verified publication from the expected publisher for {filename}"
    )


def main() -> None:
    version = os.environ["VERSION"]
    sha = os.environ["GITHUB_SHA"]
    files = json.loads(os.environ["EXPECTED_FILES"])
    metadata = json.loads(fetch(f"https://pypi.org/pypi/{PROJECT}/{version}/json"))
    if (
        metadata["info"]["version"] != version
        or len(metadata["urls"]) != 2
        or {f["filename"] for f in metadata["urls"]} != set(files)
    ):
        raise ValueError("Unexpected PyPI release inventory")
    verified = []
    for item in metadata["urls"]:
        name = item["filename"]
        url = urlsplit(item["url"])
        if (
            item["yanked"]
            or item["digests"]["sha256"] != files[name]
            or url.scheme != "https"
            or url.netloc != "files.pythonhosted.org"
            or hashlib.sha256(fetch(item["url"])).hexdigest() != files[name]
        ):
            raise ValueError(f"Yanked or mismatched distribution {name}")
        endpoint = f"https://pypi.org/integrity/{PROJECT}/{version}/{name}/provenance"
        raw = fetch(endpoint)
        verify(raw, name, files[name], version, sha)
        verified.append(
            {
                "filename": name,
                "sha256": files[name],
                "provenance_url": endpoint,
                "provenance_sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    result = {
        "schema": "szl.pypi-provenance/v2",
        "project": PROJECT,
        "version": version,
        "source_sha": sha,
        "files": verified,
        "status": "PASS",
    }
    Path("pypi-provenance.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
