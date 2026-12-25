"""Dynamic Hugging Face models, datasets, Spaces, Kernels, collections, and buckets."""

from __future__ import annotations

import base64
import concurrent.futures as cf
import hashlib
import json
import posixpath
import re
import urllib.parse
from typing import Any

from .common import http_probe, paginate_json, request_bytes, request_json, token_header
from .space_readiness import collect_space_readiness

HF_ORG = "SZLHOLDINGS"
HF = "https://huggingface.co"
HF_AUTH_SCHEMA = "szl.hf-authentication-evidence/v2"
HF_SCOPE_UNAVAILABLE = "UNAVAILABLE"
HF_SCOPE_IDENTITY_ONLY = "IDENTITY_ONLY"
HF_SCOPE_IDENTITY_AND_ORG = "IDENTITY_AND_ORG_ROLE_OBSERVED"
HF_SCOPE_AUTHENTICATED_BOUNDED = "AUTHENTICATED_BOUNDED"
HF_REPOSITORY_EXPORT_SCHEMA = "szl.hf-repository-export/v1"
HF_REPOSITORY_EXPORT_PATH = (
    f"/api/organizations/{HF_ORG}/settings/repositories"
)
HF_REPOSITORY_TYPES = {
    "model": "models",
    "dataset": "datasets",
    "space": "spaces",
    "kernel": "kernels",
    "bucket": "buckets",
}
HF_SPACE_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HF_ASSET_KINDS = (
    "models",
    "datasets",
    "spaces",
    "kernels",
    "collections",
    "buckets",
)
SHA40 = re.compile(r"^[0-9a-f]{40}$")
GITHUB_API = "https://api.github.com"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
GITHUB_REPOSITORY = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?/"
    r"[A-Za-z0-9_.-]+$"
)
SOURCE_SCHEMA = "szl.deployment-source/v1"
BUILD_INFO_SCHEMAS = {
    SOURCE_SCHEMA,
    "szl.build-info/v1",
}
DEPLOYMENT_MANIFEST_SCHEMAS = {
    SOURCE_SCHEMA,
    "szl.hf-deploy-manifest/v1",
}
DEPLOYMENT_MANIFEST_PATHS = ("hf-deploy-manifest.json",)
DEPLOYMENT_WORKFLOW_MARKERS = (
    "huggingface",
    "hf-deploy",
    "hf_deploy",
    "/hf.",
    " space",
    "spaces",
    "deploy",
    "publish",
)
WEIGHT_SUFFIXES = (
    ".safetensors",
    ".gguf",
    ".bin",
    ".pt",
    ".pth",
    ".onnx",
    ".ckpt",
)
ESTIMATOR_SUFFIXES = (".joblib", ".pkl", ".pickle")
EMBEDDING_ARTIFACTS = {"vectors.npz"}
NO_MODEL_ARTIFACT_CONTRACTS = {"huggingface-kernel"}


def hf_headers() -> dict[str, str]:
    return {
        "Accept": "application/json",
        **token_header(("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN")),
    }


def _probe_state(error: Any) -> str:
    error_state = str(error).casefold()
    if error_state.startswith("http401"):
        return "INVALID_CREDENTIAL"
    if error_state.startswith("http403"):
        return "DENIED_OR_RESTRICTED"
    if error_state.startswith("http429"):
        return "RATE_LIMITED"
    return "REQUEST_FAILED"


def collect_hf_authentication() -> dict[str, Any]:
    """Validate whoami shape and project only bounded, non-identifying evidence."""
    headers = hf_headers()
    token_present = "Authorization" in headers
    base = {
        "schema": HF_AUTH_SCHEMA,
        "credential_present": token_present,
        "identity_authenticated": False,
        "principal_type_user_observed": False,
        "principal_id_observed": False,
        "user_identity_observed": False,
        "access_token_auth_observed": False,
        "access_token_metadata_observed": False,
        "target_organization": HF_ORG,
        "organization_type_observed": False,
        "organization_id_observed": False,
        "organization_name_match_observed": False,
        "target_organization_match_observed": False,
        "organization_membership_observed": False,
        "organization_read_role_observed": False,
        "organization_admin_role_observed": False,
        "credential_class": "UNKNOWN",
        "fine_grained_metadata_observed": False,
        "org_scope_candidate_observed": False,
        "unknown_grants_observed": False,
        "global_permissions_state": "UNAVAILABLE",
        "organization_complete_reconciliation_observed": False,
        "organization_complete_reconciliation_method": "UNAVAILABLE",
        "inventory_scope": HF_SCOPE_UNAVAILABLE,
        "probe_state": "UNAVAILABLE",
    }
    if not token_present:
        return {**base, "probe_state": "CREDENTIAL_NOT_CONFIGURED"}

    payload, _, error = request_json(
        f"{HF}/api/whoami-v2",
        headers=headers,
        timeout=15,
        retries=0,
    )
    if error:
        return {**base, "probe_state": _probe_state(error)}
    if not isinstance(payload, dict):
        return {**base, "probe_state": "INVALID_RESPONSE"}

    principal_type_user_observed = payload.get("type") == "user"
    principal_id = payload.get("id")
    principal_id_observed = isinstance(principal_id, str) and bool(principal_id.strip())
    user_identity_observed = principal_type_user_observed and principal_id_observed

    raw_auth = payload.get("auth")
    auth = raw_auth if isinstance(raw_auth, dict) else {}
    raw_access_token = auth.get("accessToken")
    access_token_metadata_observed = isinstance(raw_access_token, dict)
    access_token = raw_access_token if access_token_metadata_observed else {}
    access_token_auth_observed = (
        auth.get("type") == "access_token" and access_token_metadata_observed
    )
    token_role = access_token.get("role")
    credential_class = (
        {
            "fineGrained": "FINE_GRAINED",
            "read": "LEGACY_READ",
            "write": "LEGACY_WRITE",
        }.get(token_role, "UNKNOWN")
        if isinstance(token_role, str)
        else "UNKNOWN"
    )
    identity_authenticated = user_identity_observed and access_token_auth_observed

    organizations = payload.get("orgs")
    target_organization: dict[str, Any] | None = None
    if isinstance(organizations, list):
        for organization in organizations:
            if not isinstance(organization, dict):
                continue
            name = organization.get("name")
            organization_id = organization.get("id")
            if (
                organization.get("type") == "org"
                and isinstance(organization_id, str)
                and bool(organization_id.strip())
                and isinstance(name, str)
                and name.casefold() == HF_ORG.casefold()
            ):
                target_organization = organization
                break

    organization_type_observed = (
        target_organization is not None and target_organization.get("type") == "org"
    )
    organization_id_observed = (
        target_organization is not None
        and isinstance(target_organization.get("id"), str)
        and bool(target_organization["id"].strip())
    )
    organization_name_match_observed = (
        target_organization is not None
        and isinstance(target_organization.get("name"), str)
        and target_organization["name"].casefold() == HF_ORG.casefold()
    )
    target_organization_match_observed = target_organization is not None
    organization_role = (
        target_organization.get("roleInOrg")
        if target_organization is not None
        else None
    )
    organization_read_role_observed = isinstance(
        organization_role, str
    ) and organization_role in {"read", "contributor", "write", "admin"}
    organization_admin_role_observed = organization_role == "admin"
    fine_grained = (
        access_token.get("fineGrained")
        if isinstance(access_token.get("fineGrained"), dict)
        else None
    )
    scoped = fine_grained.get("scoped") if fine_grained is not None else None
    global_permissions = (
        fine_grained.get("global") if fine_grained is not None else None
    )
    fine_grained_metadata_observed = (
        credential_class == "FINE_GRAINED"
        and isinstance(scoped, list)
        and isinstance(global_permissions, list)
    )
    global_permissions_state = (
        "NONE"
        if isinstance(global_permissions, list) and not global_permissions
        else "PRESENT"
        if isinstance(global_permissions, list) and global_permissions
        else "UNAVAILABLE"
    )
    known_read_permissions = {"repo.content.read", "readRepoContent", "org.read"}
    org_scope_candidate_observed = False
    unknown_grants_observed = credential_class == "FINE_GRAINED" and not isinstance(
        scoped, list
    )
    if credential_class == "FINE_GRAINED" and isinstance(scoped, list):
        for grant in scoped:
            if not isinstance(grant, dict):
                unknown_grants_observed = True
                continue
            entity = (
                grant.get("entity") if isinstance(grant.get("entity"), dict) else {}
            )
            permissions = grant.get("permissions")
            permission_set = (
                {str(value) for value in permissions}
                if isinstance(permissions, list)
                else set()
            )
            if not permission_set or not permission_set <= known_read_permissions:
                unknown_grants_observed = True
            if (
                target_organization is not None
                and entity.get("type") == "org"
                and entity.get("_id") == target_organization.get("id")
                and permission_set
                and (
                    "repo.content.read" in permission_set
                    or "readRepoContent" in permission_set
                )
                and permission_set <= known_read_permissions
            ):
                org_scope_candidate_observed = True

    identity_and_org = (
        identity_authenticated
        and target_organization_match_observed
        and organization_type_observed
        and organization_id_observed
        and organization_name_match_observed
        and organization_read_role_observed
    )
    return {
        **base,
        "identity_authenticated": identity_authenticated,
        "principal_type_user_observed": principal_type_user_observed,
        "principal_id_observed": principal_id_observed,
        "user_identity_observed": user_identity_observed,
        "access_token_auth_observed": access_token_auth_observed,
        "access_token_metadata_observed": access_token_metadata_observed,
        "organization_type_observed": organization_type_observed,
        "organization_id_observed": organization_id_observed,
        "organization_name_match_observed": organization_name_match_observed,
        "target_organization_match_observed": target_organization_match_observed,
        "organization_membership_observed": target_organization_match_observed,
        "organization_read_role_observed": organization_read_role_observed,
        "organization_admin_role_observed": organization_admin_role_observed,
        "credential_class": credential_class,
        "fine_grained_metadata_observed": fine_grained_metadata_observed,
        "org_scope_candidate_observed": org_scope_candidate_observed,
        "unknown_grants_observed": unknown_grants_observed,
        "global_permissions_state": global_permissions_state,
        "inventory_scope": (
            HF_SCOPE_IDENTITY_AND_ORG
            if identity_and_org
            else HF_SCOPE_IDENTITY_ONLY
            if identity_authenticated
            else HF_SCOPE_UNAVAILABLE
        ),
        "probe_state": (
            "AUTHENTICATED" if identity_authenticated else "INVALID_RESPONSE"
        ),
    }


def finalize_hf_authentication(
    authentication: dict[str, Any], assets: dict[str, Any]
) -> dict[str, Any]:
    """Canonicalize scope, promoting only after every asset endpoint completes."""
    projected = dict(authentication)
    # Repository export is narrower than all-asset organization visibility.
    # In particular, the settings endpoint has no collection inventory.
    projected["organization_complete_reconciliation_observed"] = False
    projected["organization_complete_reconciliation_method"] = "UNAVAILABLE"
    all_assets_complete = all(
        isinstance(assets.get(name), dict) and assets[name].get("ok") is True
        for name in HF_ASSET_KINDS
    )
    identity_valid = (
        projected.get("schema") == HF_AUTH_SCHEMA
        and projected.get("credential_present") is True
        and projected.get("identity_authenticated") is True
        and projected.get("principal_type_user_observed") is True
        and projected.get("principal_id_observed") is True
        and projected.get("user_identity_observed") is True
        and projected.get("access_token_auth_observed") is True
        and projected.get("access_token_metadata_observed") is True
        and projected.get("probe_state") == "AUTHENTICATED"
    )
    identity_and_org_valid = (
        identity_valid
        and projected.get("target_organization") == HF_ORG
        and projected.get("target_organization_match_observed") is True
        and projected.get("organization_type_observed") is True
        and projected.get("organization_id_observed") is True
        and projected.get("organization_name_match_observed") is True
        and projected.get("organization_membership_observed") is True
        and projected.get("organization_read_role_observed") is True
    )
    if not identity_valid:
        projected["inventory_scope"] = HF_SCOPE_UNAVAILABLE
    elif not identity_and_org_valid:
        projected["inventory_scope"] = HF_SCOPE_IDENTITY_ONLY
    elif all_assets_complete:
        projected["inventory_scope"] = HF_SCOPE_AUTHENTICATED_BOUNDED
    else:
        projected["inventory_scope"] = HF_SCOPE_IDENTITY_AND_ORG
    return projected


def _typed_repository_ids(
    rows: list[dict[str, Any]] | None,
) -> dict[str, set[str]] | None:
    """Accept only unique, typed IDs within this exact organization namespace."""
    if not isinstance(rows, list):
        return None
    by_type = {kind: set() for kind in HF_REPOSITORY_TYPES}
    for row in rows:
        if not isinstance(row, dict):
            return None
        repo_type = row.get("type")
        repo_id = row.get("id")
        if (
            not isinstance(repo_type, str)
            or repo_type not in by_type
            or not isinstance(repo_id, str)
            or repo_id.count("/") != 1
            or repo_id.split("/", 1)[0].casefold() != HF_ORG.casefold()
            or not repo_id.split("/", 1)[1]
            or any(char.isspace() or ord(char) < 0x20 for char in repo_id)
            or repo_id in by_type[repo_type]
        ):
            return None
        by_type[repo_type].add(repo_id)
    return by_type


def reconcile_hf_repository_export(
    authentication: dict[str, Any],
    before: tuple[list[dict[str, Any]] | None, str | None],
    after: tuple[list[dict[str, Any]] | None, str | None],
    assets: dict[str, Any],
) -> dict[str, Any]:
    """Prove repository IDs only; collections and non-repository assets remain unknown."""
    evidence: dict[str, Any] = {
        "schema": HF_REPOSITORY_EXPORT_SCHEMA,
        "source": "ADMIN_SETTINGS_REPOSITORIES_API",
        "status": "UNAVAILABLE",
        "repository_count": None,
        "type_counts": None,
        "typed_id_sha256": None,
        "collections_scope": "UNKNOWN",
    }
    if not (
        authentication.get("schema") == HF_AUTH_SCHEMA
        and authentication.get("identity_authenticated") is True
        and authentication.get("target_organization_match_observed") is True
        and authentication.get("organization_admin_role_observed") is True
        and authentication.get("probe_state") == "AUTHENTICATED"
    ):
        return {**evidence, "status": "ADMIN_AUTHORITY_UNPROVEN"}
    if before[1] is not None or after[1] is not None:
        return {**evidence, "status": "EXPORT_REQUEST_FAILED"}
    first = _typed_repository_ids(before[0])
    second = _typed_repository_ids(after[0])
    if first is None or second is None:
        return {**evidence, "status": "EXPORT_INVALID_RESPONSE"}
    if first != second:
        return {**evidence, "status": "EXPORT_DRIFT"}
    for repo_type, asset_kind in HF_REPOSITORY_TYPES.items():
        asset = assets.get(asset_kind)
        items = asset.get("items") if isinstance(asset, dict) else None
        if (
            not isinstance(asset, dict)
            or asset.get("ok") is not True
            or not isinstance(items, list)
            or not isinstance(asset.get("count"), int)
            or isinstance(asset.get("count"), bool)
            or asset["count"] != len(items)
        ):
            return {**evidence, "status": "DETAIL_LIST_INCOMPLETE"}
        detail_ids = _typed_repository_ids(
            [{"type": repo_type, "id": item.get("id")}
             for item in items if isinstance(item, dict)]
        )
        if detail_ids is None or len(items) != len(detail_ids[repo_type]):
            return {**evidence, "status": "DETAIL_LIST_INVALID"}
        if detail_ids[repo_type] != first[repo_type]:
            return {**evidence, "status": "DETAIL_LIST_MISMATCH"}
    typed_ids = sorted(
        f"{repo_type}:{repo_id}"
        for repo_type, repo_ids in first.items()
        for repo_id in repo_ids
    )
    return {
        **evidence,
        "status": "RECONCILED",
        "repository_count": len(typed_ids),
        "type_counts": {kind: len(first[kind]) for kind in HF_REPOSITORY_TYPES},
        "typed_id_sha256": hashlib.sha256(
            "\n".join(typed_ids).encode("utf-8")
        ).hexdigest(),
    }


def hf_paginate(path: str, timeout: float = 30.0, retries: int = 2):
    return paginate_json(
        f"{HF}{path}",
        headers=hf_headers(),
        timeout=timeout,
        retries=retries,
        max_pages=30,
    )


def query(path: str, pairs: list[tuple[str, str]]) -> str:
    return f"{path}?{urllib.parse.urlencode(pairs)}"


def siblings(item: dict[str, Any]) -> list[str]:
    out = []
    for sibling in item.get("siblings") or []:
        if isinstance(sibling, dict):
            name = sibling.get("rfilename") or sibling.get("path")
        else:
            name = sibling
        if name:
            out.append(str(name))
    return out


def classify_model_contract(paths: list[str]) -> str:
    """Classify the repository's declared artifact shape from observed paths."""
    names = {path.lower() for path in paths}
    basenames = {path.rsplit("/", 1)[-1] for path in names}
    has_kernel = "build.toml" in names and any(
        path.startswith("build/torch-universal/") for path in names
    )
    has_estimator = any(name.endswith(ESTIMATOR_SUFFIXES) for name in names)
    has_embedding = bool(basenames & EMBEDDING_ARTIFACTS)
    has_gguf = any(name.endswith(".gguf") for name in names)
    has_safetensors = any(name.endswith(".safetensors") for name in names)
    top_level_names = {name for name in names if "/" not in name}
    has_top_level_model = any(
        name
        in {
            "model.safetensors",
            "model.safetensors.index.json",
            "pytorch_model.bin",
            "pytorch_model.bin.index.json",
        }
        or (name.startswith("model-") and name.endswith(".safetensors"))
        or (name.startswith("pytorch_model-") and name.endswith(".bin"))
        for name in top_level_names
    )
    has_adapter = (
        "adapter_config.json" in names
        or "adapter_model.safetensors" in names
        or any(name.endswith("/adapter_model.safetensors") for name in names)
    )
    has_operational_payload = (
        "a11oy-metadata.json" in names or "payloads/deploy/manifest.json" in names
    )

    if has_operational_payload:
        return "operational-payload"
    if has_gguf:
        return "gguf"
    if "base_model_manifest.json" in names and has_estimator:
        return "recipe-with-estimator"
    if has_kernel and has_safetensors:
        return "kernel-with-torch-surrogate"
    if has_kernel and has_estimator:
        return "kernel-with-estimator"
    if has_kernel and has_embedding:
        return "kernel-with-embedding-index"
    if has_kernel:
        return "huggingface-kernel"
    if has_top_level_model and "config.json" in names:
        return "transformers-checkpoint"
    if has_adapter:
        return "peft-adapter"
    if has_estimator:
        return "serialized-estimator"
    if any(name.endswith(WEIGHT_SUFFIXES) for name in names):
        return "model-artifact"
    return "unclassified"


def _payload_file_path(path: str) -> str | None:
    """Return a safe repository path rooted at ``payloads/deploy``."""
    normalized = posixpath.normpath(str(path).replace("\\", "/")).lstrip("/")
    if not normalized or normalized == "." or normalized.startswith("../"):
        return None
    if normalized.startswith("payloads/deploy/"):
        return normalized
    return f"payloads/deploy/{normalized}"


def verify_operational_payload(
    repo_id: str,
    revision: str | None,
    repo_paths: list[str],
) -> dict[str, Any]:
    """Verify every file declared by an operational payload manifest.

    The check is bound to the model revision and fails closed on missing files,
    byte-size drift, digest drift, malformed entries, or unavailable evidence.
    """
    base = {
        "payload_manifest_state": "unknown",
        "payload_manifest_declared_files": 0,
        "payload_manifest_verified_files": 0,
        "payload_manifest_missing_files": [],
        "payload_manifest_mismatched_files": [],
        "payload_manifest_aggregate_verified": False,
        "payload_manifest_error": None,
    }
    if not revision:
        return {**base, "payload_manifest_error": "repository revision unavailable"}

    manifest_path = "payloads/deploy/MANIFEST.json"
    manifest_url = (
        f"{HF}/{urllib.parse.quote(repo_id, safe='/')}/resolve/"
        f"{urllib.parse.quote(revision, safe='')}/{manifest_path}"
    )
    raw, _, error = request_bytes(
        manifest_url,
        headers=hf_headers(),
        timeout=20,
        retries=1,
    )
    if error or raw is None:
        return {
            **base,
            "payload_manifest_error": f"manifest unavailable: {error or 'empty body'}",
        }
    try:
        import json

        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return {**base, "payload_manifest_error": f"invalid manifest JSON: {exc}"}

    entries = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(entries, list):
        return {**base, "payload_manifest_error": "manifest files must be a list"}

    aggregate_input = "\n".join(
        f"{entry.get('path')}\0{entry.get('size')}\0{entry.get('sha256')}"
        for entry in entries
        if isinstance(entry, dict)
    ).encode("utf-8")
    recorded_aggregate = str(manifest.get("aggregateSha256") or "").lower()
    aggregate_verified = (
        len(recorded_aggregate) == 64
        and hashlib.sha256(aggregate_input).hexdigest() == recorded_aggregate
    )

    observed = set(repo_paths)
    missing: list[str] = []
    mismatched: list[str] = []
    verified = 0
    invalid_entries = 0
    for entry in entries:
        if not isinstance(entry, dict):
            invalid_entries += 1
            continue
        declared_path = entry.get("path")
        full_path = _payload_file_path(str(declared_path or ""))
        expected_sha = str(entry.get("sha256") or "").lower()
        expected_size = entry.get("size")
        if (
            full_path is None
            or len(expected_sha) != 64
            or not all(char in "0123456789abcdef" for char in expected_sha)
            or not isinstance(expected_size, int)
            or expected_size < 0
        ):
            invalid_entries += 1
            continue
        if full_path not in observed:
            missing.append(full_path)
            continue
        file_url = (
            f"{HF}/{urllib.parse.quote(repo_id, safe='/')}/resolve/"
            f"{urllib.parse.quote(revision, safe='')}/"
            f"{urllib.parse.quote(full_path, safe='/')}"
        )
        body, _, file_error = request_bytes(
            file_url,
            headers=hf_headers(),
            timeout=20,
            retries=1,
        )
        if file_error or body is None:
            mismatched.append(f"{full_path}:unavailable")
            continue
        actual_sha = hashlib.sha256(body).hexdigest()
        if len(body) != expected_size or actual_sha != expected_sha:
            mismatched.append(full_path)
            continue
        verified += 1

    declared_count = len(entries)
    recorded_count = manifest.get("fileCount") if isinstance(manifest, dict) else None
    count_mismatch = recorded_count != declared_count
    version_mismatch = manifest.get("manifestVersion") != 1
    incomplete = bool(
        missing
        or mismatched
        or invalid_entries
        or count_mismatch
        or version_mismatch
        or not aggregate_verified
    )
    return {
        **base,
        "payload_manifest_state": "incomplete" if incomplete else "verified",
        "payload_manifest_declared_files": declared_count,
        "payload_manifest_verified_files": verified,
        "payload_manifest_missing_files": sorted(missing),
        "payload_manifest_mismatched_files": sorted(mismatched),
        "payload_manifest_aggregate_verified": aggregate_verified,
        "payload_manifest_error": (
            "; ".join(
                value
                for value in (
                    f"{invalid_entries} invalid entries" if invalid_entries else None,
                    "fileCount does not match files" if count_mismatch else None,
                    "manifestVersion is not 1" if version_mismatch else None,
                    "aggregateSha256 does not match files"
                    if not aggregate_verified
                    else None,
                )
                if value
            )
            or None
        ),
    }


def normalize_hf_repo(item: dict[str, Any], kind: str) -> dict[str, Any]:
    repo_id = str(
        item.get("id") or item.get("modelId") or item.get("datasetId") or "unknown"
    )
    repo_siblings = siblings(item)
    card_data = item.get("cardData") or item.get("card_data") or {}
    if not isinstance(card_data, dict):
        card_data = {}
    tags = item.get("tags") if isinstance(item.get("tags"), list) else []
    license_declared = bool(card_data.get("license")) or any(
        str(tag).startswith("license:") for tag in tags
    )
    normalized = {
        "id": repo_id,
        "sha": item.get("sha"),
        "last_modified": item.get("lastModified") or item.get("last_modified"),
        "private": item.get("private"),
        "likes": item.get("likes"),
        "downloads_30d": item.get("downloads"),
        "file_count_observed": (
            len(repo_siblings) if item.get("siblings") is not None else None
        ),
        "card_present": (
            "README.md" in repo_siblings if item.get("siblings") is not None else None
        ),
        "license_declared": license_declared,
        "managed_marker_present": (
            "SZL_ESTATE_MANAGED.json" in repo_siblings
            if item.get("siblings") is not None
            else None
        ),
        "provenance_marker_present": (
            "MODEL_PROVENANCE.json" in repo_siblings
            if item.get("siblings") is not None
            else None
        ),
        "card_state": (
            "COMPLETE"
            if "README.md" in repo_siblings and license_declared
            else "INCOMPLETE"
            if item.get("siblings") is not None
            else "UNKNOWN"
        ),
        "url": f"{HF}/{repo_id}" if kind == "model" else f"{HF}/{kind}s/{repo_id}",
    }
    if kind == "model":
        weight_files = sorted(
            name for name in repo_siblings if name.lower().endswith(WEIGHT_SUFFIXES)
        )
        estimator_files = sorted(
            name for name in repo_siblings if name.lower().endswith(ESTIMATOR_SUFFIXES)
        )
        embedding_files = sorted(
            name
            for name in repo_siblings
            if name.lower().rsplit("/", 1)[-1] in EMBEDDING_ARTIFACTS
        )
        artifact_files = sorted(weight_files + estimator_files + embedding_files)
        contract = classify_model_contract(repo_siblings)
        normalized.update(
            {
                "pipeline_tag": item.get("pipeline_tag"),
                "contract": contract,
                "weight_files_observed": weight_files,
                "estimator_files_observed": estimator_files,
                "embedding_files_observed": embedding_files,
                "model_artifact_files_observed": artifact_files,
                "weight_state": (
                    "weights-present"
                    if weight_files
                    else "no-weight-file-observed"
                    if item.get("siblings") is not None
                    else "unknown"
                ),
                "artifact_state": (
                    "artifact-present"
                    if artifact_files
                    else "not-required-by-contract"
                    if contract in NO_MODEL_ARTIFACT_CONTRACTS
                    else "no-model-artifact-observed"
                    if item.get("siblings") is not None
                    else "unknown"
                ),
            }
        )
    return normalized


def normalize_model_with_integrity(item: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_hf_repo(item, "model")
    if normalized.get("contract") != "operational-payload":
        return normalized
    integrity = verify_operational_payload(
        normalized["id"],
        normalized.get("sha"),
        siblings(item),
    )
    normalized.update(integrity)
    state = integrity["payload_manifest_state"]
    normalized["artifact_state"] = (
        "payload-manifest-verified"
        if state == "verified"
        else "payload-manifest-incomplete"
        if state == "incomplete"
        else "unknown"
    )
    return normalized


def space_runtime_url(item: dict[str, Any]) -> str | None:
    raw_subdomain = item.get("subdomain")
    subdomain: str | None = None
    if raw_subdomain is None or raw_subdomain == "":
        repo_id = str(item.get("id") or "")
        if "/" in repo_id:
            owner, name = repo_id.split("/", 1)
            subdomain = f"{owner}-{name}".lower()
    elif isinstance(raw_subdomain, str):
        subdomain = raw_subdomain
    if subdomain is None or HF_SPACE_HOST_LABEL.fullmatch(subdomain) is None:
        return None
    suffix = ".static.hf.space" if item.get("sdk") == "static" else ".hf.space"
    return f"https://{subdomain}{suffix}/"


def _http_status(error: str | None) -> int:
    if error is None:
        return 200
    if error.startswith("invalid-json:"):
        # request_json only reports this after a successful HTTP response body.
        return 200
    if error.startswith("http") and error[4:].isdigit():
        return int(error[4:])
    return 0


def _source_revision(payload: Any) -> str | None:
    """Extract only an explicit immutable source revision from build metadata."""
    if not isinstance(payload, dict):
        return None
    candidates = [
        payload.get("source_revision"),
        payload.get("source_sha"),
        payload.get("git_sha"),
        payload.get("revision"),
    ]
    for nested_key in ("build", "source", "runtime"):
        nested = payload.get(nested_key)
        if isinstance(nested, dict):
            candidates.extend(
                (
                    nested.get("source_revision"),
                    nested.get("source_sha"),
                    nested.get("git_sha"),
                    nested.get("revision"),
                )
            )
    for value in candidates:
        normalized = str(value or "").lower()
        if SHA40.fullmatch(normalized):
            return normalized
    return None


def _first_value(payload: dict[str, Any], *paths: tuple[str, ...]) -> Any:
    for path in paths:
        value: Any = payload
        for key in path:
            if not isinstance(value, dict) or key not in value:
                value = None
                break
            value = value[key]
        if value is not None and value != "":
            return value
    return None


def _normalize_github_repository(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith(("https://", "http://")):
        parsed = urllib.parse.urlparse(text)
        if parsed.hostname not in {"github.com", "www.github.com"}:
            return None
        parts = [part for part in parsed.path.strip("/").split("/") if part]
        if len(parts) != 2:
            return None
        text = "/".join(parts)
    text = text.removesuffix(".git").strip("/")
    return text if GITHUB_REPOSITORY.fullmatch(text) else None


def _normalize_sha256(value: Any) -> str | None:
    digest = str(value or "").strip().lower()
    if digest.startswith("sha256:"):
        digest = digest[7:]
    return digest if SHA256.fullmatch(digest) else None


def _workflow_run_id(value: Any, repository: str) -> int | None:
    if isinstance(value, dict):
        value = _first_value(value, ("id",), ("run_id",), ("url",), ("html_url",))
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return value
    text = str(value or "").strip()
    if text.isdigit() and int(text) > 0:
        return int(text)
    if not text.startswith(("https://", "http://")):
        return None
    parsed = urllib.parse.urlparse(text)
    if parsed.hostname not in {"github.com", "www.github.com"}:
        return None
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 5 or parts[2:4] != ["actions", "runs"]:
        return None
    if f"{parts[0]}/{parts[1]}".casefold() != repository.casefold():
        return None
    return int(parts[4]) if parts[4].isdigit() and int(parts[4]) > 0 else None


def _source_claim(
    payload: Any,
    *,
    evidence: str,
    schema_mode: str,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(payload, dict):
        return None, f"{evidence}: JSON root must be an object"

    schema = _first_value(payload, ("schema",), ("schema_version",), ("$schema",))
    if schema_mode == "source" and schema != SOURCE_SCHEMA:
        return None, f"{evidence}: schema must be {SOURCE_SCHEMA}"
    if schema_mode == "build" and schema not in BUILD_INFO_SCHEMAS:
        return None, f"{evidence}: unsupported or missing build-info schema"
    if schema_mode == "manifest" and schema not in DEPLOYMENT_MANIFEST_SCHEMAS:
        return None, f"{evidence}: unsupported or missing deployment manifest schema"

    repository = _normalize_github_repository(
        _first_value(
            payload,
            ("source", "repository"),
            ("source", "repository_url"),
            ("source", "repo"),
            ("source_repository",),
            ("source_repo",),
            ("github_repository",),
            ("build", "source_repository"),
            ("build", "repository"),
        )
    )
    if repository is None:
        return None, f"{evidence}: valid GitHub source repository is required"

    source_revision = str(
        _first_value(
            payload,
            ("source", "commit"),
            ("source", "revision"),
            ("source", "sha"),
            ("source_revision",),
            ("source_commit",),
            ("source_sha",),
            ("git_sha",),
            ("build", "source_revision"),
            ("build", "source_commit"),
            ("build", "source_sha"),
            ("build", "git_sha"),
            ("build", "revision"),
        )
        or ""
    ).lower()
    if not SHA40.fullmatch(source_revision):
        return None, f"{evidence}: immutable 40-hex source commit is required"

    hf_revision = str(
        _first_value(
            payload,
            ("deployment", "hf_revision"),
            ("deployment", "revision"),
            ("runtime", "hf_revision"),
            ("runtime", "revision"),
            ("hf_revision",),
            ("deployed_revision",),
            ("space_revision",),
        )
        or ""
    ).lower()
    if not SHA40.fullmatch(hf_revision):
        return None, f"{evidence}: immutable 40-hex Hugging Face revision is required"

    artifact_digest = _normalize_sha256(
        _first_value(
            payload,
            ("deployment", "artifact_set_sha256"),
            ("deployment", "artifact_digest"),
            ("deployment", "artifact_sha256"),
            ("artifact_set", "sha256"),
            ("artifact_set", "digest"),
            ("artifact_set_sha256",),
            ("artifact_digest",),
            ("artifact_sha256",),
        )
    )
    if artifact_digest is None:
        return None, f"{evidence}: valid SHA-256 artifact-set digest is required"

    workflow_run = _workflow_run_id(
        _first_value(
            payload,
            ("deployment", "workflow_run"),
            ("deployment", "workflow_run_id"),
            ("deployment", "run_id"),
            ("source", "workflow_run"),
            ("source", "workflow_run_id"),
            ("workflow_run",),
            ("workflow_run_id",),
            ("deployment_run",),
        ),
        repository,
    )
    if workflow_run is None:
        return None, f"{evidence}: valid GitHub workflow run is required"

    hf_repository_value = _first_value(
        payload,
        ("deployment", "hf_repository"),
        ("deployment", "space", "repository"),
        ("deployment", "space", "id"),
        ("deployment", "space"),
        ("destination", "repository"),
        ("hf_repository",),
        ("space",),
    )
    hf_repository = (
        str(hf_repository_value).strip()
        if isinstance(hf_repository_value, str)
        else ""
    )
    if not hf_repository:
        return None, f"{evidence}: Hugging Face destination repository is required"
    return (
        {
            "evidence": evidence,
            "repository": repository,
            "source_revision": source_revision,
            "workflow_run_id": workflow_run,
            "hf_revision": hf_revision,
            "hf_repository": hf_repository,
            "artifact_sha256": artifact_digest,
        },
        None,
    )


V2_DOCUMENT_SCHEMAS = {
    "manifest": "szl.hf-deploy-manifest/v2",
    "source": "szl.source-attestation/v2",
    "build": "szl.build-info/v2",
}


def _v2_source_claim(payload: dict[str, Any], evidence: str, mode: str):
    """Parse each exact v2 family without inventing an in-document HF revision."""
    source = payload.get("source", {})
    if not isinstance(source, dict):
        return None, f"{evidence}: invalid v2 source object"
    repository = _normalize_github_repository(_first_value(
        payload, ("source", "repository"), ("source_repository",)
    ))
    revision = _first_value(
        payload, ("source", "revision"), ("source", "commit"), ("source_revision",)
    )
    if repository is None or not isinstance(revision, str) or not SHA40.fullmatch(revision):
        return None, f"{evidence}: invalid v2 source identity"
    repository = repository.casefold()
    repository_aliases = (source.get("repository"), payload.get("source_repository"))
    revision_aliases = (source.get("revision"), source.get("commit"), payload.get("source_revision"))
    if any(
        value is not None and (_normalize_github_repository(value) or "").casefold() != repository
        for value in repository_aliases
    ) or any(value is not None and value != revision for value in revision_aliases):
        return None, f"{evidence}: contradictory v2 source identity aliases"
    claim = {
        "version": 2, "mode": mode, "evidence": evidence,
        "repository": repository, "source_revision": revision, "payload": payload,
    }
    if mode == "build":
        count = payload.get("artifact_count")
        if type(count) is not int or count <= 0 or payload.get("runtime_hash_match") is not True:
            return None, f"{evidence}: runtime artifact integrity is not established"
        claim["artifact_count"] = count
        return claim, None

    workflow = payload.get("workflow")
    destination = payload.get("destination")
    if not isinstance(workflow, dict) or not isinstance(destination, dict):
        return None, f"{evidence}: v2 workflow and destination are required"
    def positive_integer(value):
        if type(value) is int and value > 0:
            return value
        if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value):
            return int(value)
        return None

    run_id = positive_integer(workflow.get("run_id"))
    attempt = positive_integer(workflow.get("run_attempt"))
    source_ref = _first_value(payload, ("source", "ref"), ("source_ref",))
    if (
        run_id is None or attempt is None
        or (_normalize_github_repository(workflow.get("repository")) or "").casefold() != repository
        or not isinstance(source_ref, str) or not source_ref.startswith("refs/heads/")
        or any(value is not None and value != source_ref for value in (source.get("ref"), payload.get("source_ref")))
        or workflow.get("ref") != source_ref
        or destination.get("repo_type") != "space"
        or not isinstance(destination.get("repo_id"), str)
        or not destination["repo_id"]
    ):
        return None, f"{evidence}: invalid v2 workflow or destination identity"
    deployment = payload.get("deployment")
    if deployment is not None and not isinstance(deployment, dict):
        return None, f"{evidence}: invalid v2 deployment object"
    if isinstance(deployment, dict) and deployment.get("workflow_run") is not None:
        if _workflow_run_id(deployment["workflow_run"], repository) != run_id:
            return None, f"{evidence}: contradictory deployment workflow run"
    claim.update({
        "workflow_run_id": run_id, "workflow_run_attempt": attempt,
        "source_ref": source_ref, "hf_repository": destination["repo_id"],
    })
    if mode == "source":
        integrity = payload.get("artifact_integrity")
        if (
            payload.get("manifest_schema") != V2_DOCUMENT_SCHEMAS["manifest"]
            or not isinstance(integrity, dict) or integrity.get("status") != "MATCH"
            or type(integrity.get("checked")) is not int or integrity["checked"] <= 0
            or integrity.get("failures") != []
        ):
            return None, f"{evidence}: runtime artifact integrity is not established"
        claim["artifact_count"] = integrity["checked"]
    else:
        artifacts = payload.get("artifacts")
        if not isinstance(artifacts, dict) or not 0 < len(artifacts) <= 128:
            return None, f"{evidence}: bounded nonempty artifact map is required"
        for path, digest in artifacts.items():
            if (
                not isinstance(path, str) or not path or len(path) > 512
                or path.startswith("/") or "\\" in path or "%" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))
                or any(ord(char) < 32 for char in path)
                or not isinstance(digest, str) or not SHA256.fullmatch(digest)
            ):
                return None, f"{evidence}: invalid artifact path or digest"
        claim["artifacts"] = artifacts
        claim["artifact_count"] = len(artifacts)
        claim["artifact_sha256"] = hashlib.sha256(json.dumps(
            artifacts, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest()
    return claim, None


def _read_source_document(
    url: str,
    *,
    evidence: str,
    schema_mode: str,
    headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any] | None, str, str | None, int]:
    payload, _, error = request_json(
        url,
        headers=headers or {"Accept": "application/json"},
        timeout=12,
        retries=0,
    )
    if error:
        if error in {"http404", "http410"}:
            return None, "ABSENT", error, _http_status(error)
        if error.startswith("invalid-json:"):
            return None, "INVALID", f"{evidence}: HTTP success did not return JSON", 200
        return None, "UNKNOWN", f"{evidence}: {error}", _http_status(error)
    schema = payload.get("schema") if isinstance(payload, dict) else None
    if schema == "szl.deployment-source/v3":
        return None, "UNKNOWN", f"{evidence}: attestation reference has not been verified", 200
    if schema_mode == "build" and isinstance(payload, dict) and schema is None:
        return None, "UNKNOWN", f"{evidence}: versioned build evidence is unavailable", 200
    if schema == V2_DOCUMENT_SCHEMAS[schema_mode]:
        claim, validation_error = _v2_source_claim(payload, evidence, schema_mode)
        return (None, "INVALID", validation_error, 200) if validation_error else (claim, "VALID", None, 200)
    claim, validation_error = _source_claim(
        payload,
        evidence=evidence,
        schema_mode=schema_mode,
    )
    if validation_error:
        return None, "INVALID", validation_error, 200
    return claim, "VALID", None, 200


def _binding_result(
    state: str,
    *,
    error: str | None,
    claim: dict[str, Any] | None = None,
    evidence: list[str] | None = None,
    build_info_http: int | None = None,
    build_info_error: str | None = None,
) -> dict[str, Any]:
    claim = claim or {}
    return {
        "source_binding_state": state,
        "source_binding_error": error,
        "source_evidence": sorted(evidence or []),
        "source_repository": claim.get("repository"),
        "source_revision": claim.get("source_revision"),
        "source_workflow_run_id": claim.get("workflow_run_id"),
        "source_hf_revision": claim.get("hf_revision"),
        "source_artifact_sha256": claim.get("artifact_sha256"),
        "build_info_http": build_info_http,
        "build_info_error": build_info_error,
    }


def _github_headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        **token_header(("GITHUB_TOKEN", "GH_TOKEN", "SZL_GITHUB_TOKEN")),
    }


def _authenticate_github_claim(
    claim: dict[str, Any],
) -> tuple[str, str | None]:
    headers = _github_headers()
    if "Authorization" not in headers:
        return "UNKNOWN", "GitHub authentication is unavailable"

    repository = claim["repository"]
    revision = claim["source_revision"]
    encoded_repository = urllib.parse.quote(repository, safe="/")
    commit, _, commit_error = request_json(
        f"{GITHUB_API}/repos/{encoded_repository}/commits/{revision}",
        headers=headers,
        timeout=20,
        retries=1,
    )
    if commit_error or not isinstance(commit, dict):
        detail = commit_error or "invalid response"
        return "UNKNOWN", f"GitHub source commit could not be authenticated: {detail}"
    if str(commit.get("sha") or "").lower() != revision:
        return "INVALID", "GitHub source commit response does not match the claim"
    verification = _first_value(commit, ("commit", "verification"))
    if not isinstance(verification, dict):
        return "UNKNOWN", "GitHub source signature evidence is unavailable"
    if verification.get("verified") is not True or verification.get("reason") != "valid":
        return "INVALID", "GitHub source commit signature is not verified"

    run_id = claim["workflow_run_id"]
    run_endpoint = f"{GITHUB_API}/repos/{encoded_repository}/actions/runs/{run_id}"
    if claim.get("workflow_run_attempt") is not None:
        run_endpoint += f"/attempts/{claim['workflow_run_attempt']}"
    run, _, run_error = request_json(
        run_endpoint,
        headers=headers,
        timeout=20,
        retries=1,
    )
    if run_error or not isinstance(run, dict):
        detail = run_error or "invalid response"
        return "UNKNOWN", f"GitHub workflow run could not be authenticated: {detail}"
    if type(run.get("id")) is not int or run.get("id") != run_id:
        return "INVALID", "GitHub workflow run ID does not match the claim"
    if str(run.get("head_sha") or "").lower() != revision:
        return "INVALID", "GitHub workflow run head does not match the source commit"
    run_repository = _normalize_github_repository(_first_value(run, ("repository", "full_name")))
    if run_repository is None or run_repository.casefold() != repository.casefold():
        return "INVALID", "GitHub workflow run repository does not match the claim"
    if claim.get("workflow_run_attempt") is not None and (
        type(run.get("run_attempt")) is not int
        or run["run_attempt"] != claim["workflow_run_attempt"]
    ):
        return "INVALID", "GitHub workflow run attempt does not match the manifest"
    if claim.get("source_ref") is not None and (
        f"refs/heads/{run.get('head_branch')}" != claim["source_ref"]
    ):
        return "INVALID", "GitHub workflow source ref does not match the manifest"
    if run.get("status") != "completed":
        return "UNKNOWN", "GitHub workflow run is not terminal"
    if run.get("conclusion") != "success":
        return "INVALID", "GitHub workflow run did not conclude successfully"
    workflow_identity = " ".join(
        str(run.get(key) or "")
        for key in ("name", "path")
    ).casefold()
    if not any(marker in workflow_identity for marker in DEPLOYMENT_WORKFLOW_MARKERS):
        jobs_payload, _, jobs_error = request_json(
            f"{run_endpoint}/jobs",
            headers=headers,
            timeout=20,
            retries=1,
        )
        if jobs_error or not isinstance(jobs_payload, dict):
            return (
                "UNKNOWN",
                "GitHub workflow run could not be bound to a Hugging Face deployment",
            )
        job_identity = " ".join(
            str(job.get("name") or "")
            for job in (jobs_payload.get("jobs") or [])
            if isinstance(job, dict)
            and job.get("status") == "completed"
            and job.get("conclusion") == "success"
            and type(job.get("run_id")) is int and job["run_id"] == run_id
            and job.get("head_sha") == revision
        ).casefold()
        if not any(
            marker in f"{workflow_identity} {job_identity}"
            for marker in DEPLOYMENT_WORKFLOW_MARKERS
        ):
            return (
                "INVALID",
                "GitHub workflow run is not a Hugging Face deployment workflow",
            )
    return "OBSERVED", None


ATTESTATION_MAX_BYTES = 2 * 1024 * 1024
_ATTESTATION_PAYLOAD_MAX = 512 * 1024


def _declared_artifact_provenance(claims):
    """Return the runtime's own statement about which manifest it serves.

    A measured-byte comparison proves the Space serves the manifest's inventory.
    It cannot prove the manifest itself came from the signed run, because a
    manifest is only a file. The runtime therefore declares the subject digest
    GitHub attested for it, and the census checks that declaration against the
    bytes it read and against GitHub's own attestation index.
    """
    for claim in claims:
        payload = claim.get("payload")
        if not isinstance(payload, dict):
            continue
        containers = [payload]
        deployment = payload.get("deployment")
        if isinstance(deployment, dict):
            containers.append(deployment)
        for container in containers:
            candidate = container.get("artifact_provenance")
            if isinstance(candidate, dict):
                return candidate
    return None


def _attestation_names_subject(entry: Any, digest: str) -> bool:
    """Return True when this attestation statement names the manifest digest.

    Asking GitHub by digest proves SOMETHING in the repository has that digest.
    The statement itself is the stronger evidence: it lists subject names and
    digests, so the census reads it and requires the served manifest digest to
    appear as a subject. Anything unreadable is treated as "not proven".
    """
    if not isinstance(entry, dict):
        return False
    bundle = entry.get("bundle")
    if not isinstance(bundle, dict):
        return False
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict):
        return False
    payload = envelope.get("payload")
    if not isinstance(payload, str) or not payload or len(payload) > _ATTESTATION_PAYLOAD_MAX:
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
        statement = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        return False
    if not isinstance(statement, dict):
        return False
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects:
        return False
    for subject in subjects:
        if not isinstance(subject, dict):
            continue
        digests = subject.get("digest")
        if isinstance(digests, dict) and str(digests.get("sha256") or "").lower() == digest:
            return True
    return False


def _measured_manifest_provenance(
    manifest_url: str,
    subject_sha256: str,
    repository: str,
    headers: dict[str, str],
    headers_hf: dict[str, str],
):
    """Bind the served manifest bytes to a GitHub attestation for this repository.

    Returns ``(state, error, measured_digest)``. The digest is reported either
    way so an operator can reproduce the check by hand.
    """
    body, _, error = request_bytes(
        manifest_url, headers=headers_hf, timeout=12, retries=0,
        max_bytes=ATTESTATION_MAX_BYTES,
    )
    if error or body is None:
        return "UNKNOWN", "served manifest bytes could not be measured", None
    digest = hashlib.sha256(body).hexdigest()
    if digest != subject_sha256:
        return (
            "INVALID",
            "declared manifest subject digest contradicts the served manifest bytes",
            digest,
        )
    attestation_url = (
        f"{GITHUB_API}/repos/{urllib.parse.quote(repository, safe='/')}"
        f"/attestations/{digest}"
    )
    payload, _, error = request_json(
        attestation_url, headers=headers, timeout=20, retries=1
    )
    if error or not isinstance(payload, dict):
        return (
            "UNKNOWN",
            f"GitHub attestation lookup for the served manifest failed: {error or 'invalid response'}",
            digest,
        )
    attestations = payload.get("attestations")
    if not isinstance(attestations, list) or not attestations:
        return (
            "INVALID",
            "GitHub holds no attestation for the digest of the served manifest",
            digest,
        )
    if not any(_attestation_names_subject(entry, digest) for entry in attestations):
        return (
            "INVALID",
            "GitHub attestations do not name the served manifest digest as a "
            "statement subject",
            digest,
        )
    return "OBSERVED", None, digest



def _resolve_v2_binding(claims, repo_id, repo_revision, runtime_revision):
    """Corroborate three v2 documents, immutable bytes, and signed source/run."""
    by_mode = {claim.get("mode"): claim for claim in claims}
    if any(claim.get("version") != 2 for claim in claims):
        return "INVALID", "source evidence mixes incompatible schema families", None
    if set(by_mode) != {"manifest", "source", "build"}:
        return "UNKNOWN", "v2 binding requires immutable manifest, runtime source, and build evidence", None
    manifest, source, build = (by_mode[key] for key in ("manifest", "source", "build"))
    for key in ("repository", "source_revision", "artifact_count"):
        if source[key] != manifest[key] or build[key] != manifest[key]:
            return "INVALID", f"v2 source evidence disagrees on {key}", None
    for key in ("workflow_run_id", "workflow_run_attempt", "source_ref", "hf_repository"):
        if source[key] != manifest[key]:
            return "INVALID", f"v2 source evidence disagrees on {key}", None
    if not SHA40.fullmatch(repo_revision) or not runtime_revision:
        return "UNKNOWN", "immutable Hugging Face repository/runtime revision is unavailable", None
    if not SHA40.fullmatch(runtime_revision) or repo_revision != runtime_revision:
        return "INVALID", "repository and runtime Hugging Face revisions do not match", None
    if manifest["hf_repository"] != repo_id:
        return "INVALID", "v2 destination does not match the observed Space", None
    for document in claims:
        payload = document["payload"]
        deployment = payload.get("deployment")
        if isinstance(deployment, dict):
            target = deployment.get("hf_space")
            if target is not None and target != repo_id:
                return "INVALID", "runtime destination contradicts the manifest", None
        revisions = [payload.get(key) for key in (
            "expected_huggingface_revision", "observed_huggingface_revision"
        )]
        if isinstance(deployment, dict):
            revisions.append(deployment.get("hf_revision"))
        if any(value is not None and value != repo_revision for value in revisions):
            return "INVALID", "explicit runtime HF revision contradicts the provider", None
    claim = {key: value for key, value in manifest.items() if key != "payload"}
    claim["hf_revision"] = repo_revision
    github_state, github_error = _authenticate_github_claim(claim)
    if github_state == "INVALID":
        return github_state, github_error, claim
    total_bytes = 0
    artifact_error = None
    for path, expected in manifest["artifacts"].items():
        remaining = 16 * 1024 * 1024 - total_bytes
        if remaining <= 0:
            artifact_error = "immutable artifact verification exceeded its byte budget"
            break
        artifact_url = (
            f"{HF}/spaces/{urllib.parse.quote(repo_id, safe='/')}/resolve/"
            f"{repo_revision}/{urllib.parse.quote(path, safe='/')}"
        )
        read_limit = min(4 * 1024 * 1024, remaining)
        body, _, error = request_bytes(
            artifact_url, headers=hf_headers(), timeout=12, retries=0,
            max_bytes=read_limit,
        )
        if error or body is None:
            # A failed/oversized read may have consumed its full allowance.
            total_bytes += read_limit
            artifact_error = "immutable artifact bytes could not be verified"
            continue
        total_bytes += len(body)
        if hashlib.sha256(body).hexdigest() != expected:
            return "INVALID", "immutable artifact digest does not match the manifest", claim
    if artifact_error:
        return "UNKNOWN", artifact_error, claim
    if github_state != "OBSERVED":
        return github_state, github_error, claim
    provenance = _declared_artifact_provenance(claims)
    if provenance is None:
        return (
            "UNKNOWN",
            "artifact provenance linking the manifest to the signed GitHub run is "
            "unavailable: the runtime declares no artifact_provenance subject",
            claim,
        )
    subject = str(provenance.get("subject_sha256") or "").strip().lower()
    if not SHA256.fullmatch(subject):
        return (
            "INVALID",
            "declared artifact provenance subject is not a SHA-256 digest",
            claim,
        )
    manifest_path = str(manifest.get("evidence") or "")
    if not manifest_path:
        return "UNKNOWN", "served manifest identity is unavailable", claim
    manifest_url = (
        f"{HF}/spaces/{urllib.parse.quote(repo_id, safe='/')}/resolve/"
        f"{repo_revision}/{urllib.parse.quote(manifest_path, safe='/')}"
    )
    state, error, measured = _measured_manifest_provenance(
        manifest_url,
        subject,
        str(manifest.get("repository") or ""),
        _github_headers(),
        hf_headers(),
    )
    if measured is not None:
        claim["manifest_subject_sha256"] = measured
    if state != "OBSERVED":
        return state, error, claim
    return "OBSERVED", None, claim


def _resolve_space_source_binding(
    item: dict[str, Any],
    root_url: str,
) -> dict[str, Any]:
    repo_id = str(item.get("id") or "unknown")
    runtime = item.get("runtime") if isinstance(item.get("runtime"), dict) else {}
    repo_revision = str(item.get("sha") or "").lower()
    runtime_revision = str(
        runtime.get("sha")
        or runtime.get("revision")
        or runtime.get("hf_revision")
        or ""
    ).lower()

    documents: list[tuple[dict[str, Any] | None, str, str | None, int]] = []
    build_document = _read_source_document(
        urllib.parse.urljoin(root_url, "api/build-info"),
        evidence="api/build-info",
        schema_mode="build",
    )
    documents.append(build_document)
    build_info_error = build_document[2] if build_document[1] != "VALID" else None
    build_info_http = build_document[3]

    documents.append(
        _read_source_document(
            urllib.parse.urljoin(root_url, ".well-known/szl-source.json"),
            evidence=".well-known/szl-source.json",
            schema_mode="source",
        )
    )

    repo_paths = siblings(item)
    manifest_paths = [
        path
        for path in DEPLOYMENT_MANIFEST_PATHS
        if item.get("siblings") is None or path in repo_paths
    ]
    if SHA40.fullmatch(repo_revision):
        for path in manifest_paths:
            manifest_url = (
                f"{HF}/spaces/{urllib.parse.quote(repo_id, safe='/')}/resolve/"
                f"{repo_revision}/{urllib.parse.quote(path, safe='/')}"
            )
            documents.append(
                _read_source_document(
                    manifest_url,
                    evidence=path,
                    schema_mode="manifest",
                    headers=hf_headers(),
                )
            )

    claims = [
        document
        for document, state, _, _ in documents
        if state == "VALID" and document
    ]
    invalid_errors = [
        error for _, state, error, _ in documents if state == "INVALID" and error
    ]
    unknown_errors = [
        error for _, state, error, _ in documents if state == "UNKNOWN" and error
    ]
    evidence = [str(claim["evidence"]) for claim in claims]

    if invalid_errors:
        return _binding_result(
            "INVALID",
            error="; ".join(invalid_errors),
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    if not claims:
        state = "UNKNOWN" if unknown_errors else "UNAVAILABLE"
        return _binding_result(
            state,
            error=(
                "; ".join(unknown_errors)
                if unknown_errors
                else "no source evidence observed"
            ),
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )

    if any(claim.get("version") == 2 for claim in claims):
        state, error, claim = _resolve_v2_binding(claims, repo_id, repo_revision, runtime_revision)
        if state == "OBSERVED" and unknown_errors:
            state, error = "UNKNOWN", "; ".join(unknown_errors)
        return _binding_result(
            state, error=error, claim=claim, evidence=evidence,
            build_info_http=build_info_http, build_info_error=build_info_error,
        )

    claim = claims[0]
    for key in (
        "repository",
        "source_revision",
        "workflow_run_id",
        "hf_revision",
        "artifact_sha256",
    ):
        if any(other[key] != claim[key] for other in claims[1:]):
            return _binding_result(
                "INVALID",
                error=f"source evidence disagrees on {key}",
                evidence=evidence,
                build_info_http=build_info_http,
                build_info_error=build_info_error,
            )

    if not SHA40.fullmatch(repo_revision):
        return _binding_result(
            "UNKNOWN",
            error="immutable Hugging Face repository revision is unavailable",
            claim=claim,
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    if not runtime_revision:
        return _binding_result(
            "UNKNOWN",
            error="runtime Hugging Face revision is unavailable",
            claim=claim,
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    if not SHA40.fullmatch(runtime_revision):
        return _binding_result(
            "INVALID",
            error="runtime Hugging Face revision is malformed",
            claim=claim,
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    if repo_revision != runtime_revision or claim["hf_revision"] != repo_revision:
        return _binding_result(
            "INVALID",
            error="claimed, repository, and runtime Hugging Face revisions do not match",
            claim=claim,
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    for other in claims:
        claimed_repo = str(other.get("hf_repository") or "").strip()
        if not claimed_repo or claimed_repo.casefold() != repo_id.casefold():
            return _binding_result(
                "INVALID",
                error="claimed Hugging Face repository does not match the observed Space",
                claim=claim,
                evidence=evidence,
                build_info_http=build_info_http,
                build_info_error=build_info_error,
            )
    if unknown_errors:
        return _binding_result(
            "UNKNOWN",
            error="; ".join(unknown_errors),
            claim=claim,
            evidence=evidence,
            build_info_http=build_info_http,
            build_info_error=build_info_error,
        )

    if not (
        any(name in DEPLOYMENT_MANIFEST_PATHS for name in evidence)
        and any(name in {"api/build-info", ".well-known/szl-source.json"} for name in evidence)
    ):
        return _binding_result(
            "UNKNOWN", error="runtime evidence and an immutable manifest are both required",
            claim=claim, evidence=evidence, build_info_http=build_info_http,
            build_info_error=build_info_error,
        )
    github_state, github_error = _authenticate_github_claim(claim)
    if github_state == "OBSERVED":
        # Signed source and a successful run do not bind a caller-supplied
        # artifact digest to that build. Agreement alone must not promote v1.
        github_state = "UNKNOWN"
        github_error = (
            "v1 metadata agrees, but artifact provenance linking the manifest "
            "to the signed GitHub run is unavailable"
        )
    return _binding_result(
        github_state,
        error=github_error,
        claim=claim,
        evidence=evidence,
        build_info_http=build_info_http,
        build_info_error=build_info_error,
    )

def normalize_space(item: dict[str, Any]) -> dict[str, Any]:
    repo_id = str(item.get("id") or "unknown")
    runtime = item.get("runtime") if isinstance(item.get("runtime"), dict) else {}
    root_url = space_runtime_url(item)
    stage = runtime.get("stage") or "unknown"
    probe_allowed = stage == "RUNNING" and bool(root_url)
    root_probe = (
        http_probe(root_url)
        if probe_allowed
        else {"http": 0, "error": (
            "provider not running" if stage != "RUNNING" else "runtime URL unavailable"
        )}
    )
    sdk = item.get("sdk")
    dynamic = sdk not in {None, "static"}
    healthz_probe = (
        http_probe(urllib.parse.urljoin(root_url, "healthz"))
        if dynamic and probe_allowed
        else {}
    )
    healthz = healthz_probe.get("http")
    source_binding = (
        _resolve_space_source_binding(item, root_url)
        if dynamic and probe_allowed
        else _binding_result(
            "UNAVAILABLE" if dynamic else "NOT_APPLICABLE",
            error=(
                "provider not running" if stage != "RUNNING" else "runtime URL unavailable"
            ) if dynamic else None,
        )
    )
    source_revision = source_binding.get("source_revision")
    source_binding_state = source_binding["source_binding_state"]
    readiness = collect_space_readiness(item, root_url, source_binding)
    reachable = 200 <= int(root_probe.get("http") or 0) < 400
    if stage != "RUNNING" or not reachable:
        operational_state = "DEGRADED"
    elif not dynamic:
        operational_state = "STATIC_REACHABLE"
    elif healthz == 200 and source_binding_state == "OBSERVED":
        operational_state = "OPERATIONAL_SOURCE_BOUND"
    elif healthz == 200:
        operational_state = "RUNTIME_HEALTHY_UNBOUND"
    else:
        operational_state = "REACHABLE_UNVERIFIED"

    repo_siblings = siblings(item)
    card_data = item.get("cardData") or item.get("card_data") or {}
    if not isinstance(card_data, dict):
        card_data = {}
    tags = item.get("tags") if isinstance(item.get("tags"), list) else []
    license_declared = bool(card_data.get("license")) or any(
        str(tag).startswith("license:") for tag in tags
    )
    return {
        "id": repo_id,
        "sha": item.get("sha"),
        "last_modified": item.get("lastModified"),
        "private": item.get("private"),
        "likes": item.get("likes"),
        "sdk": sdk,
        "stage": stage,
        "hardware": runtime.get("hardware") or runtime.get("requestedHardware"),
        "subdomain": item.get("subdomain"),
        "runtime_url": root_url,
        "http": root_probe.get("http"),
        "probe_error": root_probe.get("error"),
        "healthz": healthz,
        "healthz_error": healthz_probe.get("error"),
        "healthz_contract": healthz == 200,
        "build_info_http": source_binding.get("build_info_http"),
        "build_info_error": source_binding.get("build_info_error"),
        "source_binding_error": source_binding.get("source_binding_error"),
        "source_evidence": source_binding.get("source_evidence"),
        "source_repository": source_binding.get("source_repository"),
        "source_revision": source_revision,
        "source_workflow_run_id": source_binding.get("source_workflow_run_id"),
        "source_hf_revision": source_binding.get("source_hf_revision"),
        "source_artifact_sha256": source_binding.get("source_artifact_sha256"),
        "source_binding_state": source_binding_state,
        "operational_state": operational_state,
        "runtime_revision": runtime.get("sha"),
        **readiness,
        "card_present": (
            "README.md" in repo_siblings
            if item.get("siblings") is not None
            else None
        ),
        "license_declared": license_declared,
        "managed_marker_present": (
            "SZL_ESTATE_MANAGED.json" in repo_siblings
            if item.get("siblings") is not None
            else None
        ),
        "card_state": (
            "COMPLETE"
            if "README.md" in repo_siblings and license_declared
            else "INCOMPLETE"
            if item.get("siblings") is not None
            else "UNKNOWN"
        ),
        "url": f"{HF}/spaces/{repo_id}",
    }


def _full_kernel(item: dict[str, Any]) -> dict[str, Any]:
    repo_id = str(item.get("id") or "unknown")
    detail, _, detail_error = request_json(
        f"{HF}/api/kernels/{urllib.parse.quote(repo_id, safe='/')}",
        headers=hf_headers(),
        timeout=30,
        retries=1,
    )
    source = detail if isinstance(detail, dict) else item
    revision = str(source.get("sha") or "").lower()
    paths: set[str] | None = None
    tree_error: str | None = None
    if SHA40.fullmatch(revision):
        tree, _, tree_error = request_json(
            f"{HF}/api/kernels/{urllib.parse.quote(repo_id, safe='/')}/tree/"
            f"{revision}?recursive=true",
            headers=hf_headers(),
            timeout=45,
            retries=1,
        )
        if isinstance(tree, list):
            paths = {
                str(entry.get("path") or "")
                for entry in tree
                if isinstance(entry, dict)
                and entry.get("type") in {"file", "blob"}
                and entry.get("path")
            }
        elif tree_error is None:
            tree_error = "unexpected non-list tree payload"
    else:
        tree_error = "immutable kernel revision unavailable"

    required = {"README.md", "contract.json"}
    missing = sorted(required - (paths or set()))
    build_present = any(path.startswith("build/") for path in paths or set())
    if not build_present:
        missing.append("build/**")
    if paths is None:
        contract_state = "UNKNOWN"
    elif missing:
        contract_state = "INCOMPLETE"
    else:
        contract_state = "COMPLETE"
    return {
        "id": repo_id,
        "sha": revision if SHA40.fullmatch(revision) else None,
        "last_modified": source.get("lastModified"),
        "private": source.get("private"),
        "likes": source.get("likes"),
        "downloads_30d": source.get("downloads"),
        "metadata_state": "OBSERVED" if detail_error is None else "UNKNOWN",
        "metadata_error": detail_error,
        "tree_state": "OBSERVED" if paths is not None else "UNKNOWN",
        "tree_error": tree_error,
        "file_count_observed": len(paths) if paths is not None else None,
        "build_variants_present": build_present if paths is not None else None,
        "contract_state": contract_state,
        "contract_missing": missing,
        "selfcheck_state": "NOT_EXECUTED_BY_CENSUS",
        "url": f"{HF}/kernels/{repo_id}",
    }


def _full_bucket(item: dict[str, Any]) -> dict[str, Any]:
    bucket_id = str(item.get("id") or "unknown")
    tree, _, tree_error = request_json(
        f"{HF}/api/buckets/{urllib.parse.quote(bucket_id, safe='/')}/tree?recursive=true",
        headers=hf_headers(),
        timeout=30,
        retries=1,
    )
    paths = (
        {
            str(entry.get("path") or "")
            for entry in tree
            if isinstance(entry, dict) and entry.get("path")
        }
        if isinstance(tree, list)
        else None
    )
    return {
        "id": bucket_id,
        "private": item.get("private"),
        "created_at": item.get("createdAt"),
        "updated_at": item.get("updatedAt"),
        "size_bytes": item.get("size"),
        "total_files": item.get("totalFiles"),
        "tree_state": "OBSERVED" if paths is not None else "UNKNOWN",
        "tree_error": tree_error,
        "readme_present": "README.md" in (paths or set()),
        "documentation_state": (
            "COMPLETE"
            if paths is not None and "README.md" in paths
            else "INCOMPLETE"
            if paths is not None
            else "UNKNOWN"
        ),
        "url": f"{HF}/buckets/{bucket_id}",
    }


def asset_result(items: list[dict[str, Any]] | None, error: str | None):
    has_items = items is not None
    has_error = error is not None
    return {
        "ok": has_items and not has_error,
        "partial": has_items and has_error,
        "count": len(items) if has_items else None,
        "error": error,
        "items": items if has_items else [],
    }


def _paths() -> dict[str, str]:
    models = query(
        "/api/models",
        [("author", HF_ORG), ("limit", "500")]
        + [
            ("expand[]", value)
            for value in (
                "author",
                "lastModified",
                "private",
                "sha",
                "pipeline_tag",
                "downloads",
                "likes",
                "siblings",
                "cardData",
                "tags",
            )
        ],
    )
    datasets = query(
        "/api/datasets",
        [("author", HF_ORG), ("limit", "500")]
        + [
            ("expand[]", value)
            for value in (
                "author",
                "lastModified",
                "private",
                "sha",
                "downloads",
                "likes",
                "siblings",
                "cardData",
                "tags",
            )
        ],
    )
    spaces = query(
        "/api/spaces",
        [("author", HF_ORG), ("limit", "500")]
        + [
            ("expand[]", value)
            for value in (
                "author",
                "lastModified",
                "private",
                "sha",
                "sdk",
                "runtime",
                "subdomain",
                "likes",
                "siblings",
                "cardData",
                "tags",
            )
        ],
    )
    kernels = query(
        "/api/kernels",
        [("author", HF_ORG), ("limit", "500")],
    )
    collections = query(
        "/api/collections",
        [("owner", HF_ORG), ("sort", "lastModified"), ("limit", "100")],
    )
    return {
        "models": models,
        "datasets": datasets,
        "spaces": spaces,
        "kernels": kernels,
        "collections": collections,
        "buckets": f"/api/buckets/{HF_ORG}",
    }


def _full_collection(item: dict[str, Any]) -> tuple[dict[str, Any], set[str]]:
    slug = str(item.get("slug") or item.get("id") or "")
    detail, _, error = request_json(
        f"{HF}/api/collections/{slug}",
        headers=hf_headers(),
        timeout=20,
        retries=1,
    )
    source = detail if isinstance(detail, dict) else item
    members = source.get("items") if isinstance(source.get("items"), list) else []
    counts: dict[str, int] = {}
    normalized_members = []
    bucket_ids: set[str] = set()
    for member in members:
        if not isinstance(member, dict):
            continue
        member_type = str(member.get("type") or member.get("item_type") or "unknown")
        member_id = str(member.get("id") or member.get("item_id") or "unknown")
        counts[member_type] = counts.get(member_type, 0) + 1
        if member_type == "bucket":
            bucket_ids.add(member_id)
        normalized_members.append({"id": member_id, "type": member_type})
    return (
        {
            "slug": slug,
            "title": source.get("title"),
            "owner": source.get("owner"),
            "private": source.get("private"),
            "last_updated": source.get("lastUpdated") or source.get("last_updated"),
            "upvotes": source.get("upvotes"),
            "item_counts": counts,
            "items": normalized_members,
            "complete": error is None,
            "detail_error": error,
            "url": f"{HF}/collections/{slug}",
        },
        bucket_ids,
    )


def collect_huggingface() -> dict[str, Any]:
    authentication = collect_hf_authentication()
    admin_export_allowed = (
        authentication.get("identity_authenticated") is True
        and authentication.get("organization_admin_role_observed") is True
    )
    export_before = (
        hf_paginate(HF_REPOSITORY_EXPORT_PATH)
        if admin_export_allowed
        else (None, "admin authority unproven")
    )
    paths = _paths()
    with cf.ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            name: executor.submit(hf_paginate, path) for name, path in paths.items()
        }
        raw = {name: future.result() for name, future in futures.items()}

    models_raw, models_error = raw["models"]
    datasets_raw, datasets_error = raw["datasets"]
    spaces_raw, spaces_error = raw["spaces"]
    kernels_raw, kernels_error = raw["kernels"]
    collections_raw, collections_error = raw["collections"]
    buckets_raw, buckets_error = raw["buckets"]

    models = (
        sorted(
            (normalize_model_with_integrity(item) for item in models_raw),
            key=lambda value: value["id"],
        )
        if models_raw is not None
        else None
    )
    datasets = (
        sorted(
            (normalize_hf_repo(item, "dataset") for item in datasets_raw),
            key=lambda value: value["id"],
        )
        if datasets_raw is not None
        else None
    )

    spaces: list[dict[str, Any]] | None = None
    if spaces_raw is not None:
        with cf.ThreadPoolExecutor(max_workers=6) as executor:
            spaces = sorted(
                executor.map(normalize_space, spaces_raw), key=lambda value: value["id"]
            )

    kernels: list[dict[str, Any]] | None = None
    if kernels_raw is not None:
        with cf.ThreadPoolExecutor(max_workers=6) as executor:
            kernels = sorted(
                executor.map(_full_kernel, kernels_raw), key=lambda value: value["id"]
            )

    collections: list[dict[str, Any]] | None = None
    collection_bucket_ids: set[str] = set()
    if collections_raw is not None:
        with cf.ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(_full_collection, collections_raw))
        collections = sorted(
            (collection for collection, _ in results),
            key=lambda value: value["slug"],
        )
        for _, bucket_ids in results:
            collection_bucket_ids.update(bucket_ids)

    buckets: list[dict[str, Any]] | None = None
    collection_bucket_references = sorted(collection_bucket_ids)
    if buckets_raw is not None:
        with cf.ThreadPoolExecutor(max_workers=4) as executor:
            buckets = sorted(
                executor.map(_full_bucket, buckets_raw),
                key=lambda value: str(value["id"]),
            )
    elif collection_bucket_references:
        buckets_error = (
            f"direct bucket listing unavailable ({buckets_error}); "
            "collection references preserved separately"
        )

    assets = {
        "models": asset_result(models, models_error),
        "datasets": asset_result(datasets, datasets_error),
        "spaces": asset_result(spaces, spaces_error),
        "kernels": asset_result(kernels, kernels_error),
        "collections": asset_result(collections, collections_error),
        "buckets": asset_result(buckets, buckets_error),
    }
    export_after = (
        hf_paginate(HF_REPOSITORY_EXPORT_PATH)
        if admin_export_allowed and export_before[1] is None
        else (None, "first export unavailable")
    )
    repository_export = reconcile_hf_repository_export(
        authentication, export_before, export_after, assets
    )
    authentication = finalize_hf_authentication(authentication, assets)

    collection_members: dict[str, set[str]] = {
        "model": set(),
        "dataset": set(),
        "space": set(),
    }
    if collections is not None:
        for collection in collections:
            for member in collection.get("items") or []:
                member_type = str(member.get("type") or "")
                if member_type in collection_members:
                    collection_members[member_type].add(str(member.get("id") or ""))

    collection_coverage: dict[str, Any] = {}
    for plural, singular, values in (
        ("models", "model", models),
        ("datasets", "dataset", datasets),
        ("spaces", "space", spaces),
    ):
        if values is None or collections is None:
            collection_coverage[plural] = {
                "public_total": None,
                "covered": None,
                "missing": None,
            }
            continue
        public_ids = {
            str(value.get("id")) for value in values if not value.get("private")
        }
        covered = public_ids & collection_members[singular]
        collection_coverage[plural] = {
            "public_total": len(public_ids),
            "covered": len(covered),
            "missing": sorted(public_ids - covered),
        }

    return {
        "organization": HF_ORG,
        "collection_bucket_references": collection_bucket_references,
        "authentication": authentication,
        "repository_export": repository_export,
        "assets": assets,
        "collection_coverage": collection_coverage,
        "summary": {
            **{name: source["count"] for name, source in assets.items()},
            "running_spaces": (
                sum(1 for space in spaces or [] if space.get("stage") == "RUNNING")
                if spaces is not None
                else None
            ),
            "reachable_spaces": (
                sum(
                    1
                    for space in spaces or []
                    if 200 <= int(space.get("http") or 0) < 400
                )
                if spaces is not None
                else None
            ),
            "dynamic_spaces": (
                sum(1 for space in spaces or [] if space.get("sdk") != "static")
                if spaces is not None
                else None
            ),
            "healthz_spaces": (
                sum(1 for space in spaces or [] if space.get("healthz") == 200)
                if spaces is not None
                else None
            ),
            "source_bound_spaces": (
                sum(
                    1
                    for space in spaces or []
                    if space.get("source_binding_state") == "OBSERVED"
                )
                if spaces is not None
                else None
            ),
            "operational_source_bound_spaces": (
                sum(
                    1
                    for space in spaces or []
                    if space.get("operational_state") == "OPERATIONAL_SOURCE_BOUND"
                )
                if spaces is not None
                else None
            ),
            "reachable_unverified_spaces": (
                sum(
                    1
                    for space in spaces or []
                    if space.get("operational_state") == "REACHABLE_UNVERIFIED"
                )
                if spaces is not None
                else None
            ),
            "complete_space_cards": (
                sum(
                    1 for space in spaces or [] if space.get("card_state") == "COMPLETE"
                )
                if spaces is not None
                else None
            ),
            "kernels_with_observed_metadata": (
                sum(
                    1
                    for kernel in kernels or []
                    if kernel.get("metadata_state") == "OBSERVED"
                )
                if kernels is not None
                else None
            ),
            "kernels_with_complete_contracts": (
                sum(
                    1
                    for kernel in kernels or []
                    if kernel.get("contract_state") == "COMPLETE"
                )
                if kernels is not None
                else None
            ),
            "documented_buckets": (
                sum(
                    1
                    for bucket in buckets or []
                    if bucket.get("documentation_state") == "COMPLETE"
                )
                if buckets is not None
                else None
            ),
            "models_with_observed_weights": (
                sum(
                    1
                    for model in models or []
                    if model.get("weight_state") == "weights-present"
                )
                if models is not None
                else None
            ),
            "models_with_observed_estimators": (
                sum(
                    1 for model in models or [] if model.get("estimator_files_observed")
                )
                if models is not None
                else None
            ),
            "models_with_observed_artifacts": (
                sum(
                    1
                    for model in models or []
                    if model.get("artifact_state") == "artifact-present"
                )
                if models is not None
                else None
            ),
            "models_with_classified_contracts": (
                sum(
                    1
                    for model in models or []
                    if model.get("contract") != "unclassified"
                )
                if models is not None
                else None
            ),
            "models_with_satisfied_artifact_expectations": (
                sum(
                    1
                    for model in models or []
                    if model.get("artifact_state")
                    in {
                        "artifact-present",
                        "not-required-by-contract",
                        "payload-manifest-verified",
                    }
                )
                if models is not None
                else None
            ),
            "models_with_verified_payload_manifests": (
                sum(
                    1
                    for model in models or []
                    if model.get("payload_manifest_state") == "verified"
                )
                if models is not None
                else None
            ),
            "models_with_incomplete_payload_manifests": (
                sum(
                    1
                    for model in models or []
                    if model.get("payload_manifest_state") == "incomplete"
                )
                if models is not None
                else None
            ),
        },
    }
