#!/usr/bin/env python3
"""Generate the HF artifact -> GitHub repository backlink registry (propose-only).

Closes the "GitHub points at Hugging Face, Hugging Face does not point back"
asymmetry from the 2026-12-13 zoom-out audit (szl-org-health#475/#476) as a
*generated* map instead of ~290 hand edits.

Read-only by construction: it issues anonymous GETs to the public Hugging Face
Hub API and (optionally authenticated by GITHUB_TOKEN, never printed) GETs to
the GitHub REST API. It never writes to either service and never edits a model
or dataset card. Only PUBLIC GitHub repositories are used as evidence/targets.

Usage:
  python tools/estate_backlink_registry.py --out-dir audit --stamp 20261215
  python tools/estate_backlink_registry.py --snapshot DIR --out-dir audit --stamp 20261215   # offline replay
  python tools/estate_backlink_registry.py --write-snapshot DIR ...                         # keep fetched inputs
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA = "szl.estate.hf-backlink-registry/v1"
GH_ORG = "szl-holdings"
HF_ORG = "SZLHOLDINGS"
BT = "\x60"

# Boilerplate / brand repositories that many cards link to. A link to one of
# these is not a *specific* source-repository backlink, and they are never
# proposed as a target by name affinity.
GENERIC_REPOS = frozenset(
    {
        ".github",
        "szl-brand",
        "szl-brand-campaign",
        "szl-holdings.github.io",
        "szlholdings.com",
        "szl-marketing",
        "szl-marketing-1-1",
        "szl-repo-template",
    }
)

# Weights (documented so the score is auditable, not a black box).
W_FWD_HOMEPAGE = 4  # repo homepage field points at this artifact
W_FWD_README = 2  # repo README links this artifact
W_FWD_README_CATALOG = 1  # ... but the README is a catalog of many artifacts
W_NAME_EXACT = 4  # artifact name core == repo core
W_NAME_SEQ = 2  # repo core is a token sequence inside the artifact name
W_NAME_PREFIX = 1  # artifact core is a prefix of repo core (or vice versa)
W_CARD_MENTION = 1  # card names the repo (no URL)
W_VARIANT_OF_LINKED = 3  # artifact is a GGUF/merged/candidate variant of a sibling whose card links the repo
CATALOG_THRESHOLD = 8  # a README linking >= this many HF artifacts is a catalog
HIGH, MEDIUM = 5, 3  # score thresholds

HF_URL = re.compile(
    r"huggingface\.co/((?:datasets/|spaces/)?)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.I
)
GH_URL = re.compile(r"github\.com/szl-holdings/([A-Za-z0-9_.-]+)", re.I)
VARIANT_SUFFIX = re.compile(r"(-(?:merged|gguf|candidate|lora|adapter|fp16|bf16|awq|gptq|q[0-9]_[a-z0-9_]+))+$", re.I)
UA = {"User-Agent": "szl-org-health-backlink-registry/1"}


# --------------------------------------------------------------------------- fetch
def _get(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 60) -> Tuple[bytes, Dict[str, str]]:
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https only, fixed hosts)
        return resp.read(), {k.lower(): v for k, v in resp.headers.items()}


def _paged_json(url: str, headers: Optional[Dict[str, str]] = None) -> List[Any]:
    out: List[Any] = []
    nxt: Optional[str] = url
    while nxt:
        body, hdr = _get(nxt, headers)
        out.extend(json.loads(body))
        m = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("link", ""))
        nxt = m.group(1) if m else None
    return out


def _text(url: str, headers: Optional[Dict[str, str]] = None) -> str:
    try:
        body, _ = _get(url, headers)
        return body.decode("utf-8")
    except urllib.error.HTTPError as error:
        # A repository may have no README. Transport failures and access
        # denials cannot be interpreted as empty evidence.
        if error.code == 404:
            return ""
        raise


def fetch_inputs() -> Dict[str, Any]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    gh_headers = {"Accept": "application/vnd.github+json"}
    if token:
        gh_headers["Authorization"] = "Bearer " + token
    repos = _paged_json(f"https://api.github.com/orgs/{GH_ORG}/repos?per_page=100&type=public", gh_headers)
    repos = [r for r in repos if r.get("private") is False]
    raw_hdr = {**gh_headers, "Accept": "application/vnd.github.raw"}

    def readme(r: Dict[str, Any]) -> str:
        return _text(f"https://api.github.com/repos/{GH_ORG}/{r['name']}/readme", raw_hdr)

    with ThreadPoolExecutor(8) as ex:
        readmes = list(ex.map(readme, repos))
    gh = [
        {
            "name": r["name"],
            "archived": r.get("archived"),
            "description": r.get("description"),
            "homepage": r.get("homepage"),
            "readme": rd,
        }
        for r, rd in zip(repos, readmes)
    ]
    items: List[Tuple[str, Dict[str, Any]]] = []
    for kind in ("models", "datasets", "spaces"):
        listing = _paged_json(f"https://huggingface.co/api/{kind}?author={HF_ORG}&limit=1000&full=true")
        items.extend((kind, i) for i in listing if i.get("private") is False)
    prefix = {"models": "", "datasets": "datasets/", "spaces": "spaces/"}

    def card(it: Tuple[str, Dict[str, Any]]) -> str:
        kind, item = it
        revision = item.get("sha")
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("missing or invalid Hub card revision")
        return _text(f"https://huggingface.co/{prefix[kind]}{item['id']}/raw/{revision}/README.md")

    with ThreadPoolExecutor(8) as ex:
        cards = list(ex.map(card, items))
    hf = [
        {"kind": k, "id": i["id"], "sha": i["sha"], "downloads": i.get("downloads") or 0, "likes": i.get("likes") or 0, "card": c}
        for (k, i), c in zip(items, cards)
    ]
    return {"generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "github": gh, "huggingface": hf}


# ------------------------------------------------------------------------ analysis
def _core(name: str) -> str:
    n = name.lower()
    return n[4:] if n.startswith("szl-") else n


def _tokens(name: str) -> List[str]:
    return [t for t in re.split(r"[-_.]+", _core(name)) if t]


def _has_seq(hay: List[str], needle: List[str]) -> bool:
    if not needle or len(needle) > len(hay):
        return False
    return any(hay[i : i + len(needle)] == needle for i in range(len(hay) - len(needle) + 1))


def analyze(github: List[Dict[str, Any]], huggingface: List[Dict[str, Any]], generated_utc: str) -> Dict[str, Any]:
    repos = {r["name"]: r for r in github}
    hf_ids = {(a["kind"], a["id"].split("/", 1)[1].lower()): a for a in huggingface}

    # forward evidence: which repos reference which artifact
    fwd: Dict[Tuple[str, str], List[Tuple[str, str]]] = defaultdict(list)
    catalog: Dict[str, int] = {}
    for r in github:
        blob = f"{r.get('homepage') or ''}\n{r.get('description') or ''}\n{r.get('readme') or ''}"
        seen = set()
        for m in HF_URL.finditer(blob):
            pre, ident = m.group(1).lower(), m.group(2).rstrip(".")
            if not ident.lower().startswith(HF_ORG.lower() + "/"):
                continue
            kind = {"": "models", "datasets/": "datasets", "spaces/": "spaces"}[pre]
            key = (kind, ident.split("/", 1)[1].lower())
            if key in seen:
                continue
            seen.add(key)
            via = "homepage" if r.get("homepage") and ident.lower() in (r["homepage"] or "").lower() else "readme"
            fwd[key].append((r["name"], via))
        catalog[r["name"]] = len(seen)

    # specific (non-generic) repo links already present on each card, used for variant inheritance
    card_links: Dict[Tuple[str, str], List[str]] = {}
    for key, a in hf_ids.items():
        found = {m.group(1).rstrip(".") for m in GH_URL.finditer(a.get("card") or "")} & set(repos)
        card_links[key] = sorted(x for x in found if x not in GENERIC_REPOS)

    entries = []
    for key, a in sorted(hf_ids.items(), key=lambda kv: (-(kv[1]["downloads"] or 0), kv[1]["id"])):
        kind, short = key
        card = a.get("card") or ""
        linked = sorted({m.group(1).rstrip(".") for m in GH_URL.finditer(card)} & set(repos))
        specific_links = [x for x in linked if x not in GENERIC_REPOS]
        scores: Dict[str, int] = Counter()
        why: Dict[str, List[str]] = defaultdict(list)
        for repo, via in fwd.get(key, []):
            if repo in GENERIC_REPOS:
                continue
            if via == "homepage":
                scores[repo] += W_FWD_HOMEPAGE
                why[repo].append("github homepage links this artifact")
            elif catalog.get(repo, 0) >= CATALOG_THRESHOLD:
                scores[repo] += W_FWD_README_CATALOG
                why[repo].append("github README lists this artifact (catalog-style README)")
            else:
                scores[repo] += W_FWD_README
                why[repo].append("github README links this artifact")
        parent = VARIANT_SUFFIX.sub("", short)
        if parent != short:
            for repo in card_links.get((kind, parent), []):
                scores[repo] += W_VARIANT_OF_LINKED
                why[repo].append(f"variant of {parent}, whose card links this repo")
        a_core, a_tok = _core(short), _tokens(short)
        for repo in repos:
            if repo in GENERIC_REPOS:
                continue
            r_core, r_tok = _core(repo), _tokens(repo)
            if len(r_core) < 4:
                continue
            if a_core == r_core:
                scores[repo] += W_NAME_EXACT
                why[repo].append("artifact name equals repo name")
            elif _has_seq(a_tok, r_tok) and len(r_core) >= 5:
                scores[repo] += W_NAME_SEQ
                why[repo].append("repo name is a token sequence inside the artifact name")
            elif len(a_core) >= 6 and len(r_core) >= 6 and (r_core.startswith(a_core) or a_core.startswith(r_core)):
                scores[repo] += W_NAME_PREFIX
                why[repo].append("artifact and repo names share a prefix")
            if (
                repo in why
                and len(repo) >= 6
                and re.search(r"(?<![A-Za-z0-9_.-])" + re.escape(repo) + r"(?![A-Za-z0-9_-])", card, re.I)
            ):
                scores[repo] += W_CARD_MENTION
                why[repo].append("card text names the repo")
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        best, best_score = ranked[0] if ranked else (None, 0)
        conf = "high" if best_score >= HIGH else "medium" if best_score >= MEDIUM else "low" if best_score > 0 else "none"
        # Keep historical links and scores. Only explicitly active repositories
        # qualify for new source-repository suggestions.
        target = specific_links[0] if specific_links else best
        archived = repos[target].get("archived") if target else None
        if type(archived) is not bool:
            archived = None
        if specific_links:
            status = "linked"
        elif conf in ("high", "medium") and archived is False:
            status = "proposed"
        elif best_score > 0:
            status = "candidate"
        else:
            status = "unmapped"
        mapped = status in ("proposed", "candidate")
        entries.append(
            {
                "artifact": a["id"],
                "kind": kind,
                "downloads": a.get("downloads") or 0,
                "status": status,
                "current_specific_links": specific_links,
                "current_generic_links": [x for x in linked if x in GENERIC_REPOS],
                "proposed_repo": best if mapped else (specific_links[0] if specific_links else None),
                "confidence": conf if mapped else ("existing-link" if specific_links else "none"),
                "score": best_score if mapped else None,
                "evidence": why.get(best, []) if (mapped and best) else [],
                "alternatives": [{"repo": r, "score": s} for r, s in ranked[1:4]] if mapped else [],
                "repo_archived": archived,
                "card_revision": a.get("sha"),
            }
        )
    counts = Counter((e["kind"], e["status"]) for e in entries)
    summary = {
        k: {s: counts[(k, s)] for s in ("linked", "proposed", "candidate", "unmapped")}
        for k in ("models", "datasets", "spaces")
    }
    return {
        "schema": SCHEMA,
        "generated_utc": generated_utc,
        "method": (
            "evidence-only; no artifact is mapped without at least one forward link, name-affinity match or "
            "card mention. Only explicitly active repositories are eligible for proposed edits."
        ),
        "weights": {
            "fwd_homepage": W_FWD_HOMEPAGE,
            "fwd_readme": W_FWD_README,
            "fwd_readme_catalog": W_FWD_README_CATALOG,
            "name_exact": W_NAME_EXACT,
            "name_token_sequence": W_NAME_SEQ,
            "name_prefix": W_NAME_PREFIX,
            "card_mention": W_CARD_MENTION,
            "variant_of_linked": W_VARIANT_OF_LINKED,
            "high_at": HIGH,
            "medium_at": MEDIUM,
        },
        "counts": {"github_public_repos": len(github), "hf_public_artifacts": len(entries), "by_kind_status": summary},
        "entries": entries,
    }


def proposed_card_edits(registry: Dict[str, Any], limit: int = 20) -> List[Dict[str, Any]]:
    rows = [
        e for e in registry["entries"]
        if e["status"] == "proposed" and e.get("repo_archived") is False
    ]
    rows.sort(key=lambda e: (-e["downloads"], e["artifact"]))
    return [
        {
            "artifact": e["artifact"],
            "kind": e["kind"],
            "downloads": e["downloads"],
            "repo": e["proposed_repo"],
            "confidence": e["confidence"],
            "evidence": e["evidence"],
            "line_to_add": f"**Source repository:** https://github.com/{GH_ORG}/{e['proposed_repo']}",
        }
        for e in rows[:limit]
    ]


def _c(s: Any) -> str:
    return f"{BT}{s}{BT}"


def render_markdown(registry: Dict[str, Any], stamp: str) -> str:
    c = registry["counts"]["by_kind_status"]
    lines = [
        f"# HF -> GitHub backlink registry ({stamp})",
        "",
        f"Generated {registry['generated_utc']} by {_c('tools/estate_backlink_registry.py')} (read-only; no card was edited).",
        f"Machine-readable: {_c('backlink_registry_' + stamp + '.json')}.",
        "",
        "## Summary (public artifacts only)",
        "",
        "| kind | already linked to a specific repo | proposed (high/medium evidence) | candidate (review needed) | unmapped (no evidence) |",
        "|---|---:|---:|---:|---:|",
    ]
    for kind in ("models", "datasets", "spaces"):
        s = c[kind]
        lines.append(f"| {kind} | {s['linked']} | {s['proposed']} | {s['candidate']} | {s['unmapped']} |")
    lines += [
        "",
        f"Scoring is evidence-only (weights in the JSON). A card link to a generic brand repo such as {_c('.github')} or {_c('szl-brand')} does **not** count as a specific backlink.",
        "",
        "## Top 20 proposed card edits (NOT applied - publishing a card edit needs the owner's explicit yes)",
        "",
        "| # | artifact | kind | downloads | repo | confidence | line to add near the top of the card |",
        "|---:|---|---|---:|---|---|---|",
    ]
    for n, e in enumerate(proposed_card_edits(registry), 1):
        lines.append(
            f"| {n} | {_c(e['artifact'])} | {e['kind']} | {e['downloads']} | {_c(e['repo'])} | {e['confidence']} | {_c(e['line_to_add'])} |"
        )
    lines += [
        "",
        "## Candidates needing review (low evidence, archived or unknown status, top 25 by downloads)",
        "",
        "| artifact | kind | downloads | best guess | evidence |",
        "|---|---|---:|---|---|",
    ]
    for e in [e for e in registry["entries"] if e["status"] == "candidate"][:25]:
        lines.append(
            f"| {_c(e['artifact'])} | {e['kind']} | {e['downloads']} | {_c(e['proposed_repo'])} | {'; '.join(e['evidence'])} |"
        )
    unm = [e for e in registry["entries"] if e["status"] == "unmapped"]
    lines += ["", f"## Unmapped ({len(unm)}): no evidence, deliberately left unmapped", ""]
    for e in unm[:40]:
        lines.append(f"- {_c(e['artifact'])} ({e['kind']}, {e['downloads']} downloads)")
    if len(unm) > 40:
        lines.append(f"- ... and {len(unm) - 40} more in the JSON")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------- main
def main(argv: Optional[Iterable[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--snapshot", help="directory holding snapshot.json from --write-snapshot (offline replay)")
    p.add_argument("--write-snapshot", help="directory to store the fetched inputs")
    p.add_argument("--out-dir", default="audit")
    p.add_argument("--stamp", default=datetime.now(timezone.utc).strftime("%Y%m%d"))
    args = p.parse_args(list(argv) if argv is not None else None)
    if args.snapshot:
        data = json.loads((Path(args.snapshot) / "snapshot.json").read_text("utf-8"))
    else:
        data = fetch_inputs()
        if args.write_snapshot:
            Path(args.write_snapshot).mkdir(parents=True, exist_ok=True)
            (Path(args.write_snapshot) / "snapshot.json").write_text(json.dumps(data), "utf-8")
    registry = analyze(data["github"], data["huggingface"], data["generated_utc"])
    registry["proposed_card_edits_top20"] = proposed_card_edits(registry)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"backlink_registry_{args.stamp}.json").write_text(
        json.dumps(registry, indent=2, sort_keys=True) + "\n", "utf-8"
    )
    (out / f"BACKLINK_REGISTRY_{args.stamp}.md").write_text(render_markdown(registry, args.stamp), "utf-8")
    print(json.dumps(registry["counts"]["by_kind_status"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
