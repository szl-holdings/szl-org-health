# Hugging Face SZLHOLDINGS cleanup proposal (2026-12-15)

**Status: PROPOSAL ONLY.** Nothing was deleted, renamed, or had its visibility changed.
Every action below is a publish/delete/visibility change and needs the owner's explicit yes, one item at a time.
Evidence was read live on 2026-12-15 ~03:00Z with a read-only listing of the org (authenticated read; public
names only are enumerated here, private ones are counted).

This follows up the junk list in `audit/ESTATE_ZOOMOUT_20261213.md` (PR #475). The check found that
two of the junk items from that audit (the `README` Space and `test-results`) are **not** junk, and one of the "visibility" findings is worse than reported.

## Corrections to the 2026-12-13 audit (do NOT clean these up)

| item | audit said | evidence now | verdict |
|---|---|---|---|
| Space `SZLHOLDINGS/README` | junk Space | Hugging Face's organization-profile card convention is a Space named `README`; 43 files, static SDK, referenced by 31 GitHub READMEs and 63 HF cards | **keep**: it is the org page |
| dataset `SZLHOLDINGS/test-results` | junk | public, 25 files incl. a public signing key and promotion-readiness audit, 892 downloads, cited by 4 HF cards and the `anatomy` repo | **keep**; rename only with redirects of the 4 citing cards |
| dataset `SZLHOLDINGS/legacy-archive` | junk | **private**, 16 files / 20 MB, 553 downloads, 0 references | archive-in-place; no action needed unless storage matters |

## A. Cleanup candidates (zero references found)

Reference check = substring search over all 265 GitHub READMEs/homepages and all 327 public HF cards.

| artifact | kind | visibility | size | refs | created | proposed action |
|---|---|---|---:|---:|---|---|
| `SZLHOLDINGS/storage-quota-probe-retired` | model | **public** | 264 KB (one probe blob) | 0 | 2026-12-08 | make private, then delete after a 7-day wait; name says retired |
| `SZLHOLDINGS/storage-probe-private` | model | private | 3 KB | 0 | 2026-12-08 | delete (probe finished; `PROBE.md` only) |
| `SZLHOLDINGS/w27z-egress-probe-m1`, `w27z-heavy-boot-canary-m1`, `w27z-heavy-boot-canary-m2` | model x3 | private | ~4-6 KB each | 0 | 2026-12-01 | keep until the W27Z operator verdict JSONs are copied into the receipts ledger, then delete |
| other private smoke/scratch/sandbox repos | model/dataset | private | small | not published here | 2026-11-20..2026-12-14 | **7** more private repos match smoke/scratch/canary/sandbox patterns; names are in the owner notes, not in this public repo |

Safe order if approved: (1) copy the small probe verdict files into the receipts ledger, (2) set visibility private (reversible), (3) wait, (4) delete.

## B. The `wave-logs` name is one name with two visibilities, and the public cards cite the private one

| repo | visibility | files | size | downloads |
|---|---|---:|---:|---:|
| model `SZLHOLDINGS/wave-logs` | **public** | 122 | 2.8 MB | 12 |
| dataset `SZLHOLDINGS/wave-logs` | **private** | 37,522 | 1.66 GB | 15,034 |

* Public cards that cite the dataset URL `huggingface.co/datasets/SZLHOLDINGS/wave-logs`: **174**. Anyone outside the org gets a 404 from that link.
* Public cards that cite the model-repo URL `huggingface.co/SZLHOLDINGS/wave-logs`: **0**. 238 cards contain the bare string `SZLHOLDINGS/wave-logs`, which in practice is the dataset id. The public model repo is a 122-file mirror, not the ledger, and nothing links to it by URL.
* Proposal: do not delete either. Pick one of: (a) keep the dataset private and rewrite the 174 card links to a public receipt-mirror path, (b) publish a curated public subset as a dataset named `wave-logs-public`, (c) leave as is and add a one-line "ledger is private" note to the model repo README. Option (b)+(c) is least risky.
* `SZLHOLDINGS/SZLHOLDINGS` exists as both a public dataset (987 downloads, 13 files, created 2026-05-29) and a public model (created 2026-12-14, tagged `org-profile`). The model one looks accidental; the dataset has traffic. Proposal: owner decides which carries the org profile; do not delete the dataset.

## C. Not junk, leave alone

`SZLHOLDINGS/szlholdings-si` (docker Space, cited by 8 cards).

## What is needed from the owner

1. Yes/no per row in section A (visibility change first, delete later).
2. Choose the wave-logs option in section B.
3. Choose which `SZLHOLDINGS/SZLHOLDINGS` repo is the org profile.

Method: read-only HF Hub API listing (`/api/{models,datasets,spaces}?author=SZLHOLDINGS&full=true`) plus per-repo `blobs=true` metadata; reference counts are substring matches, so a reference by an alias would be missed.
