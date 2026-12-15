# Estate zoom-out audit: GitHub `szl-holdings` ↔ HF `SZLHOLDINGS`

Generated 2026-12-13 ~19:50Z by the Vibe CTO seat (device `betterwithage`, `dc_e8b5`).
Method: GitHub search API pagination (all pages), one `repos/{name}/contents` read per repository,
HF Hub directory listings for models / datasets / Spaces, the HF kernels API, `stat` on every
specific homepage target, Cloudflare Workers API (zones, workers, routes, script settings), a live
HTTP probe of the monetization surfaces, Stripe test-mode reads, and PyPI JSON reads.
Machine-readable manifest: [`audit/estate_alignment_20261213.json`](estate_alignment_20261213.json).

Nothing here is a claim about a training run. No GPU was used. No rung was fired, nothing was merged.

## 1. GitHub org, repository by repository

| metric | value |
|---|---|
| repositories | **258** (34 private, 224 public) |
| forks | 0 |
| archived | **35** (13.6%) |
| empty / unreadable | 0 (every repo returned a root listing) |
| full pipeline (README + LICENSE + CI + pyproject + tests) | **127 / 258 = 49.2%** |
| missing README | **1** (`szl-mesh`) |
| public without LICENSE file | **8** (`szl-mesh` + 7 archived stubs) |
| missing `.github` (no CI) | 16 |
| missing `pyproject.toml` / `setup.py` | 129 |
| missing `tests/` | 70 |
| untouched > 30 days | 16 · **> 90 days: 12** |
| open issues (org total) | 388 (`a11oy` 70, `szl-forge` 55, `.github` 37, `szl-gpu-bridge` 30) |

**Named gaps.**
1. `szl-mesh` — the archive-portfolio-v2 "source authority" repository contains exactly one
   directory (`wave-logs/`) and had no README, no LICENSE, no CI. **Fixed in place, propose-only:
   [szl-mesh#166](https://github.com/szl-holdings/szl-mesh/pull/166)** adds an accurate README and
   the verbatim Apache-2.0 text. Merge is the owner's call.
2. `szl-router-control`, `frontier-showcase`, `szl-brand-campaign`, `szl-marketing-1-1`,
   `szl-foundation-confirmation`, `truth-router`, `terra-assurance` — public, archived, no LICENSE,
   ~0 KB payloads, homepages point at Spaces. They are archive-portfolio stubs. Disposition: leave
   archived, add a LICENSE only if any of them is ever unarchived.
3. 12 repositories are > 90 days untouched and 11 of the 12 are archived mirrors
   (`szl-otel-mesh` 149d, `warhacker-demo` 146d, `szl-formula-ledger` 145d, `developers` 137d,
   `szl-fleet-overlay` 109d, `lean-kernel` 108d, `szl-organ-integrity` 107d, `szl-telemetry` 107d,
   `szl-experiments` 106d, `khipu-lab` 106d, `governed-inference-meter` 105d, `szl-cookbook` 105d).
   Not a defect; a disposition queue.
4. 49% pipeline coverage is the honest headline. The 127 that pass are the live lanes; the rest are
   mirrors, archived stubs, or Spaces source. A repo is only "green" if it carries all five.

## 2. HF org `SZLHOLDINGS`

| surface | count |
|---|---|
| models | **234** (public + private staging) |
| datasets | **204** |
| Spaces | **92** |
| kernels | **14** (`szl-govsign`, `szl-kernels`, `szl-lambda-gate`, `szl-governed-norm`, `governed-inference-meter`, `szl-blocked`, `szl-provctl`, `szl-invariants`, `szl-ouroboros`, `szl-formulas`, `szl-maskmod`, `szl-block-kv`, `szl-receipt-attn`, `YARQA-ATTN`; all CPU driver family) |
| total artifacts | **544** |

**Hygiene gaps on the HF side.**
- Public probe / scratch artifacts sitting in the org next to products:
  `storage-probe-public`, `storage-probe-private`, `w27z-heavy-boot-canary-m1/m2`,
  `w27z-egress-probe-m1`, `test-results`, `legacy-archive`, `szl-runs`, `vault-artifacts`.
  They are not a leak (nothing secret in the names), but they are noise in a storefront.
- A **Space literally named `README`** exists (`SZLHOLDINGS/README`). It is a stray repo, not a card.
- `models/SZLHOLDINGS/wave-logs` was public at audit time and contained only a `mesh/` pointer and a 227-byte
  README; the real receipts live in the **private** `datasets/SZLHOLDINGS/wave-logs`. Two repos,
  one name, different visibility: easy to cite the wrong one in a public post. *(Update 2026-12-14:
  the model repo is now private too, by owner decision; neither repo is publicly resolvable.)*
- `szl-cosmos` vs `szl-cosmos-holo` and `szl-marketing` vs `szl-marketing-1-1` are duplicate-name
  families across repo/space types.

## 3. Alignment, both directions

Every specific HF homepage target was resolved with `stat`, not assumed:

| direction | result |
|---|---|
| repos with a **specific** HF target | 91 — **91/91 resolve, 0 broken** |
| repos pointing at the org root only | 26 — placeholders, none has an exact-name artifact |
| repos with no homepage | 13 |
| repos pointing outside HF (`a-11-oy.com`, `a11oy.net`, Docker, PentAGI) | 126 |
| **public model artifacts with no GitHub backlink** | **120** |
| **public dataset artifacts with no GitHub backlink** | **170** |
| **Spaces with no GitHub backlink** | **7** |

The asymmetry is the finding: **the GitHub side is well linked (91 real pointers, zero dangling),
the HF side is not.** The estate's highest-download public artifacts — `SZL-Khipu-1.5B-GGUF`
(15,490 downloads), `SZL-Khipu-1.5B` (1,681), `chaski` (1,110), `SZL-Forge-1.5B-ReceiptAgent`
(1,081), `SZL-Qwen2.5-7B-Instruct-GGUF` (1,004) — have no repository a buyer or researcher can land
on. That costs credibility and it costs funnel.

Recommended (not done here, needs HF write scope and a name decision): one canonical
`SZLHOLDINGS/estate-registry` dataset generated from this manifest, plus per-repo model cards
that cite the registry. Do not hand-edit 120 cards.

## 4. Cloudflare: monetization, live-probed

Zones: `a-11-oy.com` **active**, `a11oy.net` **active**, `szlholdings.com` **pending**
(zone `15a4ffb4…`; the only remaining step is the registrar NS flip to
`desiree.ns.cloudflare.com` / `simon.ns.cloudflare.com` — owner action, unchanged since DEC13D).

Workers: **18 deployed**. Money-path routes that exist:

```
a-11-oy.com/*                      -> szl-a11oy-product-edge-v4-2dde88b4595bd0e1
www.a-11-oy.com/*                  -> szl-a11oy-product-edge-v4-2dde88b4595bd0e1
a-11-oy.com/v1/*                   -> szl-revenue-tracker
a-11-oy.com/api/a11oy/v1/*         -> szl-revenue-tracker
a-11-oy.com/api/v2/*               -> szl-a11oy-governed-inference-a2bbe97e2b1e6719  (ai:AI bound)
a-11-oy.com/api/estate/*           -> szl-receipt-gateway   (secret: HF_TOKEN, observability on)
inference.a-11-oy.com/*            -> szl-inference-guard   (x402 bindings: PAY_TO, PAY_ASSET,
                                      PAY_NETWORK, PAY_AMOUNT_ATOMIC, PAYMENT_CONTEXT_ISSUER)
a11oy.net/*, /v1/*, /api/estate/*  -> same three workers
```

**Live probe (2026-12-13T19:49Z):**

| URL | status | read |
|---|---|---|
| `https://a-11-oy.com/` | 200 | front door serves, `x-szl-tracker=written` |
| `https://a11oy.net/` | 200 | serves |
| `https://a-11-oy.com/v1/models` | **404** | no models route at that path |
| `https://a-11-oy.com/api/a11oy/v1/pricing` | **404** | **there is no pricing endpoint** |
| `https://inference.a-11-oy.com/v1/models` | **403 Cloudflare Access** | identity gate, **not** a 402 |

So the money path is *wired but not selling*: the tracker writes, the x402 payment variables are
bound to `szl-inference-guard`, and yet the only public door on the paid surface answers 403 from
Cloudflare Access before any 402 challenge can be issued, and no `/pricing` route exists at all.
A buyer cannot see a price and cannot start a payment.

Stripe: account `New business` (`acct_1UdTE6LeeAzTrIq5`), **test mode only**, `livemode: false`.
Products exist (`SZL Governed Assurance`, `SZL Governed Inference Pro`, a prepaid credit product),
a metered `$0.01 / signed_receipt` price exists with metadata `fronted_by: cloudflare-worker
szl-revenue-tracker`, and payment links exist. Nothing can charge a card in test mode.

## 5. PyPI

| package | latest | uploaded | note |
|---|---|---|---|
| `szl-receipt` | 0.1.0 | 2026-12-02 | summary literally says "placeholder reservation pending full release" |
| `szl-provctl` | 0.1.3 | 2026-11-16 | real release |
| `szl-kernels` | 0.2.0 | 2026-11-15 | real release |
| `szl-mesh` | 0.1.0 | 2026-11-15 | real release |
| `szl-ouroboros` | 0.1.0 | 2026-11-15 | real release |
| `szl-verified-frontier`, `szl-eval-harness`, `szl-hf-frontier`, `a11oy` | — | — | **names still free** |

No PyPI credential exists on the rail device (no `.pypirc`, no `TWINE_*` / `PYPI_*` environment
variable). Publishing is blocked on a token, not on packaging. `szl-receipt` shipping a placeholder
summary is a live-storefront defect: it is the package name a buyer would install first.

## 6. Frontier

Box `100.113.110.60`: 87,699 / 97,887 MiB used, 90% util, 87 °C, free **9,551 MiB** versus a
61,440 MiB floor. Holders: a 17.5 GB foreign `llama-server`, the sibling cosmos SFT, three vLLM
engines, two `szl_replica` surfaces. The DREAM-R1 watcher is alive and polls every 10 minutes
(`seal=none busy=3 free=9551`), correctly refusing to fire. **Nothing was fired, and firing now
would have stomped four sibling lanes.** The gate is capacity, not design.

## 7. Gap register and disposition

| # | gap | severity | who |
|---|---|---|---|
| 1 | `szl-mesh` had no README/LICENSE | high | **fixed, PR #166** (merge = owner) |
| 2 | no `/pricing` route; paid inference answers 403 before any 402 | **high** | worker owner: publish a pricing route + move Access behind the x402 challenge |
| 3 | Stripe test mode only, so nothing can be charged | **high** | owner: live-mode activation + KYC |
| 4 | `szlholdings.com` zone pending | high | owner: registrar NS flip (one page) |
| 5 | 120 public models / 170 public datasets with no GitHub backlink | medium | generated registry, not hand edits |
| 6 | public probe artifacts and a Space named `README` | medium | HF delete (needs write scope) |
| 7 | `szl-receipt` 0.1.0 is a placeholder | medium | needs PyPI token, then a real 0.2.0 |
| 8 | 26 org-level homepage placeholders | low | pick a real artifact per repo, deliberately |
| 9 | 12 repos > 90 days stale (11 archived) | low | disposition queue |
| 10 | hashed worker names (`…-v4-2dde88b4…`) and `szl-revenue-tracker` on compat date 2024-09-01 without observability | low | rename + settings on next deploy |

## 8. What was actually changed

- `szl-mesh` branch `audit/readme-license-20261213` → README.md, LICENSE, **[PR #166](https://github.com/szl-holdings/szl-mesh/pull/166)** (draft, not merged).
- `szl-org-health` branch `audit/estate-alignment-20261213` → `audit/estate_alignment_20261213.json` (177,458 bytes, 258 repos ↔ 544 artifacts) and this report.

No merges, no deployments, no GPU, no spend, no deletions, no token bytes printed.
