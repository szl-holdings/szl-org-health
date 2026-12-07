# Frontier asset ledger v1

The typed frontier ledger is the evidence boundary between the Hugging Face estate, the GitHub producer source, and downstream runtime surfaces.

## Identity and states

Each row is keyed by `(kind, id)` where `kind` is one of `model`, `dataset`, `space`, or `kernel`, and `id` is the exact Hugging Face `namespace/name`. `hub_revision` must be a full 40-character immutable revision.

`provenance_state` is intentionally separate from runtime status:

- `no_hint`: no producer source hint exists.
- `legacy_hint_unverified`: a historical mapping exists but the producer has not attested it.
- `candidate`: a source mapping is proposed and awaits review.
- `producer_verified`: the producer source and attestation are present.
- `producer_rejected`: a proposed mapping was rejected.
- `not_assessed`: the row is known but has not entered source review.

`status` describes the evidence outcome:

- `RECONCILED`: all required source evidence is present and agrees.
- `SOURCE_REVIEW_REQUIRED`: the row needs producer or source review.
- `UNKNOWN`: an input was unavailable or incomplete.
- `INVALID`: the row contradicts the contract.

A `producer_verified` row must contain a full GitHub source commit, `producer_attestation=true`, and `status=RECONCILED`. Legacy hints and no-hint rows can never be reconciled by this validator.

## Offline validation

The validator is stdlib-only and performs no network calls:

~~~bash
python tools/validate_frontier_asset_ledger.py path/to/ledger.json --json
~~~

Exit code `0` means the ledger is structurally and semantically valid. Exit code `2` means the input is invalid or unreadable. The command grants no deployment, training, release, publication, monetization, or DNS authority.

## Promotion boundary

The ledger is a review input. A later receipt gate must independently establish:

1. the GitHub source commit and protected-main state;
2. the exact Hugging Face revision and artifact digest;
3. any runtime or Pages/Worker deployment binding;
4. evaluation and regression evidence;
5. owner, rights, cost, and release authorization.

This file intentionally leaves unresolved rows visible. It does not auto-admit the live Hub assets that are absent from the committed registry.
