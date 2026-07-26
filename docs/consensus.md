# Credential Freshness Registry - Approved Specification

A standalone GenLayer Intelligent Contract primitive. A claim asserts that a
credential described in natural language is listed on a pre-registered public
issuer page. Validators reach consensus on minimal decision fields; every
stored transition derives deterministically from them. VERIFIED status decays
over time (FRESH -> STALE -> EXPIRED) and is renewed only through consensus
re-verification. Re-verification is permissionless and doubles as a
revocation challenge: once a previously VERIFIED claim is no longer listed,
it becomes REVOKED (terminal).

## Dynamic mechanisms

1. Time decay: freshness derived at read time from `last_verified_at` and
   per-claim windows; never stored.
2. Recurring re-verification: permissionless `reverify_claim` after a
   per-claim cooldown renews freshness through consensus.
3. Revocation challenge: any caller can trigger a recheck; a definitive
   negative result on a VERIFIED claim revokes it permanently.

## Lifecycle

`REGISTERED -> (verify) -> VERIFIED | REJECTED` (INCONCLUSIVE keeps state).
`REJECTED -> (reverify) -> VERIFIED | REJECTED`.
`VERIFIED -> (reverify) -> VERIFIED (renewal) | REVOKED (terminal)`.
INCONCLUSIVE never changes status or `last_verified_at`.

Freshness (derived only, status VERIFIED required):
age <= fresh_window -> FRESH; age <= expiry_window -> STALE; else EXPIRED.
`is_verified == (status == VERIFIED and freshness == FRESH)`.

## Decision fields (deterministic anchor)

LLM returns only: `listed: bool`, `issuer_state: ACTIVE|REVOKED|NOT_FOUND|UNCLEAR`,
`confidence: int 0-100` (bands 0-39/40-79/80-100 published in the prompt),
`reason` (display-only, max 300 chars).

Derived outcome (fixed thresholds in code; every definitive outcome requires
the high band because NOT_LISTED / ISSUER_REVOKED can irreversibly revoke a
VERIFIED claim - GPT sign-off change #1):
- VERIFIED iff listed and ACTIVE and band == 2
- ISSUER_REVOKED iff listed and REVOKED and band == 2
- NOT_LISTED iff not listed and NOT_FOUND and band == 2
- else INCONCLUSIVE (confidence 79 is inconclusive; 80 is definitive)

Validator checks: payload is `gl.vm.Return` with valid JSON; schema (types,
enum, 0-100 range, bool-vs-int guard); cross-field invariants
(ACTIVE/REVOKED => listed, NOT_FOUND => not listed); exact match on `listed`
and `issuer_state`; equal confidence band. Leader canonicalizes inconsistent
or unparseable LLM output to the UNCLEAR payload; empty/unreachable pages
short-circuit to UNCLEAR without an LLM call.

## Consensus Binding Matrix

| Field | Source | Stored? | Downstream effect | Validator check | Binding mode | Differential test |
|---|---|---|---|---|---|---|
| listed | LLM | No (feeds derive) | outcome | exact bool + invariant | exact | true vs false cannot both pass |
| issuer_state | LLM | No (feeds derive) | outcome | exact enum + invariant | exact | ACTIVE vs REVOKED cannot both pass |
| confidence | LLM | No | band only | band equality | band | 75 vs 85 rejected; 85 vs 95 accepted with identical stored state |
| last_band | derived | Yes | outcome gating | n/a | deterministic derive | test_differential_same_band_converges_to_identical_state |
| last_outcome | derived | Yes | status transition | n/a | pure function | test_derive_outcome_table |
| status | derived | Yes | oracle views | n/a | transition table | lifecycle tests |
| last_verified_at | chain time | Yes | freshness decay | n/a | deterministic | warp decay tests |
| freshness | derived at read | No | is_verified oracle | n/a | pure function | test_freshness_decays_fresh_stale_expired |
| last_reason | LLM | Yes (display-only) | none | wording free | display-only | test_agreement_same_decision_different_wording |
| invariant-violating payload | LLM | n/a | n/a | reject | invariant | test_validator_rejects_invariant_violating_payload |

## Storage and API

Storage: `claims: TreeMap[str, CredentialClaim]`, `dedup_index: TreeMap[str, str]`,
`claim_count: u256`. Claim ids are the decimal sequence "0", "1", ...

Writes: `register_claim(subject_label, issuer_url, descriptor,
fresh_window_secs, expiry_window_secs, recheck_cooldown_secs)`,
`verify_claim(claim_id)` (REGISTERED only), `reverify_claim(claim_id)`
(VERIFIED/REJECTED; REVOKED is terminal; cooldown enforced; permissionless).

Views (oracle surface): `is_verified(claim_id) -> bool`,
`get_freshness(claim_id) -> str`, `get_claim(claim_id) -> json str`,
`find_claim(issuer_url, descriptor) -> str` ("" when absent),
`get_claim_count() -> int`, `get_registry_version() -> str`.

Bounds: fresh window 1h..365d; expiry > fresh, <= 730d; cooldown 10min..30d;
descriptor 10..600 chars; subject label <= 120; page evidence cap 7000 chars.
Rate limiting is cooldown-only: there is deliberately NO lifetime attempt cap,
because with permissionless re-verification a cap would let any caller exhaust
attempts and permanently block future renewals (GPT sign-off change #2).
No admin role exists.

Time source: `datetime.now(timezone.utc)` (GenVM-pinned, deterministic per
transaction; warp-tested pattern shared with review-quality-verifier).

## Non-goals

No token transfer, escrow, reputation math, frontend, or issuer API
integration. The registry answers exactly one question per claim: is this
credential currently listed on the registered issuer page, and how recently
was that consensus-confirmed.
