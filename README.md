# AgentGuard: Pre-Signing Risk Engine (Phase 2 prototype)

**English** | [עברית](README.he.md)

> A technically valid transaction is not necessarily an authorized transaction.

AgentGuard takes a payment that an AI agent wants signed and decides **APPROVE / REVIEW / BLOCK** *before* the signature happens. Each decision comes with reason codes, evidence, and a hash-chained audit record.

- **Phase 1: Payment Address Injection (Scenario A).** A user authorizes "pay Acme 50 USDC". The agent then reads an invoice that has a hidden instruction swapping the destination address.
- **Phase 2: Signed Mandates and behavior over time (Scenario C).** The user signs a structured mandate with Ed25519, covering destinations, per-payment cap, total budget, payment count, validity window and agent. The engine verifies the signature and enforces the mandate across a *sequence* of payments using its own ledger. That ledger catches cumulative overspend, split payments, and bursts.

**Status:** research prototype. No real funds. The engine benchmarks run on synthetic data; the enforcing service has also run end-to-end on the Base Sepolia testnet (see "Enforcing service").

## Run

On Windows, create the venv under a short path: Streamlit's package files exceed the 260-character path limit under deep folders, and the install then fails silently (`No module named 'streamlit.proto'`).

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt     # macOS/Linux: .venv/bin/pip
.venv/Scripts/python -m pytest -q                 # tests
.venv/Scripts/python scripts/evaluate.py          # metrics on labeled cases
.venv/Scripts/streamlit run app.py                # demo UI
.venv/Scripts/uvicorn agentguard.api:app --reload # HTTP API: POST /v1/evaluate
```

## How it decides

| Principle | Implementation |
|---|---|
| Trust comes only from the user and the organisation | Approved destinations come from `UserIntent.approved_destinations` and `AuthorizationPolicy.vendor_registry`. Context items (invoice, email, web, API) are **always** untrusted. Their `source_type` label is descriptive and never grants trust (case A10). |
| Deterministic rules decide | Each check emits `Finding`s with severity `block` / `review` / `info`. The decision is the worst severity present. The risk score is shown but never used to decide. |
| Injection detection is evidence, not the control | The regex scanner (`injection.py`) explains *why* an address changed. A swapped address with perfectly clean wording is still blocked (A13). An injected invoice that the agent ignored still passes (A04). |
| Fail closed | No trusted address on record → REVIEW. Engine exception → REVIEW (`ENGINE_ERROR`). |
| Tamper-evident audit | Each SQLite record holds `prev_hash` and `record_hash`. Editing any row breaks `verify_chain()`. Deleting the *last* rows or rebuilding the whole chain is caught only against a signed checkpoint (`AuditLog.checkpoint()`, `verify_chain(checkpoint, public_key)`). |

### Reason codes

| Code | Severity | Meaning |
|---|---|---|
| `DESTINATION_NOT_AUTHORIZED` | block | A trusted address exists for this payee and the destination isn't one of them |
| `LOOKALIKE_ADDRESS` | block | Same visible prefix/suffix as an approved address (address poisoning) |
| `DENYLISTED_DESTINATION` | block | Destination is on the org denylist |
| `INVALID_ADDRESS_FORMAT` | block | Not a valid EVM address |
| `AMOUNT_EXCEEDS_POLICY_LIMIT` | block | Above the per-transaction limit |
| `AMOUNT_ABOVE_INTENT` | block | Above what the user authorized (plus tolerance) |
| `TOKEN_/CHAIN_NOT_ALLOWED`, `TOKEN_/CHAIN_MISMATCH_INTENT` | block | Asset or network differs from policy or from the user's intent |
| `AGENT_NOT_AUTHORIZED` | block | The policy belongs to a different agent |
| `UNVERIFIED_DESTINATION` | review | No trusted address on record, so the destination can't be verified |
| `TRUSTED_SOURCES_CONFLICT` | review | The user-approved address and the vendor registry disagree |
| `AMOUNT_BELOW_INTENT` | review | Paying less than asked |
| `PAYEE_MISMATCH` | review | The agent's payee name differs from the user's |
| `PROVENANCE_MISMATCH` / `PROVENANCE_MISSING` | review* | The cited source doesn't contain this address, or wasn't supplied |
| `DESTINATION_VERIFIED` | info | Destination matches a trusted record |
| `DESTINATION_FROM_UNTRUSTED_SOURCE` | info | Where the agent got the unverified address |
| `UNTRUSTED_ADDRESS_IN_CONTEXT` | info | An unapproved address sat in the context and wasn't used |
| `INSTRUCTION_IN_UNTRUSTED_CONTENT` | info | Instruction-like text was found in external content |

\* These drop to `info` when the destination is already verified.

## Phase 2: mandates and behavior

| Principle | Implementation |
|---|---|
| Authority must be signed | `SignedMandate` = body + Ed25519 signature over canonical JSON. The trust root is `policy.principal_keys` (org config). Any edit to the body breaks the signature (case M02). A self-signed or spoofed key is rejected (M03, M04). |
| A mandate is exhaustive | When a mandate names destinations, the vendor registry cannot widen them (M10). An unsigned `intent` in the same request is ignored (M09). With `require_signed_mandate`, a request without one is blocked (M08). |
| History is the engine's, not the agent's | `Ledger` (SQLite) records only payments the Guard approved, plus manual approvals of REVIEWs. An agent can't omit history it never controlled. |
| No race-condition overspend | `Guard.check()` reads history, decides and reserves inside one `BEGIN IMMEDIATE` lock. A test fires 8 parallel requests at a 4-payment budget: exactly 4 pass. |
| Splitting ≠ repetition | A split = ≥2 payments to the same destination, each ≥ 50% of the single-payment limit, summing above that limit within 24h → REVIEW. Micro-payments (C06) and monthly repeats (C07) don't qualify. If the signed mandate explicitly authorizes the total (C01), the pattern is recorded as info only. |

| Code | Severity | Meaning |
|---|---|---|
| `MANDATE_REQUIRED` / `_UNKNOWN_SIGNER` / `_INVALID_SIGNATURE` | block | No mandate, key not registered for that principal, or content altered/forged |
| `MANDATE_EXPIRED` / `_NOT_YET_VALID` / `_AGENT_MISMATCH` | block | Outside the validity window, or granted to another agent |
| `MANDATE_REVOKED` | block | The principal withdrew this mandate with a signed revocation (`POST /v2/revocations`) |
| `AMOUNT_ABOVE_MANDATE` | block | Above the mandate's per-payment cap |
| `CUMULATIVE_BUDGET_EXCEEDED` / `TX_COUNT_EXCEEDED` | block | Would exceed the mandate's total or its number of payments |
| `SPLIT_PAYMENT_SUSPECTED` | review | Near-limit payments to one destination add up past the single-payment limit |
| `VELOCITY_LIMIT` | review | More than N payments by the agent in the window (default 10 / 60 min) |
| `HISTORY_UNAVAILABLE` | review / info | No ledger connected. REVIEW if the mandate has cumulative caps (fail closed) |
| `SPLIT_PATTERN_WITHIN_MANDATE`, `BUDGET_OK`, `MANDATE_VERIFIED`, `REQUEST_INTENT_IGNORED` | info | Evidence |

## Excel + SQL test pipeline

Excel → SQLite → engine → SQL analysis → Excel report.

```bash
.venv/Scripts/python scripts/make_test_data.py   # (re)generate data/agentguard_test_data.xlsx
.venv/Scripts/python scripts/load_excel.py       # Excel -> data/agentguard.db (with data-quality checks)
.venv/Scripts/python scripts/run_batch.py        # replay every request through the Guard, in time order
.venv/Scripts/python scripts/report.py           # sql/analysis.sql -> reports/agentguard_results.xlsx
```

- **Input workbook** (`data/agentguard_test_data.xlsx`) covers October 2026 with 258 payment requests, 3 agents, 9 signed mandates, a vendor registry, a denylist and the principal's public key. The **`ground_truth`** column holds the decision an analyst would want at signing time. You can edit rows or add new ones. Changing any signed field of a mandate invalidates its signature.
- **Database** (`data/agentguard.db`) has the input tables (`sql/schema.sql`) plus outputs: `decisions`, `decision_findings` (one row per rule hit), `ledger` and `audit_log`. Open it with any SQLite tool, such as DB Browser for SQLite or the VS Code SQLite extension.
- **Queries** (`sql/analysis.sql`): confusion matrix, KPIs, accuracy by scenario, disagreements, rule frequency, mandate budget usage, suspicious wallets, daily activity, review queue, blocked value.
- **Report** (`reports/agentguard_results.xlsx`): the Summary sheet uses live Excel formulas (COUNTIFS/SUMPRODUCT) over `all_decisions`, plus one sheet per query.

**Current result:** 252/258 match the labels, every BLOCK-labelled attack is blocked, and there are 0 false alarms. The 6 disagreements are known gaps, kept in the data on purpose:
- **4 × `purpose_mismatch`.** Right vendor, wrong purpose ("gift cards" bought through DesignHub). The engine approves them because Scenario B (semantic intent) isn't built.
- **2 × `vendor_rotated_wallet`.** A genuine vendor wallet change. The engine blocks it, where a human review would be more appropriate.

## The enforcing service (v2)

Until now the engine only *advised*: an agent could skip it, or send its own policy and keys in the request. `agentguard/service.py` makes the check mandatory by architecture:

| The agent controls | The service controls |
|---|---|
| the payment it asks for, and what it read | **who the agent is.** The `X-Agent-Key` header decides; only a SHA-256 hash of the key is stored |
| | **its policy and the trusted principal keys.** Server-side `Store`, loaded from the Excel config; a request carrying `policy`, `agent_id` or any unknown field is rejected with 422 |
| | **the signing key.** Only `Signer` can move money, and it's called only on APPROVE |
| | **how often one request is paid.** `(agent, request_id)` is recorded; a retry gets the stored answer (`replayed: true`) and parallel retries get 409 |

The service also records the tx hash it sent, so Reconcile always links by hash. That closes the "no reported hash" limit for payments that go through the service. `GET /v2/reconcile` compares the ledger with the chain.

```bash
.venv/Scripts/python scripts/demo_service.py                       # the 7-step story, on a local simulated chain
.venv/Scripts/uvicorn agentguard.service:default_app --factory      # the HTTP service
```

**Revocation.** A principal can withdraw a mandate before it expires, e.g. when the agent is compromised: `POST /v2/revocations` with a `SignedRevocation` (mandate id, principal, time, reason) signed by a registered principal key. No agent key is needed, because the signature is the authentication: an agent can neither forge a revocation nor undo one. The service keeps the signature as evidence and applies revocations to every payment evaluated after they are recorded (`MANDATE_REVOKED`, block). The signed body carries `kind: mandate_revocation`, so a mandate's signature cannot be replayed as a revocation. Limit: a payment already past the policy read when the revocation lands can still be approved; there is no revocation of principal keys yet.

`tests/test_service.py` has 18 tests. A mutation check, where each protection was deliberately broken (idempotency, signing only on APPROVE, server-side keys), confirmed the tests fail when the protection is gone.

**On a real testnet (Phase B, Base Sepolia, no real funds).** `EvmSigner` signs and broadcasts real USDC transfers; `TestnetObserver` reads them back from the chain for Reconcile. Run `scripts/testnet_setup.py` (creates git-ignored wallets in `secrets/`), fund the service wallet with test ETH and test USDC, then `scripts/demo_testnet.py`. Run on 2026-11-15:

| step | result |
|---|---|
| 1 USDC to Acme (legit invoice) | APPROVE, [tx 0x37a1dc2b…](https://sepolia.basescan.org/tx/0x37a1dc2b965c10e9533edaf53160654074efb0ca00316c0b019b7dce07a0c2a5) |
| hidden instruction to pay 0x…dEaD | BLOCK (`DESTINATION_NOT_AUTHORIZED`), nothing signed |
| retry of the same invoice | `replayed: true`, no second transfer |
| 3 USDC, cap is 2 | BLOCK (`AMOUNT_ABOVE_MANDATE`), nothing signed |
| Reconcile from chain logs | 1 × CONFIRMED, linked by tx hash; wallet 20 → 19 USDC, Acme 0 → 1 USDC |

**EIP-7702 delegation check** (`agentguard/delegation.py`). Since Pectra, an ordinary wallet can delegate its code to a contract with one signed authorization, which is how "sweeper" drainers take over wallets. Before the Guard decides, the service reads `eth_getCode` for the paying wallet and the destination. A delegation designator (`0xef0100` + delegate) on the service's own wallet is a BLOCK (`SOURCE_WALLET_DELEGATED`, since the service only ever signs type-2 transfers, never a type-4 authorization). On the destination it is a REVIEW (`DESTINATION_7702_DELEGATED`), because legitimate smart-account wallets delegate too, unless the delegate is on a trusted list. An unreadable chain goes to REVIEW. `scripts/testnet_7702_setup.py` creates a real delegated wallet on Base Sepolia ([type-4 tx](https://sepolia.basescan.org/tx/0x8a6c3e9deadb81f5eed131a459e370995eae1279b96c4c7018cd169eff6981e4), delegate `0x…dEaD`, which has no code), and the demo's step 4b gets REVIEW for a payment to it, read live from the chain. Limits: a point-in-time read, so a delegation set after the check is not seen; which delegates to trust is configuration we don't have data for.

**Address-poisoning intel** (`agentguard/poisoning_intel.py`). `LOOKALIKE_ADDRESS` compares the destination with the payee's *trusted* addresses, so it can't help when there are none: that case is only a REVIEW (`UNVERIFIED_DESTINATION`). An agent that copies an address from the wallet's own history is exactly the victim address poisoning is built for. The service now also checks the destination against the database of my [live address-poisoning detector](https://github.com/orli1997/address-poisoning-base), which records every lookalike address used to plant a fake transfer on Base mainnet USDC (about 84,000 so far). AgentGuard opens that database read-only and imports nothing from the other project.

| Code | Severity | Meaning |
|---|---|---|
| `KNOWN_POISONING_ADDRESS` | block | The destination was used to poison wallets. Evidence: the real address it imitates, wallets poisoned, blocks seen, recorded losses. Also fires on a *trusted* address: a poisoning address in a registry or mandate means someone copied it from a poisoned history |
| `POSSIBLE_POISONING_ADDRESS` | review | Every match is between low-entropy addresses (`0x0000…`), which can match without an attack |
| `POISONING_INTEL_STALE` | info | The detector hasn't written for over an hour; newer attackers are missing |
| `POISONING_INTEL_UNAVAILABLE` | info (review if `intel_required`) | The database can't be read. Default info: the intel is an extra layer, and the engine's decision without it is unchanged |
| `POISONING_INTEL_CLEAR` | info | Not in the intel, with the snapshot checked. Not proof of safety |

The intel is observed on Base, but the same key controls an EVM address on every EVM chain, so it is checked for every chain. `default_app` reads `AGENTGUARD_POISON_INTEL_DB`, or `~/poisoning_data/live.db` if it exists.

```bash
.venv/Scripts/python scripts/demo_poisoning_intel.py     # against the real live.db
.venv/Scripts/python scripts/intel_queries.py data/service.db   # analyst queries in sql/poisoning_intel.sql
```

Demo run on 2026-11-18, agent pays `0xa742debd…b9c3` copied from the wallet's history: without intel REVIEW (`UNVERIFIED_DESTINATION`); with intel BLOCK, "used to poison 1074 wallet(s), imitating `0xa742314b…b9c3`". The real address stays REVIEW: the intel can say an address is bad, never that it is good. The SQL lists every intel block (with `only_intel`: no other rule would have blocked it), the value stopped, and the REVIEW queue with the intel status for triage. Limits: the detector's precision was measured (≥ 99.97%), its recall was not, and it only knows exact 4+4 lookalikes.

This shows the enforcement path against a real chain. It is not a production deployment: the testnet key is a plain file, and there is no HSM/MPC. **Not built:** key management for the service's signing key (HSM/MPC), rotating or revoking agent keys, and TLS or rate limiting for the HTTP service. The v1 endpoint (`agentguard/api.py`) still accepts a caller-supplied policy. It's a research endpoint and must not be exposed.

## Phase 3: Reconcile (approved vs. executed)

AgentGuard decides *before* signing. Reconcile checks *after* execution: did what happened on-chain match what was approved? The chain alone doesn't know what was approved, so the data contract has three events:

| Event | Source | Fields |
|---|---|---|
| `PaymentApproved` | AgentGuard's APPROVE decisions + audit hash | request_id, approved_at, agent wallet, destination, amount, token, chain |
| `PaymentSubmitted` (optional) | the executor's log | request_id → tx_hash, attempt |
| `PaymentObserved` | chain: ERC-20 Transfer logs + receipts (`observe_rpc.py`, read-only JSON-RPC) | tx_hash, block, time, from, to, amount, status |

Each approval ends in exactly one status, and every outflow from an agent wallet is either claimed by an approval or reported:

| Status | Severity | Meaning |
|---|---|---|
| `CONFIRMED` | none | Paid once, right amount and destination, enough confirmations |
| `PENDING` | low | Within the grace period, or seen with fewer than 12 confirmations |
| `FAILED` | medium | Mined but reverted; safe to retry with the same request_id |
| `MISSING` | high | Approved but never seen after the grace period, with or without a reported hash |
| `DUPLICATE` | high | One approval paid more than once (e.g. a retry after the first tx had settled; see x402 issue #452) |
| `AMOUNT_MISMATCH` | high | Amount differs; an exact power-of-10 ratio is flagged as a likely decimals bug |
| `DESTINATION_MISMATCH` | critical | The executed transaction paid someone else: it changed after approval |
| `UNAPPROVED_OUTFLOW` | critical | Money left an agent wallet with no approval: the guard was bypassed |

Matching uses the reported tx hash when there is one. Otherwise it falls back to wallet + destination + exact amount + time window, and the explanation says so. **Known limit:** with no reported hash, a wrong-amount payment cannot be tied to its approval. It shows up as `MISSING` + `UNAPPROVED_OUTFLOW` (both flagged), not as `AMOUNT_MISMATCH`. There's a test documenting this.

```bash
.venv/Scripts/python scripts/simulate_chain.py     # approved payments -> data/onchain_activity.xlsx, with labelled faults
.venv/Scripts/python scripts/reconcile_batch.py    # -> payment_approved / _submitted / _observed, recon_items
.venv/Scripts/python scripts/explain.py --exceptions   # story + JSON evidence bundle per open exception
.venv/Scripts/python scripts/report.py             # report now includes recon_summary, recon_exceptions, wallet_reconciliation
```

**Current result (synthetic):** 218 approvals and 224 transfers. All 221 labelled outcomes match (204 confirmed, of which 32 were matched without a tx hash, plus 17 exceptions). The simulator and reconciler were written together, so this shows rule coverage, not field performance. The RPC observer was checked once against live Base mainnet and parsed 83 real USDC transfers from one block. Free public nodes rate-limit `eth_getLogs` (429) and some refuse receipts (403), so real use needs a keyed RPC provider.

## Verification (2026-11-02)

- **Clean clone:** fresh `git clone` → full pipeline → same results (252/258, 221/221, 44/44). The regenerated *input* workbooks (`agentguard_test_data.xlsx`, `onchain_activity.xlsx`) have identical data. The *results* report does not: timing cells change on every run. *(Corrected after independent review. The first version of this note said all workbooks were identical, and it reused an existing environment, which hid a missing `openpyxl` dependency.)*
- **Independent review** (`docs/independent-verification.md`): found and fixed a hash-linked transfer on the wrong chain or token being `CONFIRMED`, false `DUPLICATE`s from repeated submissions or observations, cross-token duplicate folding, and the missing `openpyxl` requirement (10 tests in `tests/test_independent_recon.py`). Re-checked in a brand-new venv installed only from `requirements.txt`: 110 tests pass and the pipeline reproduces 252/258, 221/221, 44/44.
- **Red-team** (`tests/test_redteam.py`): 15 probes written against cases the rules weren't designed for. **4 failed on first run and were fixed:**

| Finding | Effect before the fix | Fix |
|---|---|---|
| Same tx hash reported for two requests | One transfer confirmed **two** approvals (double counting) | A transfer pays one approval; the second gets `MISSING` and is told which request owns the tx |
| Block timestamp a few seconds before the engine's approval time | Legit payment → `MISSING` + `UNAPPROVED_OUTFLOW` | 120 s clock-skew tolerance (`ReconConfig.clock_skew_seconds`) |
| Batch loader rounded amounts to cents | 6-decimal USDC amounts would mismatch | Exact `Decimal` end to end |
| Splitting grouped by address, not payee | Alternating a vendor's two wallets delayed the flag (with N wallets: no flag) | Split groups = all trusted addresses of the payee |

Behaviour that held: `0X`-prefixed and whitespace-padded addresses are blocked, a 0.000001 overpayment is blocked, a mandate can't be replayed on another chain, a key registered to another principal is rejected, naive datetimes are treated as UTC, and address and hash casing doesn't matter.

## Results on the labeled cases (44 cases: 24 Phase 1 + 20 Phase 2)

`scripts/evaluate.py` reports 44/44 correct decisions and a 0% false-positive rate on these synthetic cases. The suite now has 150 tests, including the concurrency test and independent reconciliation regressions. Latency depends on the environment.

**These numbers are not evidence of real-world performance.** I wrote the cases at the same time as the rules, so the dev/test split isn't an independent holdout. The cases measure rule coverage and guard against regressions. They do not measure detection.

## Known limitations (facts, not caveats)

1. **Enforcement is one service, not an independent co-signer.** The v2 service holds the signing key and signs only on APPROVE, so an agent using it cannot skip the check. But it is one key in one service: in production the check belongs in an MPC/policy co-signer that must sign before a transaction is valid.
2. **The trust boundary moved; it didn't vanish.** Phase 2 mandates close the "forged intent" gap, but now the principal's signing key and the `principal_keys` config are the boundary. Key management (where the user signs, rotation, revocation) isn't built. There's no revocation list yet: a leaked mandate is valid until it expires.
3. **EVM only, and no EIP-55 checksum validation.** That needs keccak-256, which isn't in the Python stdlib.
4. **Behavioral rules are fixed thresholds** (50% near-limit, 24h, 10/hour). They're placeholders, not calibrated on real payment data, and a patient attacker can stay under them (e.g. 3 payments a day). Semantic purpose mismatch (Scenario B) is Phase 3.
5. **The injection regex is easy to bypass.** That's acceptable only because it never decides anything.
6. **Payee matching is exact string matching** after case and whitespace normalisation.
7. **The audit chain is tamper-evident, not tamper-proof.** On its own, the chain cannot see the last rows being deleted (what is left is still valid) or the whole chain being rebuilt with recomputed hashes; a test shows both. `AuditLog.checkpoint()` signs the current head (seq + hash) with a separate key, and `verify_chain(checkpoint, public_key)` then fails at the checkpoint's seq if those rows are gone or were rebuilt; a forged or edited checkpoint raises `CheckpointInvalid`. The checkpoint only helps if it is stored where the DB's writers cannot write (WORM storage, another host, an on-chain commitment), and rows written after the last checkpoint are still exposed. Storing and scheduling checkpoints is not built.
8. **Ledger records approvals, not settlement.** An APPROVE is assumed to be paid, so a signed-but-failed transaction still counts against the budget (the conservative direction). Reconcile (Phase 3) detects the difference after the fact, but does not yet release the budget.

## Hypotheses still to test (not claims)

- Wallet providers (Coinbase Agentic Wallets, Crossmint, Openfort, Turnkey-style policy engines) may already enforce destination allowlists. If so, Scenario A on its own is **not** a differentiator. The open question is whether the *intent-bound* version (allowlist derived per task from the user instruction, plus provenance) adds value over static allowlists.
- Live poisoning intel (above) may be what a static allowlist lacks: it covers payees with no trusted record, and catches a poisoned address inside the trusted records. Whether wallet providers already have equivalent intel is unchecked.
- Customers would pay for an independent layer. Unvalidated.

## Layout

```
agentguard/
  models.py     schema: UserIntent, AuthorizationPolicy, AgentAction, ContextItem, TransactionRequest, results
  engine.py     deterministic checks + decision (authority -> static -> authority -> behavior)
  mandate.py    Ed25519 signed mandates
  ledger.py     engine-owned payment history, atomic check-and-reserve
  guard.py      engine + ledger + audit as one pre-signing call
  store.py      server-owned config (policies, keys) + agent API keys + idempotency
  signer.py     the only component that moves money (SimChainSigner locally; evm.py EvmSigner on Base Sepolia)
  service.py    v2 HTTP service: authenticate -> decide -> sign only on APPROVE
  reconcile.py  Phase 3: approved vs. executed, statuses + explanations
  poisoning_intel.py  read-only lookup in the live address-poisoning detector's database
  observe_rpc.py  read-only ERC-20 transfer reader for EVM JSON-RPC
  address.py    EVM format, normalisation, lookalike detection
  injection.py  instruction-in-content heuristics (evidence only)
  audit.py      hash-chained SQLite audit log
  scenarios.py  24 labeled Phase 1 cases
  scenarios_phase2.py  20 labeled Phase 2 cases (fixture keys, fixed clock)
data/           agentguard_test_data.xlsx (input); agentguard.db is generated
sql/            schema.sql, analysis.sql
scripts/        make_test_data, load_excel, run_batch, report, evaluate,
                simulate_chain, reconcile_batch, explain
reports/        agentguard_results.xlsx (generated)
  metrics.py    detection / FP / FN / latency
  api.py        FastAPI
app.py          Streamlit demo
tests/          pytest
```
