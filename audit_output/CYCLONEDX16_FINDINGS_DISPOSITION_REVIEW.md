# CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md

**Task:** remediation-disposition review of findings F-CDX16-R1..R9 · 2026-11-17 · **review and disposition only — no remediation performed**
**Subject:** commit `34b07ed8dd15f4b66296636fc8943f773b96735d` on `fix/cyclonedx16-offline-schema` (parent `f100e3e493719a79d0901117cf089732475badf8`)
**Source review:** `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md` (verdict `ACCEPTED_WITH_DISCLOSED_LIMITATIONS`)
**Permanent records:** D-040 / V-033 (`audit_output/D040_V033_LEDGER_SYNC_VALIDATION.md`)
**Evidence:** `audit_output/cyclonedx16_disposition/` (preflight snapshot) + referenced `audit_output/cyclonedx16_review/`

---

## 1. Executive summary

All nine findings were reviewed individually against the exact committed sources and preserved evidence. **None represents an implementation defect, a tamper-acceptance risk, a silent-network-fallback risk, or a validation-weakening risk.** The nine break down as: two scheduled post-integration test-hygiene items (R2, R3), three documentation-only items (R4, R5, R9), two explicit acceptances of design/upstream conditions (R6, R7), one closed-by-substitute-evidence item (R1), and one untouched pre-existing repository artifact (R8). **Collective disposition: `INTEGRATION_READY_WITH_OPEN_LIMITATIONS`** — no finding requires closure before strict fast-forward integration; none may be silently dropped (each carries its disposition and closure condition below). This is a technical recommendation only and is **not** integration authorization.

## 2. Preflight state

Recorded in `audit_output/cyclonedx16_disposition/preflight_snapshot.txt`. Highlights: branch `fix/cyclonedx16-offline-schema` @ `34b07ed…`, parent `f100e3e…` exact, feature @ `f100e3e…`; D-040/V-033 each present exactly once; status hash `98fadb83a053b2d8` (7 pre-existing entries); cache `dab348e44c8484c1`; stash 1 entry (presence only); V11 @ `889170a`; finding-record hashes captured (8 files). Supplied facts matched repository records — **no discrepancies, no stop condition**. Both deliverable target paths were absent before this task.

## 3. Review methodology

- Re-inspected each finding's exact source location in the committed tree (`git show`/working tree == commit verified) and its evidence in `audit_output/cyclonedx16_review/` (this reviewer's prior independent reproductions) and `audit_output/cyclonedx16/` (implementation-era evidence).
- For behavioral questions (R2, R3, R6) relied on already-executed independent probes preserved in `cyclonedx16_review/logs/` and `scripts/` (semantic battery pre/post, identity-failure probe, ref scan) — no new execution was required to dispose the findings; no source was modified.
- Classification limited to the six permitted dispositions; severity and integration impact assessed per finding on the evidence, not by severity class heuristics.

## 4. Disposition matrix

| ID | Severity | Category | Integration impact | Primary disposition |
|---|---|---|---|---|
| F-CDX16-R1 | LOW | Evidence preservation | NON_BLOCKING | `ACCEPT_WITH_DISCLOSED_LIMITATION` |
| F-CDX16-R2 | LOW | Test confidence | NON_BLOCKING | `REMEDIATE_AFTER_INTEGRATION` |
| F-CDX16-R3 | LOW | Test confidence | NON_BLOCKING | `REMEDIATE_AFTER_INTEGRATION` |
| F-CDX16-R4 | LOW | Documentation accuracy | NON_BLOCKING | `DOCUMENTATION_ONLY` |
| F-CDX16-R5 | INFORMATIONAL | Documentation | NON_BLOCKING | `DOCUMENTATION_ONLY` |
| F-CDX16-R6 | INFORMATIONAL | Upstream behavior (preserved) | NON_BLOCKING | `NO_ACTION_REQUIRED` |
| F-CDX16-R7 | INFORMATIONAL | Provenance / trust model | NON_BLOCKING | `ACCEPT_WITH_DISCLOSED_LIMITATION` |
| F-CDX16-R8 | INFORMATIONAL | Repository hygiene (unrelated) | NON_BLOCKING | `NO_ACTION_REQUIRED` |
| F-CDX16-R9 | INFORMATIONAL | Documentation | NON_BLOCKING | `DOCUMENTATION_ONLY` |

## 5. Detailed rationale

### F-CDX16-R1 · LOW · `ACCEPT_WITH_DISCLOSED_LIMITATION`
- **Location/evidence:** `audit_output/cyclonedx16/` inventory (9 files — red/green/semantic raw outputs absent); `cyclonedx16/REVIEW_PACKAGE.md:41-44`; substitute evidence `cyclonedx16_review/logs/red_variantA_testfile_only.txt`, `red_variantB_with_schemas.txt`, `semantic_pre.json`, `semantic_post.json`, `green_run_8tests.txt`.
- **Meaning:** the implementation-era raw run outputs for the red (7/1), green (8/8) and semantic (4/4) claims were not archived; the review package's evidence list implied files that do not exist.
- **Affects:** evidence preservation/process only — not implementation correctness.
- **Rationale:** the original pre-fix behavior IS independently reconstructible from exact commits (verified twice: `f100e3e` source + committed tests → 7 failed / 1 passed, with and without schemas present), and the reconstruction is preserved. The review conclusions were re-derived from committed states, not from the missing logs. The originals are unrecoverable — no artifact can restore them.
- **Required action:** none before integration. Practice note for future tasks (preserve raw outputs; evidence lists must match what exists).
- **Evidence to close:** already supplied by the reconstruction (accepted as substitute; disclosed limitation stands permanently).
- **Separate authorization:** not required (acceptance is this disposition).

### F-CDX16-R2 · LOW · `REMEDIATE_AFTER_INTEGRATION`
- **Location/evidence:** `tests/test_cyclonedx16_offline_schema.py:171-185` (assertions at 182-185: `valid is False`, `errors` non-empty, `guard.attempts == []`); loader catch-all `analysis/validation/sbom_conformance.py:136-137`; probe counter-evidence `cyclonedx16_review/logs/semantic_post.json` (`probe_jsf_bad` = valid True proves full offline dereference).
- **Meaning:** the test can pass when external-`$ref` resolution fails (a resolution exception also yields `valid=False` + errors), its docstring claims an error-content assertion that does not exist, and its malformed signature is malformed via missing required `"value"`, not via the algorithm enum.
- **Affects:** test confidence only — **genuine test-quality gap, not a functional defect** (runtime resolution independently proven by probes).
- **Rationale:** integration confidence in the behavior does not depend on this test alone; the review's probes close the behavioral question. But the committed suite should not carry a claim its assertions cannot enforce — a cheap, test-only, red-first-able strengthening (assert error content naming the jsf required-property/oneOf branch, or add a valid-signature positive case that fails if refs don't resolve).
- **Required action (post-integration hygiene batch):** strengthen assertions per above.
- **Evidence to close:** strengthened test passing + sabotaged-registry negative demonstration (assertion set fails when resolution is broken).
- **Separate authorization:** YES (test modification = hygiene-batch authorization).

### F-CDX16-R3 · LOW · `REMEDIATE_AFTER_INTEGRATION`
- **Location/evidence:** loader check `analysis/validation/sbom_conformance.py:88-91` (`bom.$id` vs manifest `canonical_id` → `schema identity failure`); probe `cyclonedx16_review/scripts/identity_failure_probe.py` (wrong-canonical-id → exact `RuntimeError`, verified); no committed test exercises the negative path (`test_loaded_schema_is_exactly_cyclonedx_16` is positive-only).
- **Meaning:** the wrong-`$id` rejection behavior is enforced at runtime but unpinned by the regression suite.
- **Affects:** test confidence only.
- **Rationale:** runtime behavior correctly enforced (explicit failure with exact message, independently probed). A future regression could silently drop the check without a test noticing — permanent coverage is necessary in due course, but nothing suggests the check is currently wrong, so it does not gate integration.
- **Required action (post-integration hygiene batch):** add a negative `$id` test (manifest `canonical_id` tamper → `schema identity failure`).
- **Evidence to close:** new test passing and failing pre-check (e.g., check removed → test red).
- **Separate authorization:** YES (test modification).

### F-CDX16-R4 · LOW · `DOCUMENTATION_ONLY`
- **Location/evidence:** `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_IMPLEMENTATION_REPORT.md:158-161` ("content hash unchanged during this task"); counter-evidence preflight `cyclonedx16/logs/preflight.txt:14` (`e67879a57573c228`) vs current `dab348e44c8484c1` (sha256[:16] convention confirmed via the recorded status hash); no end-of-task hash was preserved.
- **Meaning:** one sentence in the historical delivery report is unsupported; the cache content demonstrably differs from the report's preflight snapshot.
- **Affects:** report accuracy only — NOT implementation correctness (scan-driven cache refresh is expressly rule-permitted; dirty-state shape preserved byte-identically).
- **Rationale:** the report is a historical record and must not be rewritten (same discipline as the B-1 census erratum). The discrepancy is already recorded truthfully in D-040. The correct mechanism is an erratum note in a later documentation record.
- **Required action:** none before integration; erratum note in the next hygiene/documentation batch (or the eventual handover update).
- **Evidence to close:** erratum note referencing the two fingerprints.
- **Separate authorization:** YES (any write to historical reports or new documentation records).

### F-CDX16-R5 · INFORMATIONAL · `DOCUMENTATION_ONLY`
- **Location/evidence:** `analysis/validation/sbom_conformance.py:310-321` (docstring line 315: the 1.6 check "fetches bom-<version>.schema.json … its outcome depends on the network" — now false for 1.6); `tests/test_phase4_cbom_conformance.py:350` and `tests/test_phase4_cbom_purpose.py:325` (headers "(network; skipped when unavailable)" — the network skip path no longer exists).
- **Meaning:** prose describes the pre-fix world. The `_attach_official_schema` docstring is **operationally misleading** (a maintainer could believe 1.6 requires network or that loader errors fall in the fetch-failure tolerance — the tolerance is correctly scoped by the `"schema fetch failed"` prefix in code, but the prose does not say so); the test headers are mildly stale.
- **Affects:** documentation only — zero behavioral effect (verified: the fetch-failure tolerance cannot mask loader integrity errors).
- **Rationale:** separates harmless historical wording (test headers) from operationally misleading wording (the docstring) — the latter deserves a doc-only correction in the hygiene batch. No code change implied.
- **Required action:** docstring/header corrections in the hygiene batch.
- **Evidence to close:** corrected doc text (doc-only diff).
- **Separate authorization:** YES (any file modification).

### F-CDX16-R6 · INFORMATIONAL · `NO_ACTION_REQUIRED`
- **Location/evidence:** `schemas/cyclonedx/1.6/jsf-0.82.schema.json` `definitions/signer/properties/algorithm` (`oneOf[enum-string, uri-string]`) with jsonschema's default non-asserting `format`; probes `cyclonedx16_review/logs/semantic_pre.json` vs `semantic_post.json` — identical (`probe_jsf_valid`=False, `probe_jsf_bad`=True both sides).
- **Meaning:** correct standard algorithms fail the jsf `oneOf` (valid under both branches) while non-enum garbage passes (exactly one branch) — a schema/library interaction quirk.
- **Affects:** upstream behavior, preserved verbatim.
- **Rationale:** the behavior **predates the remediation** (identical on the pre-fix live network path — the vendored jsf file is byte-identical to upstream, and the pre-fix battery shows the same quirk) and the remediation **did not change it** (semantic invariance is the requirement). Schema redesign is explicitly out of scope.
- **Required action:** none. Explicit acceptance recorded (and it motivated R2's test shape).
- **Evidence to close:** N/A (acceptance).
- **Separate authorization:** N/A.

### F-CDX16-R7 · INFORMATIONAL · `ACCEPT_WITH_DISCLOSED_LIMITATION`
- **Location/evidence:** `schemas/cyclonedx/1.6/MANIFEST.json` (hashes every vendored file and is itself unpinned); loader trust chain `analysis/validation/sbom_conformance.py:52-96`; `cyclonedx16_review/scripts/ref_scan.py` output (manifest↔file consistency current).
- **Meaning:** the manifest authenticates file bytes against its own pins but does **not** independently authenticate its own trust root — a coordinated manifest+file edit would pass verification. The manifest is not a self-contained authenticity statement.
- **Affects:** provenance/trust-model scope.
- **Rationale:** this is the **expected** limitation of manifest-based pinning, not a material supply-chain hole for the stated purpose: the trust root is the git commit that carries the manifest (hash-secured history), and the review independently matched the vendored bytes to live upstream. For deterministic offline 1.6 validation (the stated purpose) the design is acceptable. Future hardening (assert resource `$id`s at load; embed pins in code; or signed attestation) is optional.
- **Required action:** none before integration; optional hardening backlog item.
- **Evidence to close:** N/A (acceptance with disclosed model). Must never be described as self-authenticating.
- **Separate authorization:** YES only if hardening is later requested.

### F-CDX16-R8 · INFORMATIONAL · `NO_ACTION_REQUIRED`
- **Location/evidence:** `git stash list` → 1 entry, "WIP on fix/dependency-quarantine-edge-join: d39b2aa" (Task-3 era); preflight snapshot.
- **Meaning:** a stash predating this workstream by weeks exists and is absent from the handover's dirty-state enumeration.
- **Affects:** unrelated repository hygiene only.
- **Rationale:** verified **unrelated** to the CycloneDX remediation (branch/commit era) and **still present**. Contents not inspected (not strictly necessary). Per constraints it is preserved untouched — no apply/drop/pop/alter. Any inventory-note belongs to a future handover update.
- **Required action:** none. Preserve.
- **Evidence to close:** N/A.
- **Separate authorization:** N/A (never touch without explicit instruction).

### F-CDX16-R9 · INFORMATIONAL · `DOCUMENTATION_ONLY`
- **Location/evidence:** `audit_output/PROJECT_SESSION_HANDOVER.md:9` — "HEAD branch: `feature/r2-multiecosystem-graph` @ `1bcd061` (R2.1 complete…)" vs git (`feature` @ `f100e3e…`) and the handover's own later sections (which carry the current state through the CycloneDX milestone and the D-040/V-033 pointer).
- **Meaning:** stale header section; body is current.
- **Affects:** documentation only.
- **Rationale:** a reader stopping at line 9 is misinformed; the body provides sufficient current-state information (later "most recent state" sections + ledgers), so this is cosmetic-latent, not operational drift. Desirable fix = documentation-only handover update, explicitly excluded from this task.
- **Required action:** correct line 9 in the next separately authorized handover update.
- **Evidence to close:** updated handover (documentation-only task).
- **Separate authorization:** YES.

## 6. Evidence references

- Independent review + findings: `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md`
- Independent reproductions: `audit_output/cyclonedx16_review/` (`EVIDENCE_SUMMARY.md`, `logs/`, `scripts/`)
- Implementation-era evidence: `audit_output/cyclonedx16/` (`logs/`, `raw/`, `REVIEW_PACKAGE.md`)
- Ledger entries: `PROJECT_DECISION_LOG.md` D-040; `PROJECT_VALIDATION_LEDGER.md` V-033; `D040_V033_LEDGER_SYNC_VALIDATION.md`
- This task's snapshot: `audit_output/cyclonedx16_disposition/preflight_snapshot.txt`

## 7. Integration readiness assessment

1. **Any actual implementation defect?** NO. The loader enforces hash + `$id` before use with explicit failures (probe-verified), the 1.6 path is network-free (0 attempts across every run), non-1.6 is byte-unchanged, and validation semantics are invariant (4/4 + 3/3).
2. **Any finding capable of allowing a tampered schema to be accepted?** NO. Tamper/missing/hash-lie/wrong-`$id` all fail explicitly (R3 probe). R2/R3 are coverage gaps, not enforcement gaps. R7's residual is the manifest trust-root design (git-anchored, accepted).
3. **Any finding capable of causing silent network fallback?** NO. No network code exists in the 1.6 path; no fallback branch exists; every observed attempt count is 0.
4. **Any finding capable of weakening CycloneDX 1.6 validation?** NO. R6 quirk predates the change and is preserved identically; nothing loosens the schema checks.
5. **Remaining gaps limited to test adequacy (R2/R3), evidence preservation (R1), documentation (R4/R5/R9), trust assumptions (R7), unrelated repo state (R8)?** YES — exactly those classes.
6. **Strict fast-forward technically defensible without remediating every finding?** YES.
7. **Must close before integration?** NONE.
8. **May remain open with documented acceptance?** ALL NINE — R2/R3 with a scheduled hygiene remediation; R4/R5/R9 with scheduled documentation fixes; R1/R6/R7/R8 as standing disclosed acceptances.

**Collective disposition: `INTEGRATION_READY_WITH_OPEN_LIMITATIONS`.** (Technical recommendation only — not authorization.)

## 8. Required pre-integration actions

**NONE.** (R2/R3/R4/R5/R9 actions are scheduled post-integration / documentation batches and require separate authorization; none gates the fast-forward.)

## 9. Accepted limitations

- R1: original red/green/semantic raw outputs unrecoverable; reconstruction accepted as permanent substitute evidence.
- R6: upstream jsf `oneOf` quirk accepted as preserved behavior (explicitly accepted, not absorbed silently).
- R7: manifest-based pinning is not self-authenticating; trust root = the git commit (accepted model, disclosed).
- R8: pre-existing stash stays in the inventory until a separately authorized disposition.
- R2/R3 remain open test-confidence gaps until the authorized hygiene batch lands (behavior meanwhile independently proven).

## 10. Unresolved evidence gaps

- The exact red/green/semantic run outputs of the implementation session (R1) — permanently unrecoverable; closed by substitution, not restoration.
- No end-of-task cache-hash measurement exists from the implementation session (R4) — the "unchanged during this task" claim can be neither verified nor precisely refuted as to *when* the content changed; only the before/after fingerprints are known.

## 11. B-1 investigation separation

Preserved without change: schema fetch failure produces `valid=False` → assertion failure, **not** a skip; the skip path requires `ImportError`; the **historical B-1 skip→pass flipper remains UNRESOLVED**. None of F-CDX16-R1..R9 resolves, explains or claims to resolve the historical skip promotion; the B-1 investigation is not reopened or modified by this task.

## 12. Explicit authorization boundary

This task performed read-only inspection and created exactly two new artifacts (this report + `audit_output/cyclonedx16_disposition/`). **No remediation was performed** — no source, test, schema, manifest, implementation report, independent review report, D-040/V-033, or handover was modified; no commit or tag; no branch movement, merge, cherry-pick or fast-forward; no push; no deployment; V11 untouched; cache untouched; `stash@{0}` untouched. **STOP** — await separate user authorization for any remediation (R2/R3 hygiene, R4/R5/R9 documentation) or for strict fast-forward integration of `34b07ed`. A technical recommendation is not integration authorization.
