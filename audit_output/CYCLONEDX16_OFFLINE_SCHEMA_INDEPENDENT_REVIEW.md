# CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md

**Task:** Independent read-only review of the CycloneDX 1.6 offline-schema remediation · 2026-11-17
**Reviewed commit:** `34b07ed8dd15f4b66296636fc8943f773b96735d` on `fix/cyclonedx16-offline-schema`
**Parent:** `f100e3e493719a79d0901117cf089732475badf8` (= current `feature/r2-multiecosystem-graph` HEAD)
**Review mode:** read-only against the original worktree; all potentially state-mutating runs in isolated temporary copies (detached `git worktree` at `f100e3e` + full worktree mirror at the post-fix state), removed after use.
**Evidence:** `audit_output/cyclonedx16_review/` (`EVIDENCE_SUMMARY.md`, `logs/`, `scripts/`)
**Independence:** conclusions reconstructed from Git objects, vendored bytes, source, tests, preserved logs and independently executed checks — not from the implementation report's conclusions.

---

## 1. Review verdict

**`ACCEPTED_WITH_DISCLOSED_LIMITATIONS`**

No blocking defect was found: Git scope is exact, schema provenance is independently established, all three hashes verify, the two external `$ref`s resolve offline with zero transitive externals, the 1.6 loader path performs no network I/O and fails explicitly on any integrity/presence problem, non-1.6 behavior is byte-unchanged, and the regression failure set is byte-identical to the established baseline (`f62c7e25`). The limitations (§4) concern evidence-preservation and test-adequacy hygiene, not behavior.

The verdict does **not** authorize integration, push, production deployment, R3, B-2..B-7, or ledger synchronization (D-040/V-033 remain owed and untouched).

---

## 2. Explicit review conclusions (Part 6.3)

| # | Dimension | Result |
|---|---|---|
| 1 | **Git integrity** | **PASS.** Commit exists at the exact full hash; single parent `f100e3e493719a79d0901117cf089732475badf8` (no merge commit; `rev-list f100e3e..34b07ed` = 1); exactly the intended six paths (`M analysis/validation/sbom_conformance.py`, `A` × 4 under `schemas/cyclonedx/1.6/`, `A tests/test_cyclonedx16_offline_schema.py`), +7,934/−2; no unrelated production file changed; `feature/r2-multiecosystem-graph` still at `f100e3e`; V11 worktree untouched at `889170a` on `fix/report-integrity`; 0 remote refs contain the commit (or any audit commit); working tree content of the six paths byte-identical to the commit; no hidden tracked modifications (only the pre-existing `M data/.vuln_cache.json`). |
| 2 | **Schema provenance** | **VERIFIED — independently established.** Live fetch (2026-11-17, review session) of the three official URLs in `MANIFEST.json` (`raw.githubusercontent.com/CycloneDX/specification/master/schema/…`) returned content **byte-identical** to the vendored files (SHA-256 MATCH ×3, `logs/provenance_probe_output.txt`). Upstream `LICENSE` fetched and read: **Apache License, Version 2.0**. Manifest provenance fields (source repo, retrieval timestamp `2026-11-17T13:50:03+05:30`, master-branch freeze note) are consistent; raw fetches under `cyclonedx16/raw/` are byte-identical to the vendored copies. |
| 3 | **Schema hash integrity** | **PASS.** Independently recomputed SHA-256: `schema.json` `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` (262,666 B) · `spdx.schema.json` `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` (63,418 B) · `jsf-0.82.schema.json` `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` (8,058 B) — exact match to the pins, the manifest, and live upstream. Manifest `bytes`/`id` cross-checks pass for all three files. `$id` = `http://cyclonedx.org/schema/bom-1.6.schema.json`; `$schema` = draft-07, as recorded. |
| 4 | **`$ref` completeness** | **PASS.** Independent traversal (`scripts/ref_scan.py`): `schema.json` 303 `$ref`s of which **exactly 2 external** — `spdx.schema.json` (at `#/definitions/license/properties/id`) and `jsf-0.82.schema.json#/definitions/signature`; both resolve to local files; the signature fragment resolves; `spdx.schema.json` has 0 refs and `jsf-0.82.schema.json` 8 internal refs — **0 transitive external refs**; 0 URL-form `$ref`s. Behavioral proof of offline dereference: under a hard network block, a document exercising the SPDX enum validates True (`Apache-2.0` accepted from the vendored enum) and a document with a garbage algorithm validates True (only reachable by fully evaluating the vendored jsf signer branches) — see §5.6. |
| 5 | **Offline operation** | **PASS — 0 network attempts.** Fresh independent network-disabled harness (blocks `requests.get` / `Session.request` / `Session.send`, counts attempts) over the new suite + both previously network-dependent tests + both CBOM suites: **52 passed / 0 failed / 0 skipped, NETWORK_ATTEMPTS_DURING_RUN: 0** (`logs/offline_52_run.txt`). The 1.6 loader code contains no network library (only `hashlib`/`json`/`Path`); the `referencing.Registry` is constructed with all resources in-memory (lookup miss raises, it never fetches); no cache or refresh mechanism exists. CWD-independence proven from a foreign working directory under network block (loads and validates True). |
| 6 | **Loader correctness** | **PASS.** `_load_vendored_schema_16` verifies SHA-256 per file **before** parsing/use, asserts manifest `schema_version == "1.6"` and the bom `$id == canonical_id`, and raises explicit `RuntimeError`s (`vendored schema missing: …` / `schema integrity failure: …` / `schema identity failure: …`) — probed directly for wrong-$id, wrong manifest version and hash-lie (`scripts/identity_failure_probe.py`: all three fail explicitly with exact messages). Missing/tampered fixture surfaces as `{"valid": False, "errors": […]}` — never a silent skip, never a network fallback (asserted by tests + probes; the `except Exception` wrapper preserves the message text). `_cyclonedx_schema_check` signature unchanged; non-1.6 fetch block **byte-identical** to pre-fix (109-line block diff = empty); the fetch-failure tolerance in `_attach_official_schema` is keyed to the `"schema fetch failed"` prefix, so loader integrity messages cannot be masked by it. Statelessness (fresh read+verify per call) makes concurrent execution safe. |
| 7 | **Test adequacy** | **PASS WITH GAPS (non-blocking).** All 8 new tests invoke the real loader/checker (no mocking of the unit under test; the `_NetworkGuard` covers the module's entire network surface). Checklist: offline success ✓ · no HTTP ✓ · correct hash accepted ✓ · tampered hash rejected ✓ · missing schema rejected ✓ · **wrong `$id` rejected — code works but has no committed test (F-CDX16-R3)** · external `$ref` resolves offline — proven by this review's probes but the committed test's assertions cannot distinguish resolution failure from validation failure (F-CDX16-R2) · schema identity ✓ · valid accepted ✓ · invalid rejected ✓ · non-1.6 preserved (byte-identical diff) ✓ · no network-dependent skip path remains ✓ (the retained `pytest.skip` now fires only on `ImportError` of `jsonschema`; network failure yields FAIL, confirmed by the red runs). |
| 8 | **Red-first credibility** | **RECONSTRUCTED RED-FIRST — genuine.** The original red-run output was not preserved (F-CDX16-R1) and the disclosed sequencing deviation stands (production fix applied before red capture). This review re-executed the experiment from the committed states alone: exact pre-fix source at `f100e3e` (detached worktree, HEAD verified) + the committed test file (byte-verified against the 34b07ed blob) → **7 failed / 1 passed**, reproduced twice (with and without the vendored schemas present). The single green is exactly the invalid-document preservation test; every red shows the genuine pre-fix dependency (`{'errors': ['schema fetch failed: network disabled by offline test'], 'valid': False}`, `AttributeError: … no attribute '_load_vendored_schema_16'`, or `['requests.get'] == []`). No evidence of a manufactured red set. |
| 9 | **Semantic invariance** | **PASS within a disclosed evidence boundary.** The implementation's original 4-document battery was not preserved (F-CDX16-R1); this review reconstructed it (valid-basic / invalid-component-type / license+bad-signature / missing-bomFormat) and ran it pre-fix (live network path) vs post-fix (hard-blocked): **verdicts identical 4/4** (T/F/F/F), plus **3/3 probe verdicts identical**. Error lists remain string lists both sides; one message wording differs (pre-fix reports the deepest branch error `'value' is a required property`, post-fix the oneOf summary) — a presentation difference, same verdict. No change to CBOM output, package parsing, dependency graphs or classification (scope is 6 files; the only production file touched is the schema-check module). The battery covers 4 shapes, not the universal document space — the claim is bounded to tested cases. |
| 10 | **Regression identity** | **PASS.** Preserved `full_regression.log` at the committed state: **27 failed / 5,085 passed / 66 skipped** (1571.54 s) — matches the report. Collection re-verified fresh: **5,178**. `failure_ids_norm.txt` SHA-256 = `f62c7e25d16a9839…` = **byte-identical to 30+ stored baseline artifacts** (every `*_failure_ids_norm.txt` since the baseline era). The log's 27 `FAILED` names equal the baseline set. The 27 nodeids were re-executed fresh at the post-fix state in the isolated mirror: **27 failed**, name set **identical** — no new identity, none disappeared. A fresh full-suite run was not performed (per the hand-off's "do not rerun expensive gates" guidance); the preserved log + byte-identical identity file + fresh collection/27-nodeid executions are the evidence boundary. |
| 11 | **Skip inventory** | **PASS.** Tallied from the preserved log's `SKIPPED` lines: t14_span_layer 11 + rust_core 8 + t1401_cpp_ast 1 + attack_path 2 + conformance_baseline 4 + report_validation 1 + root_cause 1 + spdx_export 36 + ssdf_alignment 2 = **66** exactly (the named deterministic base). **Zero schema skips** — both formerly network-dependent tests are absent from the skip list and passed. The historical B-1 skip flipper remains **UNRESOLVED** (per the mandated erratum): this remediation makes the two tests deterministic but does not identify or resolve the historical promotion mechanism; the 66-skip result alone does not prove the flipper's cause. |
| 12 | **Dirty-state preservation** | **PASS.** Pre-review and post-review `git status --porcelain` byte-identical (sha256[:16] `98fadb83a053b2d8` — equals the long-recorded status hash): `M data/.vuln_cache.json` + the same 6 untracked entries. `data/.vuln_cache.json` content unchanged by the review (`dab348e44c8484c1` before/after) — all review runs executed in scratch copies. Vendored schemas are the authorized committed content. Two disclosures: (a) the cache fingerprint at the implementation's preflight (`e67879a57573c228`) differs from the current content (F-CDX16-R4 — scan-driven refresh is permitted by project rules; the report's "unchanged during this task" wording is not supported); (b) a **pre-existing** `stash@{0}` (Task-3 era, `d39b2aa`) exists and was left untouched (F-CDX16-R8). |
| 13 | **Scope compliance** | **PASS.** Exactly the six intended paths in the commit; no unrelated production/test/fixture files; B-1 commit untouched; B-2..B-7/B-4 untouched; V11 untouched; no branch movement (feature at `f100e3e`, implementation branch still at `34b07ed`, worktree on it); no review commit created; no merge/rebase/cherry-pick/stash/clean; no remote refs added (0 remotes contain any audit commit); D-040/V-033 **not** written (ledgers remain D-039/V-032); the canonical handover was not modified. |
| 14 | **Integration readiness** | **YES (technical) — no blocking findings.** The commit is internally consistent, independently validated and safe to fast-forward **once the user separately authorizes integration**. This verdict is not that authorization. |

---

## 3. Findings (Part 6.1 format)

### F-CDX16-R1 · LOW · Evidence preservation
- **Location:** `audit_output/cyclonedx16/REVIEW_PACKAGE.md:41-44` (lists "semantic comparison outputs" as primary evidence under `cyclonedx16/logs/`); `audit_output/cyclonedx16/` full inventory.
- **Evidence:** `find audit_output/cyclonedx16 -type f` → 9 files only: REVIEW_PACKAGE.md, `logs/{preflight.txt, offline_driver.py, offline_run.txt, full_regression.log, failure_ids_norm.txt}`, `raw/` ×3. No red-run output, no green-run output, no semantic-battery output exists as files; results live only in the implementation-report narrative (§7/§10).
- **Reproduction command:** `find audit_output/cyclonedx16 -type f | sort`
- **Observed result:** red (7/1), green (8/8) and semantic (4/4) raw outputs absent from preserved evidence.
- **Expected result:** raw run outputs preserved for every claimed gate, or the review package not listing non-existent files as primary evidence.
- **Impact:** claimed red/green/semantic results were initially unverifiable from artifacts; this review reconstructed them (7/1 ×2, 8/8, 4/4 + 3/3) so no substantive doubt remains.
- **Required correction:** preserve raw outputs in future tasks; align review-package wording with the evidence that exists.
- **Blocks integration:** NO.

### F-CDX16-R2 · LOW · Test adequacy (weak discriminating assertion)
- **Location:** `tests/test_cyclonedx16_offline_schema.py:171-185` (`test_external_refs_resolve_offline`).
- **Evidence:** assertions are only `valid is False`, `errors` non-empty, `guard.attempts == []`. The docstring claims the error names "the signature path … proof the refs resolved locally", but no error-content assertion exists. The malformed signature `{"algorithm": "not-a-real-jsf-algorithm"}` (no `"value"`) fails on the jsf **required-property** rule (pre-fix observed error: `'value' is a required property`), not the algorithm enum. A `$ref` resolution failure would also yield `valid=False` with errors (`sbom_conformance.py:136-137` catches it), so this test can pass without the refs resolving.
- **Reproduction command:** `python -I scripts/semantic_battery.py <root> post` (probe suite)
- **Observed result:** test green without asserting discriminating content; review probes prove resolution independently (`probe_jsf_bad` **valid=True** — reachable only by fully evaluating the vendored jsf signer branches; `probe_spdx_valid` **valid=True** — enum dereference).
- **Expected result:** assertions that fail if the external refs do not resolve (e.g., error-content match, or a valid-signature positive case next to the negative).
- **Impact:** the suite alone does not prove offline `$ref` resolution; the behavior itself is correct (independently demonstrated).
- **Required correction:** strengthen assertions (hygiene batch).
- **Blocks integration:** NO.

### F-CDX16-R3 · LOW · Test adequacy (identity-failure path untested)
- **Location:** `analysis/validation/sbom_conformance.py:86-89` (the `$id` check); `tests/test_cyclonedx16_offline_schema.py` (no negative `$id` test).
- **Evidence:** review probe (`scripts/identity_failure_probe.py`) shows the path works — wrong `canonical_id` → `RuntimeError: schema identity failure: $id '…' != 'http://evil.example/schema.json'`; wrong manifest version and hash-lie likewise fail explicitly. No committed test pins this behavior (test 5 is positive-only).
- **Reproduction command:** `python -I scripts/identity_failure_probe.py <root>`
- **Observed result:** explicit failure works but is uncovered by the committed suite.
- **Expected result:** a test for "wrong `$id` rejected" (the review checklist item).
- **Impact:** a future regression could silently drop the `$id` check without any test noticing.
- **Required correction:** add a negative `$id` test (hygiene batch).
- **Blocks integration:** NO.

### F-CDX16-R4 · LOW · Report accuracy (cache-hash claim)
- **Location:** `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_IMPLEMENTATION_REPORT.md:158-161` ("content hash unchanged during this task"); `audit_output/cyclonedx16/logs/preflight.txt:14` (`e67879a57573c228`).
- **Evidence:** fingerprint convention = sha256[:16] of raw bytes (confirmed independently: `git status --porcelain` hashes to the recorded `98fadb83a053b2d8`). Current `data/.vuln_cache.json` sha256[:16] = `dab348e44c8484c1` ≠ preflight `e67879a57573c228`; no end-of-task hash was preserved.
- **Reproduction command:** `python -I -c "import hashlib; print(hashlib.sha256(open('data/.vuln_cache.json','rb').read()).hexdigest()[:16])"`
- **Observed result:** the cache content differs from the preflight snapshot taken 43 minutes before the commit.
- **Expected result:** equal fingerprints if "unchanged during this task" were accurate (a post-task change is implausible — nothing executed between the task and this review).
- **Impact:** documentation accuracy only. Scan-driven cache refresh is expressly permitted by project rules ("Cache content may change during scan-driven gates"), and the dirty-state **shape** was preserved (status hash identical) — no rule was violated; only the report sentence is wrong/unprovable.
- **Required correction:** correct the wording or record before/after cache hashes in future gates.
- **Blocks integration:** NO.

### F-CDX16-R5 · INFORMATIONAL · Stale documentation
- **Location:** `analysis/validation/sbom_conformance.py:310-321` (`_attach_official_schema` docstring still says the check "fetches bom-<version>.schema.json … its outcome depends on the network" — untrue for 1.6 since this change); `tests/test_phase4_cbom_conformance.py:353` and `tests/test_phase4_cbom_purpose.py:327` (section headers still read "(network; skipped when unavailable)" though the network skip path is gone).
- **Evidence:** code + headers as cited; behavior is correct (the `"schema fetch failed"` prefix scoping leaves loader errors unmasked).
- **Reproduction command:** read the cited lines.
- **Observed/expected:** docs describe the pre-fix world; expected: match the offline behavior.
- **Impact:** none behavioral; minor reader-misleading.
- **Required correction:** doc-only hygiene.
- **Blocks integration:** NO.

### F-CDX16-R6 · INFORMATIONAL · Upstream jsf `oneOf` quirk preserved verbatim
- **Location:** `schemas/cyclonedx/1.6/jsf-0.82.schema.json` `definitions/signer/properties/algorithm` (`oneOf[enum-string, uri-string]`) with jsonschema's default non-asserting `format` handling.
- **Evidence:** review probes, identical pre/post: `"HS256"` matches **both** oneOf branches → validation **fails** for a correct algorithm; a non-enum garbage algorithm matches exactly the `format: uri` branch → validation **passes** (`probe_jsf_valid=False`, `probe_jsf_bad=True` both sides).
- **Reproduction command:** `python -I scripts/semantic_battery.py <root> pre|post`
- **Observed/expected:** quirk observed; expected nothing different — it is upstream schema + library behavior.
- **Impact:** none on this remediation (semantics preserved exactly, which is the requirement); noted because it interacts with F-CDX16-R2's test shape and could surprise future CBOM signature work.
- **Required correction:** none (record only).
- **Blocks integration:** NO.

### F-CDX16-R7 · INFORMATIONAL · Manifest trust-root / defense-in-depth
- **Location:** `schemas/cyclonedx/1.6/MANIFEST.json` (the integrity authority is not itself hash-pinned); `analysis/validation/sbom_conformance.py:52-96` (verifies the bom `$id` but not the two resource files' `$id`s against the manifest `id` keys).
- **Evidence:** the vendored set is currently consistent (ref_scan: manifest id == file `$id` ×3); a coordinated manifest+file edit would pass verification — the standard manifest-pinning tradeoff, disclosed in the manifest's own notes.
- **Reproduction command:** `python -I scripts/ref_scan.py schemas/cyclonedx/1.6 schemas/cyclonedx/1.6/MANIFEST.json`
- **Observed/expected:** trust root = the committed manifest; expected per design.
- **Impact:** low; supply-chain hardening opportunity only.
- **Required correction:** optional (e.g., assert resource `$id`s at load, or pin hashes in code).
- **Blocks integration:** NO.

### F-CDX16-R8 · INFORMATIONAL · Pre-existing stash outside the recorded inventory
- **Location:** `git stash list` → `stash@{0}: WIP on fix/dependency-quarantine-edge-join: d39b2aa …` (Task-3 era).
- **Evidence:** the handover's dirty-state enumeration lists the 1 modified + 6 untracked entries but not this stash; it predates this workstream and was left untouched.
- **Reproduction command:** `git stash list`
- **Observed/expected:** stash present; full inventory completeness expected in the record.
- **Impact:** none; completeness of disclosure.
- **Required correction:** mention it in the next handover/ledger update (not done in this read-only review).
- **Blocks integration:** NO.

### F-CDX16-R9 · INFORMATIONAL · Handover internal inconsistency (reported, not resolved)
- **Location:** `audit_output/PROJECT_SESSION_HANDOVER.md:9` — "HEAD branch: `feature/r2-multiecosystem-graph` @ `1bcd061` (R2.1 complete…)".
- **Evidence:** git shows `feature/r2-multiecosystem-graph` @ `f100e3e493719a79d0901117cf089732475badf8`; the handover's own later sections say `f100e3e`. The stale section conflicts with git evidence.
- **Reproduction command:** `git rev-parse feature/r2-multiecosystem-graph`
- **Observed/expected:** `1bcd061` claimed vs `f100e3e` actual; expected consistency.
- **Impact:** a reader stopping at line 9 is misinformed; later sections supersede it.
- **Required correction:** fix in the separately authorized documentation-only handover update (per mandate, not resolved by this review).
- **Blocks integration:** NO.

---

## 4. Disclosed limitations of this review

1. **Red-first is reconstructed, not archived.** The sequencing deviation (production fix applied before red capture) stands as disclosed; the original red log was not preserved (F-CDX16-R1). This review reproduced 7 failed / 1 passed twice from exact committed states. Classification: **reconstructed red-first**.
2. **Full suite not freshly rerun.** Per the hand-off ("do not rerun expensive gates unless needed"), the 27/5,085/66 result rests on the preserved log plus fresh collection (5,178), fresh 27-nodeid re-execution (27 failed, identical names), and the skip tally extracted from the preserved log.
3. **Semantic battery is reconstructed** (originals unpreserved); verdicts 4/4 + probes 3/3 identical, bounded to the tested shapes; one error-message wording difference (same verdicts).
4. **Test-adequacy gaps F-CDX16-R2/R3** — behaviors independently proven by this review, but not by the committed suite.
5. **The B-1 historical skip flipper remains UNRESOLVED** (mandated erratum preserved): this remediation removes the network dependency and makes the two tests deterministic; it does not identify the historical skip→pass mechanism.

## 5. Verification appendices (condensed)

- **5.1 Git:** `git show --format=fuller -s` / `--stat` / `diff --name-status f100e3e..34b07ed` / `rev-list --parents` — see `logs/state_and_identity.txt`.
- **5.2 Provenance:** `logs/provenance_probe_output.txt` (MATCH ×3 + Apache-2.0 LICENSE), `logs/ref_scan_output.txt`.
- **5.3 Red reconstruction:** `logs/red_variantA_testfile_only.txt`, `logs/red_variantB_with_schemas.txt`.
- **5.4 Green + offline:** `logs/green_run_8tests.txt`, `logs/offline_52_run.txt`.
- **5.5 Semantics:** `logs/semantic_pre.json`, `logs/semantic_post.json`.
- **5.6 Regression/skip/identity:** `logs/nodeid27_rerun.txt`, preserved `cyclonedx16/logs/full_regression.log` (skips tallied 66, FAILED names = baseline set), `failure_ids_norm.txt` sha256 `f62c7e25…`.
- **5.7 Explicit-failure probes:** `scripts/identity_failure_probe.py` (wrong `$id`, wrong version, hash-lie → all explicit `RuntimeError`s), `scripts/cwd_probe.py` (foreign-CWD load + offline validate True).

## 6. Authorization boundary

This review performed **no** integration, branch movement, cherry-pick, merge, fast-forward, push, production action, R3, B-2..B-7 work, or ledger update. D-040/V-033 remain owed to a separately authorized post-review ledger-sync task; the canonical handover was not modified. **STOP** — await separate authorization for (a) any remediation arising from findings F-CDX16-R1..R9, (b) strict fast-forward integration of `34b07ed`, (c) completion-ledger synchronization.
