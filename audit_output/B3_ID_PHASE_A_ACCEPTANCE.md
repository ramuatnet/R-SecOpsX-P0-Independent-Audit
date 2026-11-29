# B3-ID Phase A — Post-Implementation Acceptance Record

**Date:** 2026-11-19
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`
**HEAD:** `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified at acceptance start and after the acceptance-time identity run)
**Mode:** READ-ONLY acceptance closure. One new file only (this record). No implementation, test, contract, or review file modified. No Git state change. V11 not accessed.

---

## 1. Executive verdict

# **ACCEPTED WITH DOCUMENTED LIMITATIONS**

B3-ID Phase A is accepted as implemented at working-tree state `aa4e2be` (uncommitted, by design — no commit or push was authorized at any stage). The only outstanding matters are the documented limitations N-1 through N-6 (independent review) layered on the contract's disclosed L1–L9 set; none requires code correction, and none was resolved by changing code.

Explicit statements required by the closure prompt:

- **No implementation changes were made during independent review.** The review was strictly read-only (probes in-memory/temp; regression re-run only; verified `git status` before and after).
- **No implementation changes are authorized by this acceptance closure.**
- **Phase B is deferred** and requires a separate scope review, its own implementation contract, a fresh baseline (including a captured `-rs` skip-identity list, per N-6), and explicit user authorization before any Phase B file is touched.
- **Acceptance of Phase A does not imply approval of Phase B.** The nine deferred consumer files (SARIF, triage SPA, webhook, Excel, VEX, report_audit B8, change_intelligence, PDF, sarif test additions) remain unimplemented and unauthorized.

## 2. Scope and commit/HEAD reference

- Scope: exactly four files — `core/finding_identity.py` (NEW, 182 L), `core/analyzer.py` (+18/−0), `scanner/sast.py` (+16/−0), `tests/test_finding_identity.py` (NEW, 403 L).
- State: working-tree-only changes on top of HEAD `aa4e2be`; staged empty; no commit, no push.
- Change character: 34 insertions, 0 deletions across the two modified files (mechanically verified via `git diff`).

## 3. Evidence reviewed (actual files, re-read from disk at acceptance time)

| Document | Sections relied upon | Verified present and consistent |
|---|---|---|
| `audit_output/B3_ID_PHASE_A_IMPLEMENTATION_CONTRACT.md` (20,313 B) | UID spec, ordinal algorithm + position analysis, digest normalization spec, canonical-path spec, S1/S2 sort spec + §7 invariants, legacy policy, four-file scope, deferrals | yes |
| `audit_output/B3_ID_PHASE_A_IMPLEMENTATION_REPORT.md` (12,925 B) | §1 four-file change list, §2 UID spec + serialization decision, §3 T1–T14, §4 amendment (disclosed), §5 gates, §6 regression | yes |
| `audit_output/B3_ID_PHASE_A_INDEPENDENT_REVIEW.md` (13,347 B) | §1–§9 re-derivations, §4 amendment vindication, §8 independent regression, §10 verdict + N-1..N-6 | yes |

**Cross-document agreement check (all eight required points):**

1. **Four-file scope** — identical file list in all three documents; agrees with observed `git status`. AGREE.
2. **Versioned `b3id1-` UID algorithm** — same token formula in all three (`b3id1-` + sha256 of `b3id/v1|engine|rule_id|canonical_path|code_digest|ordinal`, truncated 32 hex); the implementation report's §2 serialization decision (delimiter token kept, `|`-free assertion) is disclosed and consistent. AGREE.
3. **Canonical path + code-digest normalization** — contract §2/§3 (remove-all-whitespace, case preserved, literals verbatim, lexical relativization/casefold/relativize); report and review confirm implementation and adversarial behavior match. AGREE.
4. **Ordinal assignment timing + duplicate-instance limitations** — all three state pre-sort → dedup → enrich → UID; positional ordinals for indistinguishable duplicates; no continuity promised. The review's N-2 sharpens (uid VALUE re-binds across instances on insertion-above) without contradicting the contract. AGREE.
5. **S1/S2 stable sorting + amendment rationale** — the contract's §4 draft sort key and its O9 line-5 pin are superseded BY THE DISCLOSED AMENDMENT documented in the implementation report §4 and independently vindicated in the review §4 (draft-key failure reproduced in-memory; stable `(canonical_path, line)` preserves previously-deterministic winners; no uid value changes except the recomputed line-5 pin `1b33608b…`, with line-10/30 pins byte-identical). The contract file was deliberately NOT retro-edited — the supersession chain is explicit and traceable. AGREE (with supersession noted).
6. **Legacy-field compatibility + deferred SARIF** — contract legacy policy (strictly additive); report T10 (SARIF non-migration pinned); review §7 (insertions-only; `sarif_export.py` absent from status). AGREE.
7. **Regression results + baseline failure classification** — report §6 (5,221/4/74) and review §8 (5,222/3/74) with identical failure-ID lists modulo the classified environmental flake. AGREE.
8. **Disclosed limitations** — contract L1–L9; report restates + amendment note; review adds N-1..N-6. AGREE.

No fact was inferred that is absent from the actual documents.

## 4. Acceptance criteria results

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | Implementation scope remained limited to the four authorized paths | **PASS** | `git status`: tracked mods = 2 protected + exactly `core/analyzer.py`, `scanner/sast.py`; untracked adds = exactly `core/finding_identity.py`, `tests/test_finding_identity.py` (+ acceptance/plan documents, non-code) |
| 2 | No deletions or unintended changes to legacy identity behavior | **PASS** | 0 deleted lines in both modified files; `fingerprint`/`root_key`/`group_key` regions outside every hunk; `sarif_export.py` unmodified; Gate-1 legacy pins (rule-count 349, SARIF codeflows, UFIB) green |
| 3 | Independent review reproduced the key implementation claims | **PASS** | Review re-derived every claim from source: draft-key failure reproduced with disposable fixture; pins re-verified; symlink divergence, `|` fail-closed, NFC/NFD divergence all probe-confirmed |
| 4 | Sorting amendment has a reproduced failure rationale and verified deterministic input order | **PASS** | P-A reproduction (draft flips `PHP_PATH_USER_INPUT_VAR`→`PHP_INCLUDE_CONCAT_PATH`; amended preserves); scan-order determinism verified at source level (order-preserving rule lists; no set iteration in emission paths — no PYTHONHASHSEED exposure) |
| 5 | Identity tests independently passed 14/14 | **PASS** | Review re-run 14/14 (1.19s); fresh re-run at acceptance time 14/14 (1.01s) |
| 6 | Independent full regression reported 5,222 passed / 3 failed / 74 skipped | **PASS** | Review-session re-run (31:25), exact output retained in review §8 |
| 7 | Remaining failures match the documented baseline failure identities | **PASS** | Review re-run failures = baseline list minus the classified flake: `test_corpus_replay.py::test_emitter_check_passes_on_committed_artifacts`, `test_supply_chain_trust_signals.py::test_package_release_date_still_counts_as_freshness`, `test_supply_chain_trust_signals.py::test_looks_recent_ignores_missing_and_advisory_dates` — all three byte-identical baseline node IDs |
| 8 | ReDoS timing variance explicitly classified as environmental, not concealed | **PASS** | Review §8: `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` passed in the review re-run after failing at baseline/implementation runs; classified R-FR3-2 environmental (thread-CPU envelope timing, pre-Phase-A flaky history, mechanism Phase A cannot influence) — stated, with the identity visible in every run record |
| 9 | Skip count unchanged; skip identity comparison remains NOT ESTABLISHED | **PASS (with the sub-item NOT ESTABLISHED)** | 74 = 74 in every run; a skip↔pass substitution would necessarily change the passed count (5,207 preserved exactly in the implementation run). Skip NAME-level comparison: **NOT ESTABLISHED — baseline `-rs` identities were never captured** (N-6). Recorded as-is, not silently resolved |
| 10 | N-1 through N-6 disclosures are retained | **PASS** | Restated verbatim in §6 of this record; none resolved by code change |
| 11 | Git state unchanged and protected files preserved | **PASS** | HEAD `aa4e2be` before and after acceptance; branch unchanged; staged empty; stash@{0} intact; `data/.vuln_cache.json` and `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` still present as the same pre-existing tracked modifications; `reports/`, `quarantine/`, `backup/` untouched; V11 not accessed |

No criterion is marked PASS solely on another report's say-so: each cites evidence re-verified in this acceptance session or mechanically checkable from Git state. No criterion is FAIL.

**NOT ESTABLISHED items:** skip identity comparison (name-level) per criterion 9 / N-6. Nothing else.

## 5. Regression interpretation and baseline comparison

| Run | Passed | Failed | Skipped |
|---|---|---|---|
| Pre-Phase-A baseline | 5,207 | 4 | 74 |
| Implementation-session run | 5,221 (+14 = exactly T1–T14) | 4 (baseline identities) | 74 |
| Independent review re-run | 5,222 (+15: T1–T14 + the flake passing) | 3 (baseline minus flake) | 74 |

Interpretation: the ±1 variance across the two post-Phase-A runs is confined to `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope`, the documented R-FR3-2 environmental timing flake (thread-CPU envelope, 281 ms vs 250 ms budget class; flaky in pre-Phase-A sessions and listed among the baseline 4). Its pass/fail variance is orthogonal to identity and ordering changes — Phase A touches neither the timing windows nor the budget mechanism. All other failure identities are identical across baseline and both post-Phase-A runs; all 5,207 baseline passes are preserved (5,221 − 14 = 5,207 exactly in run one; 5,222 − 14 = 5,208, i.e. the flake additionally passing, in run two). Skip count invariant at 74; name-level skip identity remains NOT ESTABLISHED per N-6.

## 6. Documented limitations retained (verbatim intent; from independent review §10, layering on contract L1–L9)

- **N-1** — NFC/NFD unicode filename normalization forms are not unified: the same logical filename in different normalization forms yields different canonical paths and therefore different uids (byte-proven in review; deterministic per byte form). Low.
- **N-2** — Ordinal positional identity: for indistinguishable duplicate instances the uid VALUE can re-bind to a different instance when a duplicate is inserted above (insertion below and deletion are stable/reversible). No continuity is promised; none is achievable without stable distinguishing information. Low.
- **N-3** — POSIX filenames containing `|` raise ValueError at uid assignment (fail-loud by design; impossible on Windows). Low.
- **N-4** — Symlink-vs-real-path divergence empirically confirmed (lexical-only normalization; evidence-backed form of contract L4). Low.
- **N-5** — `assign_uids` computes `id_fields` twice per finding (harmless double sha256). Info — optional later cleanup.
- **N-6** — Skip NAME-level baseline identities were never historically captured; skip comparison rests on count + arithmetic bound. Info — capture `-rs` identity list at the next baseline.

Plus the standing contract limitations L1–L9 (whitespace-policy conflation class, casefold, no rename tolerance, lexical symlinks, engine snippet sensitivity, token reflow, intentional row-order change, `detected_at` byte-instability, `|`-free token assertion) — all unchanged, none resolved by code.

## 7. Protected-state verification (at acceptance time)

- HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` — unchanged before and after acceptance ✓
- Branch `feature/r2-multiecosystem-graph` ✓
- Staged: empty ✓
- Stash: `stash@{0} WIP on fix/dependency-quarantine-edge-join: d39b2aa` intact ✓
- Protected tracked modifications preserved: `data/.vuln_cache.json`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` ✓
- `reports/`, `quarantine/`, `backup/` untouched ✓
- Pre-existing untracked evidence preserved (all prior audit_output artifacts, the B3-ID plan/contract/report/review documents, fixtures) ✓
- V11 not accessed ✓
- No test that mutates protected state was run during acceptance (only the in-memory identity suite, 1.01s, tmp-dir scans) ✓

## 8. Phase B boundary and next-step recommendation

**Boundary:** Phase A delivers the identity core only. Explicitly NOT included and NOT authorized: SARIF `rsecopsxFindingUid/v1` key, triage SPA UID-first chain, webhook field, Excel column, VEX deterministic document id, report_audit B8 extension, change_intelligence UID lookup, PDF column, and any sarif-test additions. **Phase B requires:** a separate scope review, its own implementation contract (re-pinning any oracle values its consumers introduce), a fresh baseline captured WITH `-rs` skip identities (closes N-6), targeted + full regression with failure-identity diffing, independent review, and explicit user authorization. **Acceptance of Phase A does not imply approval of Phase B.**

**Recommended next steps (in order, each gated on user authorization):**
1. Owner decision on committing the Phase A working-tree state (commit/push remain unauthorized to date).
2. Capture a `-rs` skip-identity baseline (closes N-6 for all future diffs).
3. Phase B scope review and contract, on separate authorization.

**No Phase B code was created. Acceptance closure ends here.**
