# B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md

**Task:** B-1..B-7 hygiene backlog assessment — 2026-11-17 · **READ-ONLY** (assessment only; no implementation authorized)
**Repository:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` · **Baseline:** `feature/r2-multiecosystem-graph` @ `20542e319e4c102163ecb04cc30ca258cf33bc82` (short `20542e3`) — verified this run
**Sole output file:** this report. No ledgers, source, tests, fixtures, or refs modified (integrity check §12 of the task: hashes before/after equal — recorded at the end of §2).

---

## 1. Executive assessment

All seven backlog groups (B-1..B-7) were assessed against actual source, tests, reports and audit evidence at `20542e3`. **Every item remains open in the sense of "not yet remediated," but three are effectively informational or already closed by record convention** (B-3 and B-6 close with evidence; B-2 is a verified-latent 0-occurrence metadata trait). The two substantive remediation candidates are **B-1 (tools-only diagnostic display — low-risk, and discovered to be systemic across 10 of 11 oracles, not gradle-only)** and **the B-5 cluster (three distinct Low disclosure findings in the Go/Rust extractors)**. **B-4 is a conservative-margin observation that has never reproduced as a failure** and should be studied or disclosed, not patched. **B-7 is evidence-gated: this assessment's corpus survey proves no real-world GIT/PATH/PLUGIN Gemfile.lock exists in the accessible corpus** (the real 737-line railsgoat lock has none), so any implementation would be fixture-only. GAP-13 remains blocked on the protected repository. Recommended safest next action: **B-1 as a bounded tools-only batch (display slices), isolated on a new branch** — zero runtime-semantics surface, substring-compatible with every consumer verified.

## 2. Repository baseline and integrity (Phase A)

| Check | Verified value |
|---|---|
| Root / branch / HEAD | `D:/Data/Code test/R-SecOpsX_P0_AUDIT` / `feature/r2-multiecosystem-graph` / `20542e319e4c102163ecb04cc30ca258cf33bc82` ✓ (matches expected; no stop condition) |
| `git status --short` | the pre-existing 7 entries (`M data/.vuln_cache.json` + `audit_output/`, `data/.intel_feed_cache.json`, `data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip, `p0_acceptance_out/`) — preserved |
| Key pointers | `feature` = `20542e3` = `fix/rg1-gradle-conflict-elision` (F-RG-1 integrated; residual pointer = separate-approval disposition) |
| Remote-tracking | 3 refs (origin/main, origin/master, origin/HEAD) — **0 contain HEAD**; no fetch/push performed |
| Identity baseline | `audit_output/h1_ff/logs/ff_failure_ids_norm.txt` present, sha256 `f62c7e25` ✓ |
| Ledger heads | D-038 / V-031 ✓ |
| Evidence dirs | frg1, frg1_review, frg1_ff, frg2, frg2_review, overnight/{preflight,hygiene?,real_world_evidence?} present |

**Integrity hash baseline (sha256, first 16 hex, captured before any output):**
gradle.py `1bbd50f242e2e077` · oracle_gradle.py `691bc493b3980068` · test_lock_graph_gradle.py `f5ea5288d287f2c3` · PROJECT_DECISION_LOG.md `02a6942cb29e38e7` · PROJECT_VALIDATION_LEDGER.md `a93fe3de265bbf5d` · PROJECT_SESSION_HANDOVER.md `c402d4c274774d47` · OVERNIGHT_EXECUTION_STATE.md `9331f00aacaf9b45`.
*(Re-verified after report creation — see the note at the end of this section: all seven unchanged.)*

## 3. Authoritative backlog definitions and references (Phase B)

Definitions recovered from: `OVERNIGHT_REMEDIATION_BACKLOG.md` (B-1..B-8 table, 2026-11-16) and `OVERNIGHT_HYGIENE_EVIDENCE_TRIAGE.md` (classification + evidence locations) — both validated against the primary sources below; line numbers re-derived at `20542e3` where the F-RG-1 commit shifted them.

| Item | Original finding source | Original claim (recovered) | Prior status |
|---|---|---|---|
| B-1 | `FRG_2_INDEPENDENT_REVIEW.md` §1 **F-RG2-R1** (Low, pre-existing) | Oracle diagnostics truncate detail lists (`sorted(...)[:5]`) while **counts/underlying sets are complete** (verified: printed count 23 == module-API set 23); "a reader of raw output sees 5 of 23 tuples — the implementation report's first-pass classifier mis-parsed exactly this way" | Registered non-blocking; no proposal; remediation unauthorized |
| B-2 | `FRG_2_INDEPENDENT_REVIEW.md` §1 **F-RG2-R2** (Low, latent, cosmetic) | Children of platform+`not_resolved` parents would receive an **empty-string** `parent_requested_version` qualifier (`parent.get("requested_version", "")`); 0 occurrences both real corpora; no fabrication; consumers should tolerate the empty-string form | Registered latent; no proposal |
| B-3 | `FRG_2_INDEPENDENT_REVIEW.md` §1 **F-RG2-R3** (Info) | Commit subject reads "(5)-hardening" where "§5 hardening" intended (character mangling at commit time); documentation cosmetic | Record-only (immutable history) |
| B-4 | `FR3_INDEPENDENT_REVIEW.md:34` **R-FR3-2** (Low, test-only) | Verbatim: "thin headroom on the contended budget assertions. S3/S5 assert every row ≤ 250 ms under 8-spinner load; the worst observed row under 1-spinner load reached **218.8 ms** (`NODE_PROTOTYPE_POLLUTION_MERGE`, quiet 78–94). Headroom ≈ **1.15×** on the worst row under heavier contention than observed. Keep the budget assertions on quiet scans (S1, always green) and let contended scans assert bands; **or disclose the risk**. No failure has been observed at 8 spinners in any run." | Registered; two options offered (adjust or disclose) |
| B-5a | `R2_4_FINAL_REVIEW.md:75-78` + table :172 **F-R4-A** (Low) | Non-graph content in a `go-mod-graph.txt`-named file answers `NO_VERIFIED_EDGES` (invalid records tallied) rather than `UNSUPPORTED_FORMAT`; cosmetic envelope vocabulary (both disclosed, no-edges) | Registered bounded disclosure-hygiene |
| B-5b | `R2_4_FINAL_REVIEW.md:112-118` **F-R4-B** (Low) | Child-side source provenance not emitted on edges — only the parent's `source`/`source_kind` travel; the child's resolved source exists in the extractor's universe but is not attached; identity correctness unaffected | Registered |
| B-5c | `R2_4_FINAL_REVIEW.md:120-125` **F-R4-C** (Low) | AMBIGUOUS candidate lists can contain duplicate strings when two instances share name+version but differ by source (probe: `['d@1.0.0','d@1.0.0']`); decision correct; disclosure should dedupe (R2.3 yarn convention) | Registered |
| B-6 | `R2_5_1_FINAL_REVIEW.md:80-82,161` **F-R5-1R** (Low, reporting accuracy) | R2.5.1 report §2 says "seven failed"; empirical = **six failed + 1 preservation test passed by design** ("the delivery report's 'seven failed' wording overclaims by one") | Registered; correction already published in the review |
| B-7 | `PROJECT_DECISION_LOG.md` **D-005** (2026-11-11) | `gemfile_lock.py` does not collect GIT/PATH/PLUGIN section specs (pre-existing); declared-but-unresolved gems surface via log disclosure; GAP-09 (DEPENDENCIES) closed separately in R1/W3 | Registered follow-up; scoping-first |

All referenced reports verified present (none missing). GAP-13 definition: `TASK5_GAP_REGISTER.md:28` — ztask5.md cites Task 4 as `f3b2e8c` (nonexistent; actual `dcc5146`); no PROGRESS.md; P3.

## 4. Item-by-item assessments (Phase C)

### B-1 · F-RG2-R1 — diagnostic truncation

1. **Original finding:** §3 above (F-RG2-R1).
2. **Current status:** OPEN, reproduced at `20542e3`.
3. **Actual evidence:** `tools/oracle_gradle.py:270-273, 278-279` — six `sorted(...)[:5]` slices (line numbers shifted from 253-262 by the F-RG-1 commit). **Systemic breadth discovered this assessment:** the same truncation exists in **10 of 11 oracles — 24 sites total** (gradle 6; cargo/go/maven/nuget/pnpm/poetry/rubygems/uv/yarn 2 each; nodegoat 0). **Demonstrated auditor impact (independent evidence, twice):** (a) the F-RG-2 implementation report's first-pass classifier mis-parsed the truncated output (documented in F-RG2-R1 itself); (b) a fresh classification pass over micrometer saw only 5 of 23 MISSING tuples (`audit_output/overnight/preflight/real_report_stdout.txt`: "MISSING classification: total=5") — full visibility required the module API. Underlying accounting has **never** been affected (F-RG-2 review §5: printed count 23 == underlying set 23; this assessment re-confirmed counts are computed on full sets before printing).
4. **Relevant code/consumers:** the 24 print sites above; consumers assert **substring prefixes only** (`tests/test_lock_graph_gradle.py:891,900,1104,1114,1208-1210`: `"MISSING (VERIFIED)"`, `"WRONG (VERIFIED):   0"`, `"ORACLE RESULT: PASS"`) and review scripts parse the same lines (`frg1*/logs/*validation.py` via `startswith`/regex on the tuple tail). Printing full lists after the unchanged count prefix preserves every asserted substring.
5. **Still reproducible:** YES (static; 6/24 sites in the registered scope).
6. **Severity/impact:** Low; **presentation-only** — but demonstrably capable of misleading operators/auditors (2 documented mis-readings); no evidence/counter corruption (counts and sets complete).
7. **Classification: B (low-risk correction)** — tools-only display; exit logic, counts, and all semantics untouched.
8. **Dependencies:** none logical. Validation dependency: substring-compat checks (already the test contract). Scope decision: registered item is gradle-scoped; the defect class spans 10 files (recommend batch; gradle-only is the minimal registered scope).
9. **Required tests:** red-first display test — fixture producing >5 missing identities → assert **all** tuples appear (currently red by truncation); existing substring assertions unchanged (preservation). Independent verification: re-run the oracle module-API vs stdout set-equality check (printed tuples == underlying set) on micrometer (23 identities).
10. **Regression risks:** negligible — oracle stdout format is consumed only via the asserted prefixes; the 27 registered failures are unrelated V11-conformance/report tests.
11. **Acceptance criteria:** all tuples printed at the changed sites; counts/exit codes byte-unchanged; module-API set == printed set on micrometer; gradle suite 60/60; full-regression identities `f62c7e25` unchanged.
12. **Separate authorization required:** YES.
13. **Recommended disposition: REMEDIATE** (bounded batch). *Implementation profile:* scope = `tools/oracle_gradle.py` 6 sites (minimal) or +9 oracles 24 sites (recommended, same pattern); files = tools/oracle_*.py only (+1 new display test in `tests/test_lock_graph_gradle.py` or a dedicated tools test); red-first = the >5-identity fixture; independent verification = module-API/stdout set-equality; gates = gradle 60, oracle two-direction, W1 43/43, npm `67e638d8`, full regression + `f62c7e25` diff; rollback = single revert (display-only); isolated on a new branch off `20542e3` — feature branch untouched until review-then-integrate.

### B-2 · F-RG2-R2 — latent platform+(n) metadata

1. **Original finding:** §3 (F-RG2-R2).
2. **Current status:** OPEN-LEGACY (correctly disclosed latent trait).
3. **Actual evidence:** code at `analysis/lock_graph/gradle.py:368-369` (`qualifiers["parent_requested_version"] = parent.get("requested_version", "")`; shifted from 337-338). **Live read-only check at HEAD:** 0 occurrences in both real corpora (mockito 106 edges, micrometer 547 edges — 0 empty AND 0 nonempty `parent_requested_version` of any kind). **Synthetic reachability demonstrated (read-only, temp-file extraction, no repo files written):** a `g:a -> (n)` platform parent with a child emits `parent_requested_version: ""`. The F-RG-1 `-> (*)` corner (M10) sets a nonempty requested version, so the empty case remains strictly the 2-part platform+(n)-parent shape.
4. **Relevant code:** gradle.py:368-369 only (extractor qualifier emission). The oracle emits no qualifiers (identity+confidence only) — no pairing surface.
5. **Still reproducible:** synthetically YES; in real inputs NO (0 occurrences, both corpora, pre- and post-F-RG-1).
6. **Severity/impact:** Low/Info; **metadata-only** — resolution_status is driven by the `not_resolved` flag, never by the qualifier value; classification, provenance identity and fingerprints unaffected (UNRESOLVED edges mint none).
7. **Classification: B (low-risk correction)** with an **A (documentation) alternative** — two contract choices: (a) omit the qualifier when the parent has no printed requested version (cleaner contract; one line + synthetic pin), or (b) document the empty-string form as valid payload contract + consumer-tolerance test. Theoretical condition, not an observed defect.
8. **Dependencies:** none (extractor-only; zero CDX/SPDX surface — the affected edge class is UNRESOLVED and VERIFIED-only consumers see nothing).
9. **Required tests:** synthetic fixture pin (platform+(n) parent with child) asserting the chosen contract; both corpora extraction payloads byte-identical pre/post (except the intended qualifier change); no oracle change required.
10. **Regression risks:** minimal — payload qualifier content of a 0-occurrence class; identity sets untouched by construction.
11. **Acceptance:** chosen contract pinned by test; corpus payloads unchanged elsewhere; `f62c7e25` stable.
12. **Separate authorization required:** YES.
13. **Recommended disposition: REMEDIATE (option a) or DOCUMENT (option b)** — low priority; a design choice at authorization time. Isolatable on a new branch (gradle.py + test only).

### B-3 · F-RG2-R3 — commit subject format

1. **Original finding:** §3 (F-RG2-R3).
2. **Current status:** historical formatting deviation — **not an active process problem**.
3. **Actual evidence:** `git log 889170a..HEAD` scan finds **exactly 1** mangled subject across the entire audit history (3fbc317's "(5)-hardening"); the F-RG-1 commit deliberately used ASCII "section-2.5" (mitigation adopted, D-036); 0 commit-msg hooks configured (no enforcement layer; the convention lives in the decision record).
4. **Relevant artifacts:** commit `3fbc317` subject line (immutable).
5. **Still reproducible:** the mangling was a one-time commit-time character event; no recurrence (subsequent subjects clean).
6. **Severity/impact:** Info; documentation cosmetic.
7. **Classification: A (documentation-only) — record-only.**
8. **Dependencies:** none. Rewriting history would require rebase — prohibited and unnecessary.
9. **Tests:** none applicable.
10. **Regression risks:** none.
11. **Acceptance:** correction on record (FRG_2_INDEPENDENT_REVIEW §1 R3; D-032/D-033; this assessment) — satisfied.
12. **Separate authorization required:** NO (nothing to implement).
13. **Recommended disposition: CLOSE WITH EVIDENCE.**

### B-4 · R-FR3-2 — S3/S5 contended headroom

1. **Original finding:** §3, verbatim from `FR3_INDEPENDENT_REVIEW.md:34`.
2. **Current status:** OPEN as a disclosed conservative-margin observation; tests green at HEAD.
3. **Actual evidence:** tests at `tests/test_redos_budget.py:563` (`test_fr3_s3_eight_spinner_isolation`) and `:616` (`test_fr3_s5_below_budget_under_concurrent_load`) — S3 asserts every row ≤ 250 ms budget + 2.5x+floor band under 8 spinners; original measurement: worst row 218.8 ms under **1-spinner** load (quiet 78–94) ⇒ ≈1.15× headroom "under heavier contention than observed". Current pass evidence at `20542e3`: the independent review's redos re-run 25/25 (FRG_1_INDEPENDENT_REVIEW §9) and the FF gates 25/25 — S3/S5 green in **every** recorded run, including the two independent full regressions. Post-`3563a0e`, rows measure calling-thread CPU (`thread_time`) — the pre-fix contamination mechanism behind the historical 5MB flake (F-R3, closed via thread_time + S2 v4) is gone; the residual concern is per-thread CPU variance under GIL/wall-time contention.
4. **Relevant code:** the two tests only (measurement code explicitly out of scope).
5. **Still reproducible:** **NO failure has ever been observed at 8 spinners** (original review; none since) — it is a conservative-margin observation, environment-dependent by nature (the pre-fix flake proves the *risk class* is real in adverse environments, but its mechanism is remediated).
6. **Severity/impact:** Low; test robustness only; no production surface.
7. **Classification: D (deferred / investigate)** — per the original review's own options ("adjust bands **or disclose the risk**"), no assertion change is justified without a bounded contention-margin distribution study (the S2 v3→v4 calibration discipline: 12+12 runs under calibrated load). Alternative classification A via disclosure-close.
8. **Dependencies:** environmental (contended-load study); none on other items.
9. **Required tests:** none to add; if margins were adjusted, the study evidence must be archived and the assertions re-validated 12+12.
10. **Regression risks:** touching assertion constants could disturb run stability; test *names* must not change (identity baseline).
11. **Acceptance (if studied):** ≥2-tick stable separation demonstrated or margins documented; (if disclosed) the risk is recorded in the test docstring/ledger.
12. **Separate authorization required:** YES (study task) / NO (pure disclosure close).
13. **Recommended disposition: INVESTIGATE FURTHER (bounded study)** with fallback **CLOSE WITH DISCLOSURE** — do not patch on observation alone; do not claim performance safety.

### B-5a · F-R4-A — go-mod-graph envelope vocabulary

1. **Original finding:** §3.
2. **Current status:** OPEN, static-reproduced.
3. **Actual evidence:** `analysis/lock_graph/gomod.py:160-162` — the envelope branch answers `NO_VERIFIED_EDGES` whenever no VERIFIED edge exists, **regardless of cause** (non-graph content vs genuinely empty resolved graph); the review's scenario (non-graph content in a go-mod-graph.txt-named file) is fixture-reproducible.
4. **Relevant code:** gomod.py envelope selection; consumers of `graph_status` (payload/report wording).
5. **Still reproducible:** YES.
6. **Severity/impact:** Low; cosmetic envelope vocabulary (both envelopes disclose no-edges; nothing fabricated either way).
7. **Classification: C (functional remediation)** per the strict taxonomy — the envelope value is an output interface (evidence qualification), so "behavior/interfaces unchanged" (B) does not hold; severity remains cosmetic.
8. **Dependencies:** none on other items (gomod.py is not shared with the B-5 cluster's cargo.py); possible oracle pairing if `tools/oracle_go.py` classifies envelopes (to verify at scoping — it compares identity sets).
9. **Required tests:** red-first fixture (non-graph content → expect `UNSUPPORTED_FORMAT`); preservation pin (genuine empty/valid graph → `NO_VERIFIED_EDGES` unchanged).
10. **Regression risks:** tests pinning the old envelope must be updated (sanctioned, disclosed); report wording for such inputs changes (disclosure-only).
11. **Acceptance:** non-graph → `UNSUPPORTED_FORMAT`; valid-graph semantics untouched; identity sets byte-identical; `f62c7e25` stable.
12. **Separate authorization required:** YES.
13. **Recommended disposition: REMEDIATE** (bounded) — batch naturally with B-5b/c as one authorized "R2.4 disclosure-hygiene" batch (separate commits per finding), isolated on a new branch off `20542e3`.

### B-5b · F-R4-B — child-side source provenance

1. **Original finding:** §3.
2. **Current status:** OPEN, static-reproduced.
3. **Actual evidence:** `analysis/lock_graph/cargo.py:170-175` — parent-side `source_kind`/`source` qualifiers only (`parent_qualifiers`); edge build at :184; the child's resolved source exists in the package universe (:161 collects it) but is not attached to the edge. The R2.4 review's probe confirmed identity correctness is unaffected.
4. **Relevant code:** cargo.py qualifier construction; payload contract (edge qualifiers).
5. **Still reproducible:** YES.
6. **Severity/impact:** Low; disclosure completeness ("preserve source identity and provenance" honored parent-side only).
7. **Classification: C (functional remediation)** — adds child provenance fields to edge payload.
8. **Dependencies:** shares cargo.py with B-5c (same-file cluster → one branch, ordered commits). **Validation precedent: R2.5.1** did exactly this for Ruby (`child_source_kind/child_source/child_revision`; 232 edges gained provenance; regression identities unchanged — D-020/V-ledger). Oracle surface: `tools/oracle_cargo.py` reads **zero** qualifier/fingerprint fields (verified this run) → likely no oracle change; confirm at scoping. Downstream: exporters are VERIFIED-identity consumers (established envelope, R2.6.1 verified-veronly); qualifiers travel in `clean_report` payload only — CDX/SPDX unaffected (verify at implementation).
9. **Required tests:** red-first provenance fixture (git-sourced child → `child_source_kind` disclosed; path-source child → disclosed); preservation: identity/confidence sets byte-identical pre/post.
10. **Regression risks:** low (payload field addition; identities untouched; the 27 registered failures are unrelated).
11. **Acceptance:** child provenance present wherever the universe holds it; identity/confidence byte-identical; zero CDX/SPDX delta; `f62c7e25` stable.
12. **Separate authorization required:** YES.
13. **Recommended disposition: REMEDIATE** (same batch/branch as B-5c; commit per finding; red-first each).

### B-5c · F-R4-C — AMBIGUOUS candidate dedupe

1. **Original finding:** §3.
2. **Current status:** OPEN, probe-reproduced at the time; static-confirmed now.
3. **Actual evidence:** `analysis/lock_graph/cargo.py:75-83` (`_resolve_entry` builds `candidates`) — no dedupe step; the review's probe (`d@1.0.0` ×2 for multi-source same-version instances) demonstrates duplicated strings. AMBIGUOUS decision itself correct (never picked, no fingerprint).
4. **Relevant code:** cargo.py candidate construction; payload `ambiguity.candidates` disclosure.
5. **Still reproducible:** YES (fixture probe).
6. **Severity/impact:** Low; disclosure cosmetics.
7. **Classification: C (functional remediation)** — changes disclosed candidate content (payload disclosure field).
8. **Dependencies:** shares cargo.py with B-5b; convention reference = R2.3 yarn candidate-dedupe (existing precedent in the codebase); oracle_cargo identity-only → no pairing expected.
9. **Required tests:** red-first multi-source probe (`['d@1.0.0','d@1.0.0']` → deduped); preservation: AMBIGUOUS semantics unchanged (no fingerprint, never promoted).
10. **Regression risks:** low (disclosure content only).
11. **Acceptance:** deduped candidates; AMBIGUOUS semantics pinned; `f62c7e25` stable.
12. **Separate authorization required:** YES.
13. **Recommended disposition: REMEDIATE** (B-5b/c together on one branch).

### B-6 · F-R5-1R — report wording

1. **Original finding:** §3.
2. **Current status:** **CLOSED by record convention** — verified this run.
3. **Actual evidence:** `R2_5_1_FINAL_REVIEW.md:80-82` ("the empirical count is **six failed, one passed**") and `:161` ("7 defs added, **6 failed pre-fix** … the delivery report's 'seven failed' wording overclaims by one (F-R5-1R, Low)") — the authoritative correction is published. The established convention (closure-audit finding F-A1) leaves historical delivery reports unmodified and records corrected labels in later review documents — satisfied here.
4. **Relevant artifacts:** the historical report (unchanged by design) + the review correction.
5. **Still reproducible:** the wording discrepancy is a historical fact; the *correction* is in place. F-RG-1/F-RG-2 integration does not touch 2026-11-14 reports — no re-opening.
6. **Severity/impact:** Low; reporting accuracy of a historical document, corrected on the record.
7. **Classification: A (documentation-only).**
8. **Dependencies:** none.
9. **Tests:** none.
10. **Regression risks:** none.
11. **Acceptance:** correction present at :80-82/:161 — verified.
12. **Separate authorization required:** NO.
13. **Recommended disposition: CLOSE WITH EVIDENCE.**

### B-7 · D-005 — Gemfile GIT/PATH/PLUGIN

1. **Original finding:** §3 (D-005, 2026-11-11).
2. **Current status:** OPEN, **evidence-gated** (corpus survey completed this assessment).
3. **Actual evidence:** `scanner/manifests/gemfile_lock.py` — section headers tracked (:46-51 comment lists GEM/PATH/GIT/PLUGIN/PLATFORMS/DEPENDENCIES/BUNDLED WITH), but spec collection is gated `current_section != "GEM"` (:65) — GIT/PATH/PLUGIN specs are skipped; the gap is disclosed in the parser's log (:97-101). **Corpus survey (this run):** in-worktree locks — `tests/vuln-test-corpus/sca/rubygems/vulnerable/Gemfile.lock` (0 GIT/PATH/PLUGIN sections), `…/vulnerable_rails_stack/Gemfile.lock` (0), `audit_output/r26/synthetic_tree/libs/Gemfile.lock` (1 — **FIXTURE**, R2.6 synthetic); the external real corpus lock `D:\data\Code test\prodtest\railsgoat-main\Gemfile.lock` (737 lines — matches the R2.5 record) contains **only GEM/PLATFORMS/DEPENDENCIES/BUNDLED WITH — zero GIT/PATH/PLUGIN sections**. → **No real-world GIT/PATH/PLUGIN fixture exists in the accessible corpus.**
4. **Relevant code:** gemfile_lock.py:46-65, :97-101; GAP-09 (DEPENDENCIES, closed in R1/W3) must remain untouched.
5. **Still reproducible:** the collection gap is real (static), but **no real input exercises it**; validation would be fixture-only (FIXTURE label — the .NET lock-tier precedent).
6. **Severity/impact:** Low-Medium; disclosure completeness for external-source (git/path/plugin) gems; direct/transitive/external-source/unresolved distinction for such gems is currently disclosure-only via the unresolved-gems log.
7. **Classification: C (functional remediation) — evidence-gated.**
8. **Dependencies:** real-fixture acquisition (external evidence task) OR an explicit design decision accepting fixture-only validation; oracle pairing required (`tools/oracle_rubygems.py` would need independent GIT/PATH/PLUGIN section modeling — keep independent of production parsing); R2.5.1 per-instance provenance is the disclosure precedent.
9. **Required tests:** red-first fixtures per section type + preservation of the GEM/DEPENDENCIES behavior (GAP-09 fix intact); if a real lock is later acquired, an exact-reconciliation oracle pass.
10. **Regression risks:** ruby suites (28 tests) + Gemfile classification tests (including `test_gemfile_lock_classification.py:121-124`, which skips when the external railsgoat path is absent); identity sets should be untouched for existing corpora (0 sections there).
11. **Acceptance:** GIT/PATH/PLUGIN specs collected with source_kind disclosure; GEM/DEPENDENCIES byte-unchanged; oracle paired; FIXTURE labeling explicit if no real lock; `f62c7e25` stable.
12. **Separate authorization required:** YES.
13. **Recommended disposition: DEFER PENDING EVIDENCE** (investigate further: corpus acquisition of a real GIT/PATH/PLUGIN-bearing Gemfile.lock; do not fabricate fixtures as real-world evidence).

### GAP-13 status (dependency/blocker inspection only)

`ztask5.md` confirmed **still present in the protected repository** (`D:\Data\Code test\R-SecOpsX_V11\ztask5.md`, read-only ls) — the fix target is outside this worktree. Status **unchanged: BLOCKED on a protected-repository dependency** (needs a separate V11-maintenance authorization). The correct hash (`dcc5146`; `f3b2e8c` is wrong) is already on record in the gap register and decision log. Not expanded further, per scope.

## 5. Cross-item dependency matrix (Phase D)

| | B-1 | B-2 | B-3 | B-4 | B-5a | B-5b | B-5c | B-6 | B-7 |
|---|---|---|---|---|---|---|---|---|---|
| **Independent (own files)** | ✓ (tools/oracle_*) | ✓ (gradle.py) | ✓ (record) | ✓ (test_redos_budget.py) | ✓ (gomod.py) | — | — | ✓ (record) | — |
| **Shared file cluster** | — | — | — | — | — | cargo.py | cargo.py | — | gemfile_lock.py |
| **Real-world corpus needed** | no | no | no | no (study = env) | no (fixture policy) | no (real rust lock exists) | no (probe fixture) | no | **YES (absent)** |
| **Oracle change expected** | no | no | no | no | maybe (envelope) | no (identity-only, verified) | no (identity-only) | no | YES (rubygems extension) |
| **Can touch `f62c7e25` set** | no | no | no | no (names fixed) | no* | no* | no* | no | no* |
| **CDX/SPDX surface** | none | none | none | none | none (no-edges either way) | none (VERIFIED-only consumers; verify) | none | none | none (verify) |
| **Protected V11 / tooling blocker** | no | no | no | no | no | no | no | no | no (but corpus external) |

\* Residual gate-risk is standard: payload/report-wording changes must be checked against the 27 registered failures' *modes* (identity hash covers test IDs only) — the standing four-way identity gate covers it. **Logical dependency:** B-5b↔B-5c (same file, order-free). **Validation dependency:** B-5a's oracle-scope check; B-7's oracle extension. **Authorization dependency:** every remediation candidate (B-1, B-2, B-4-study, B-5a, B-5b/c, B-7) needs separate explicit authorization. **Environmental blockers:** B-4 (contended-load study), B-7 (corpus acquisition), GAP-13 (V11).

**Safest implementation sequence (recommended, not executed):**
1. **B-3, B-6** — zero work; close with evidence (this report).
2. **B-1** — tools-only display batch (24 sites or gradle's 6); no runtime surface.
3. **B-2** — one-line qualifier contract fix (or documentation close).
4. **B-4** — bounded study (validation-only) or disclosure close.
5. **B-5a** → **B-5b** → **B-5c** — one branch ("R2.4 disclosure-hygiene"), one commit per finding, red-first each.
6. **B-7** — defer; corpus acquisition first.

Each remediation: new branch off `20542e3` (feature branch untouched), red-first, gates = gradle + oracle two-direction + W1 + npm `67e638d8` + real-report recon + full regression with `f62c7e25` four-way identity diff, review-then-integrate, single-commit rollback.

## 6. Ecosystem evidence-gap reassessment (Phase E)

Compared against the overnight assessment (2026-11-16) — **no status changed; no new evidence present** (file inventory identical: 7 ecosystem evidence files; no new lockfiles anywhere in the worktree).

| Ecosystem | Status (unchanged) | Evidence files | Tool observation (this run) | Missing evidence | Minimum safe next step | Network/env needed? |
|---|---|---|---|---|---|---|
| pnpm | real-world committed **NOT_ESTABLISHED** | `audit_output/evidence/r23/pnpm_probe/pnpm-lock.yaml` (TOOL-GENERATED, sha256 `bca6d7af…`), `r26/synthetic_tree/app/pnpm-lock.yaml` (FIXTURE) | pnpm 11.10.0 installed | a project-committed real pnpm lock | corpus acquisition | external source (network) |
| Go | graph **NOT_GENERATABLE** | `tests/vuln-test-corpus/sca/go/vulnerable/go.mod` (declarations REAL) | `go` absent ("command not found") | `go mod graph` artifacts | go CLI availability | env change (install) |
| Cargo metadata | **NOT_GENERATABLE** | `rust/Cargo.lock`, corpus format-3 lock (edges REAL) | cargo **shim present, no default toolchain** (rustup error reproduced) | `cargo metadata` kinds/targets | toolchain configuration | env change (toolchain) |
| .NET | **NOT_ESTABLISHED / NOT_GENERATABLE** | `r26/synthetic_tree/libs/dotnet/packages.lock.json` (FIXTURE only) | `dotnet` absent | real locks + restore | SDK + real project | env + external |
| Gradle | two-project **REAL** (mockito/micrometer preserved + hash-recorded) | `audit_output/real_gradle/{mockito,micrometer}/` | wrapper dist cache = 9.8.2 + 9.9.1 only | third project | protected-repo-safe capture or wrapper download (approval-gated) | env/download |

## 7. Recommended remediation order and prioritized table (Phase F)

| Priority | Item | Classification | Current status | Recommended action | Required authorization |
|---|---|---|---|---|---|
| 1 | B-1 (F-RG2-R1) | **B** low-risk correction | Open, reproduced, systemic (10 oracles) | **Low-risk implementation candidate** (display batch) | explicit per-item |
| 2 | B-2 (F-RG2-R2) | **B** (alt. A) | Latent, 0 real occurrences | **Low-risk implementation candidate** (omit-when-empty) or documentation-only close | explicit per-item (design choice) |
| 3 | B-4 (R-FR3-2) | **D** deferred/investigate | Never reproduced as failure | **Defer pending evidence** → bounded study; fallback disclosure close | study authorization (or none for pure disclosure) |
| 4 | B-5a (F-R4-A) | **C** functional (cosmetic) | Open, static-reproduced | **Functional remediation proposal required** (batch) | explicit per-batch |
| 4 | B-5b (F-R4-B) | **C** functional | Open, static-reproduced | **Functional remediation proposal required** (batch; R2.5.1 precedent) | explicit per-batch |
| 4 | B-5c (F-R4-C) | **C** functional | Open, probe-reproduced | **Functional remediation proposal required** (batch) | explicit per-batch |
| 5 | B-7 (D-005) | **C** evidence-gated | Open; corpus survey: 0 real fixtures | **Defer pending evidence** (corpus acquisition; no fabrication) | evidence-task authorization first |
| — | B-3 (F-RG2-R3) | **A** record-only | One-off historical | **Close with evidence** | none |
| — | B-6 (F-R5-1R) | **A** documentation | Corrected on record | **Close with evidence** | none |
| — | GAP-13 | blocked (protected V11) | Unchanged | **Blocked by protected dependency** | V11-maintenance authorization |

**Implementation-candidate profiles** (§10 fields): see each item's record above (§13-disposition lines carry exact scope, files, red-first tests, independent verification, gates, rollback, and branch-isolation verdict). All candidates are isolatable on new branches off `20542e3` without touching the integrated feature branch.

## 8. Explicit authorization boundaries

This report authorizes **nothing**. No implementation, no commits, no branches, no ledger updates, no production claims, no R3. Every candidate requires separate explicit authorization. The independent oracle independence was preserved throughout (no oracle code inspected for reuse beyond read-only greps; no edits).

## 9. Outstanding uncertainties and missing evidence

1. **B-5a oracle scope** (whether `tools/oracle_go.py` asserts envelope values) — to confirm at implementation scoping; not inspected exhaustively (read-only grep showed identity-set comparison).
2. **B-7 real fixtures** — absent; fixture-only validation would carry the FIXTURE label by policy (the design decision — fixture-only vs corpus acquisition — is an open approval point).
3. **B-4 contention distributions** — no post-thread_time contention study exists; margins are characterized from single-load observations only.
4. **Exporter qualifier consumers** — the established VERIFIED-only envelope is documented (R2.6.1) and the R2.5.1 Ruby precedent integrated cleanly, but the exact exporter code paths for child-provenance qualifiers should be pinned during B-5b scoping.
5. **B-1 scope decision** — gradle-only (registered) vs all 10 oracles (defect class) is an approval-time choice.

## 10. Final recommendation

**Single safest next action: authorize B-1 as a bounded tools-only display remediation** (optionally batched across the 10 oracles / 24 sites) on a new branch off `20542e3`. Evidence supporting it: the truncation is presentation-only with counts/sets provably complete (F-RG-2 review §5); it has **demonstrably misled auditors twice** (documented mis-parse; the 5-of-23 visibility gap observed again this project); every consumer asserts substring prefixes that full-list printing preserves (verified at `tests/test_lock_graph_gradle.py:891-1210`); the change is display-only with zero runtime-semantics surface and single-commit rollback; and it improves the reliability of every subsequent review and evidence-classification pass (including any future B-5 batch). B-3 and B-6 can be closed immediately on the strength of this report; B-2 is a trivial follow-on; the B-5 cluster is the next substantive batch; B-4 deserves study-or-disclosure; B-7 must wait for real corpus evidence.

---
*Integrity note (task §12): after creating this report, the seven baseline hashes (§2) were re-verified unchanged, `git status --short` / branch / HEAD identical to §2, remote refs untouched, and this file is the only creation — see the session's final verification output. No cleanup performed.*
