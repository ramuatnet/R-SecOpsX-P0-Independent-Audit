# B3-ID Phase B — Scope Review and Migration Planning Package

**Date:** 2026-11-19 (Rev.2 — revisions R-1..R-5 applied per `audit_output/B3_ID_PHASE_B_INDEPENDENT_REVIEW.md`)
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified at session start; re-verified at §8)
**Mode:** READ-ONLY INVESTIGATION AND DOCUMENTATION. One new file (this package). No Phase B implementation, no source/test modifications, no staging/commit/branch/push, no Phase A or protected-file changes, V11 not accessed.
**Predecessor:** `audit_output/B3_ID_PHASE_A_ACCEPTANCE.md` — verdict **ACCEPTED WITH DOCUMENTED LIMITATIONS** (re-confirmed at §1).
**Revision record (Rev.2):** Rev.1 sha256 `143c042c1d41bf744ab65d0e4d055884e3e254b0b766ca4ae8b742f0eb95173c` (26,233 bytes) → Rev.2 sha256 recorded in §10 traceability. All R-1..R-5 changes are documentation-only; the independent-review record is preserved byte-for-byte. A traceability table mapping findings F-1..F-9 and requirements R-1..R-5 to revised sections is at §10.

---

## 1. Phase A closure verification

| Check | Evidence | Result |
|---|---|---|
| Acceptance verdict | `audit_output/B3_ID_PHASE_A_ACCEPTANCE.md` line 12: `**ACCEPTED WITH DOCUMENTED LIMITATIONS**` | CONFIRMED |
| Four-file Phase A scope | acceptance §2; `git status` shows exactly `core/analyzer.py` +18/−0, `scanner/sast.py` +16/−0 modified and `core/finding_identity.py`, `tests/test_finding_identity.py` untracked | CONFIRMED |
| N-1..N-6 disclosures retained | acceptance §6 restates all six verbatim; nothing resolved by code change | PRESERVED |
| Regression variance preserved | acceptance §5: 5,207 baseline → 5,221/4/74 → 5,222/3/74; ±1 = `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` classified R-FR3-2 environmental, identity visible in every run record | PRESERVED |
| Phase A evidence unmodified | all four B3-ID documents byte-present (sizes recorded in §8); no Phase A file in any diff | CONFIRMED |

## 2. Exact Phase B consumer inventory

### 2.1 The eight-versus-nine discrepancy — resolved with evidence

| Historical source | Deferred set | Count |
|---|---|---|
| Original plan `B3_ID_STABLE_FINDING_IDS_PLAN.md` §9 (12 rows) | rows 3,4,5,6,7,8,10,11,12 (Phase A implemented rows 1,2,9 plus contract-added `scanner/sast.py`) | 9 |
| Phase A contract `B3_ID_PHASE_A_IMPLEMENTATION_CONTRACT.md` deferred table (9 rows, lines 184–194) | sarif_export, triage_spa, webhook_export, excel_report, vex_export, report_audit, change_intelligence, pdf_report, **tests/test_sarif_codeflows.py additions** | 9 |

**Resolution:** both documents list the IDENTICAL 9-item set. The apparent "eight" arises only when the ninth item — `tests/test_sarif_codeflows.py` additive assertions — is excluded as "not a consumer file": **9 deferred items = 8 production files + 1 test-file change.** No file was invented or dropped; the authoritative Phase B scope is this set plus the repository-discovered passive consumers (Tier 2) below.

### 2.2 Tier 1 — the nine contract-deferred items (per-file detail)

| # | Path (verified to exist) | Current identity mechanism | Callers / downstream consumers | Why deferred in Phase A | Proposed Phase B migration | Compatibility requirements | Dependencies | Risks | Tests required |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `reporting/sarif_export.py` (exists; 262 L) | `partialFingerprints["primaryLocationLineHash"]` = raw concat `uri:line:rule` (:203-205); rules/results in payload order (now canonical post-S2) | GitHub/ADO-style SARIF consumers; `tools/report_audit.py` (B8 context); tests `test_sarif_codeflows.py`, `test_c2_windows_script_rules.py:504`, `test_finding_identity.py::T10` | additive-only policy; uid key deferred | ADD `partialFingerprints["rsecopsxFindingUid/v1"] = finding_uid`; keep `primaryLocationLineHash` byte-identical; no removal | SARIF 2.1.0 allows free-form partialFingerprints keys; unknown keys ignored by compliant consumers; old key must not change value or order semantics | Phase A payload (`finding_uid` present on findings) | Low: additive key; Medium if old key mutated (forbidden) | assert new key present + equals JSON uid; old key value identical; schema-shape assertions; T10 updated (currently pins ABSENCE — in-scope disclosed test change) |
| 2 | `reporting/triage_spa.py` (exists) | Python `fid = finding_id or fingerprint` (:85); JS mirror `finding_id \|\| fingerprint \|\| rule:file:line` (:253) | triage UI (SPA payload) | consumer-side, no Phase A dependency | insert `finding_uid` as FIRST preference in both chains; fallbacks retained verbatim | existing saved triage states keyed on old ids keep resolving via fallback | payload uid | Low | chain-order assertions (uid preferred, fingerprint secondary); JS+Python parity |
| 3 | `reporting/webhook_export.py` (exists) | `finding_id` in field projection (:48) — **populated with the uuid5 `finding_id` for every payload finding** (stamped by `normalize_payload`, `main.py:3870`/`:3956`; see §2.5). Rev.1's "usually None" claim was WRONG and is corrected here | webhook consumers | additive field | add `finding_uid` to `_WEBHOOK_FINDING_FIELDS`; schema version bump disclosed; uuid5 `finding_id` field retained unchanged | consumers must tolerate unknown field (additive JSON) | payload uid | Low | projection contains uid; uuid5 field unchanged; legacy fields unchanged |
| 4 | `reporting/excel_report.py` (exists) | Findings sheet positional `#` (`enumerate(start=3)`, :841); NO identity column | human consumers; report-parity count tests | presentation-only | add `Stable ID` column to `_findings` sheet | column COUNT changes → downstream column-index readers must be checked (none found in repo); layout tests recompute | payload order (canonical) | Low-Medium: layout parity tests | parity counts; new column present; row order unchanged vs payload |
| 5 | `reporting/vex_export.py` (exists) | document id = `urn:uuid:{uuid.uuid4()}` + `created=now()` (:110) — RANDOM, unlinkable across runs | VEX consumers (release gating) | independent of uid plumbing | deterministic `uuid5(NAMESPACE_URL, canonical-findings-digest + release_decision)` document id; per-vuln CVE ids unchanged | documents become cross-run linkable (improvement); previously impossible to correlate | canonical findings digest (Phase A sort + uids) | Medium: any consumer assuming fresh UUIDs (none found in repo) | two identical builds → identical document id; different findings → different id; VEX schema validity |
| 6 | `tools/report_audit.py` (exists) | B8 `_check_sast_identity` = (rule_id, file, line) presence only (:206-236) | audit gate (self-audit tooling) | audit tooling, not runtime | extend B8: every finding's uid matches `^b3id1-[0-9a-f]{32}$` + uid == SARIF key when SARIF artifact present | audit failures must be actionable | payload uid; #1 SARIF key | Low | B8 clean on standing `data/outputs` artifacts; negative case (malformed uid) flagged |
| 7 | `scanner/change_intelligence.py` (exists) | `_finding_id`: id→finding_id→rule_id→key→`UNIDENTIFIED_FINDING_%06d % (index+1)` (:297-303, called with enumerate index :402) | change-lifecycle rows; PR/diff consumers | consumer-side | replace index fallback with uid-first lookup (uid → id → rule_id → UNRULED constant, NOT positional) | rows must remain deterministic without payload uids when fed legacy findings | payload uid | Low | no positional ids for uid-bearing findings; legacy findings still deterministic |
| 8 | `reporting/pdf_report.py` (exists) | no identity column; SCA section sorts by (severity, name, version) (:1664) | human consumers | presentation-only, explicitly optional | optional identity column in SAST tables (may be deferred again) | layout tests | payload uid | Low | if implemented: column present, ordering unchanged |
| 9 | `tests/test_sarif_codeflows.py` (exists) | asserts `primaryLocationLineHash` equality between builds (:66) | SARIF regression guard | depends on #1 | additive assertions: new uid key present and equal; legacy assertions byte-unchanged | must not weaken existing asserts | #1 | Low | runs green post-migration |

### 2.3 Tier 2 — repository-discovered passive consumers (NOT in the contract's 9; scope decision per file)

Found by searching `root_key`, `group_key`, `primaryLocationLineHash`, `partialFingerprints`, `UNIDENTIFIED_FINDING`, fingerprint/finding_id chains. Each reads identity fields; none is a required Phase B target, but the uid-first preference chain is only complete if they are included.

| Path (verified) | Mechanism found | Proposed Phase B disposition |
|---|---|---|
| `scanner/pr_review_integration.py:16,21` | `finding_id or "UNIDENTIFIED_FINDING"` | **include** — uid-first preference (same class as #7) |
| `scanner/changed_line_security.py:113-124` | `finding_id or id or None` | **include** — uid-first preference |
| `scanner/security_test_generator.py:109-111` | `finding_id or id or FINDING_{i+1:06d}` (positional) | **include** — uid-first, positional fallback retained for legacy inputs |
| `scanner/fix_patch_intelligence.py:688` | `_deterministic_finding_id` — already prefers existing ids, content-derived fallback (rule+file+location+message); a Phase B PRECEDENT | **include, minimal** — prepend uid preference; its own fallback kept |
| `core/attack_graph.py:196,225` | `finding_id or id or ""` | **include** — uid-first |
| `reporting/attack_path_view.py:184` | `finding_id or id or ""` | **include** — uid-first |
| `core/v11_intelligence.py:47` | consumes `finding_id` | **include** — read-only; uid rides along once set |
| `analysis/dast/correlate.py:285,390,395` | `finding_id` correlation refs | **include** — read-only |
| `core/evidence_adapter.py:100-103` | `related_finding_id = finding_id → id → fingerprint` | **include** — uid-first (evidence provenance gains stable key) |
| `accuracy/layer.py:183-186` | fid = `finding_id → group_key → rule|file|line`; DUPLICATE-of-earlier verdict | **include** — uid-first; DUPLICATE semantics unchanged (§F) |
| `core/finding_model.py` (Rev.2, F-1) | **GENERATES + STAMPS** the uuid5 `finding_id` (`_canonical_finding_id` :16-32 → `normalize_finding` :140); wired at `main.py:3870` (pre-dedup, per-finding) and `:3956` (post-payload re-run) | **include, limited scope** — NOT migrated to b3id semantics; Phase B adds only (a) a preservation test that `normalize_payload` never removes/overwrites `finding_uid`, (b) documentation of the dual-ID coexistence (§2.5). The uuid5 generator itself stays byte-unchanged |
| `core/evidence_schema.py:97,111,124,155` (Rev.2, F-2) | **STORES/PROPagates** `related_finding_id` in structured evidence records (populated by evidence_adapter) | **include** — relationship-field handling per §2.5/§3.A: uid-prepended chain via evidence_adapter; uuid5 fallback retained; no schema redefinition |
| `analysis/tickets/model.py:81-89,151,219` (Rev.2, F-9) | **GENERATES** ticket-domain `tkt_` content-addressed draft keys (`finding_key` T-7.2 tuple) | **EXCLUDE from finding migration** — ticket identity is a distinct domain (§2.5 prohibition 3); document domain separation; no code change |
| `tools/patch_finding_identity_v4.py`, `tools/patch_finding_identity_v6.py` (Rev.2, F-8) | historical ONE-TIME string-patch scripts (v4/v6 iterations patched finding-identity handling); **v6 contains hardcoded `D:\Data\Code test\R-SecOpsX_V11` paths** | **EXCLUDE — non-runtime historical artifacts. Do not execute** (v6 would target V11 paths); retained in the tree as historical evidence only |
| `analysis/ufib_brain.py:526` | reads `group_key` for UFIB disposition | **EXCLUDE from Phase B** — group-identity consumer; group semantics frozen (§B/§F) |
| `analysis/validation/parity_gate.py:6,93,166` | derives `engine/evidence/group_key`; notes engine_priority | **EXCLUDE** — parity-gate derivation unchanged; verify-only in baseline |
| `analysis/repro/bundler.py`, `repro/fix_validation.py` | internal group_key use | **EXCLUDE** — internal grouping, unchanged |
| `tools/patch_abom_ast_alias_resolution.py`, `tools/patch_abom_ast_method_resolution.py` | one-time historical string-patch scripts for `scanner/abom.py` | **EXCLUDE** — not runtime consumers |
| `tools/oracle_gradle.py:245` | `fingerprint` in evidence rows (oracle tooling) | **EXCLUDE** — different domain |
| `analysis/lock_graph/contract.py:129`, `scanner/dependency_intelligence.py` (edge fingerprints) | graph/edge fingerprints | **EXCLUDE** — same name, different identity domain (edges, not findings) |
| `analysis/asm/fingerprint.py` | asset fingerprinting | **EXCLUDE** — different domain |

**SBOM / AI-BOM identity (searched, deliberately NOT migrated):** `core/analyzer.py:799-803` pkg fingerprint `md5(name|cve)`; `analysis/sbom_inventory_engine.py:47` `_fingerprint(pkg)`; `scanner/abom.py` dedup tuple `(framework, component, file, line, asset_scope)`; `abom_v2/_v3` local `_deduplicate`. All are content-keyed and already stable; Phase B leaves them unchanged (uniform `b3id1-` prefixing is a possible later contract, not this one).

### 2.4 Net Phase B inventory

**9 Tier-1 items (8 production + 1 test) + 12 Tier-2 "include" files (10 Rev.1 + 2 added in Rev.2: `core/finding_model.py` relationship-preservation scope, `core/evidence_schema.py`) + 1 in-scope test update (`tests/test_finding_identity.py::test_t10` flips from absence-pin to presence-pin) + 1 new test file.** Tier-2 exclusions listed with reasons above; the three identity domains are specified in §2.5.

### 2.5 Identity domains — three coexisting schemes (Rev.2, resolves F-1/F-2/F-9)

**R-1.** Three distinct identity domains coexist in this codebase. They MUST NOT be merged, reinterpreted, or substituted for one another:

| Domain | Field | Generator | Algorithm / anchoring | Stamp site (verified) | Stability |
|---|---|---|---|---|---|
| **B3-ID finding identity** | `finding_uid` (`b3id1-…`) | `core/finding_identity.py` ONLY (Phase A) | `b3id/v1` + sha256[:32] over engine\|rule\|canonical_path\|code_digest\|ordinal — **line-free**, ordinal-disambiguated | `build_report_payload` post-finalize (`core/analyzer.py:1192`) | line-shift stable; rename changes it (L3); duplicate insertion-above re-binds (N-2) |
| **V11 legacy canonical finding identity** | `finding_id` (uuid5 string, e.g. `2fd1b5a2-30ec-57ce-bbea-0af449c67a55`) | `core/finding_model.py::_canonical_finding_id` (:16-32), namespace `_RSECOPSX_CANONICAL_FINDING_ID_V1 = "rsecopsx-v11:finding:"` | uuid5 over rule_id\|vuln_type\|file\|**line\|column**\|sink_category\|source\|snippet[:1000] — **line/column-ANCHORED**, prefers an existing `finding_id` if present | `normalize_finding` (:140) via `normalize_payload` — wired at `main.py:3870` (every raw finding, pre-dedup) **and** `main.py:3956` (post-payload) | NOT line-shift stable; unchanged meaning since V11; **already present on every payload finding** |
| **Ticket-domain identity** | `tkt_<sha256[:12]>` draft keys | `analysis/tickets/model.py` (`_finding_identity` = T-7.2 `finding_key` tuple; `ticket_key` :85-89) | json-canonical tuple → sha256[:12], `tkt_`-prefixed — content-addressed **draft ticket** id, not a finding id | ticket draft assembly (tickets module scope) | ticket-domain; out of finding-identity scope |

**Factual correction (F-1):** Rev.1's claim that `finding_id` is "usually None today" was **wrong**. Every payload finding carries BOTH the uuid5 `finding_id` (V11 legacy, line-anchored) AND the B3-ID `finding_uid` (line-free). Consumer chains such as triage's `finding_id → fingerprint` therefore ALREADY resolve to the uuid5 value today; Phase B prepends `finding_uid` as the preferred cross-consumer finding identity precisely because it is the only line-shift-stable one.

**Prohibitions (binding on Phase B and any later phase):**
1. **Never replace** the UUID5 `finding_id` with `finding_uid`, and never overwrite the uuid5 value with a b3id token.
2. **Never reinterpret** the UUID5 identity using B3-ID semantics (the uuid5 seed includes line/column/sink/source/snippet[:1000] — its meaning is "this code at this location", not "this vulnerable instance").
3. **Never treat ticket identifiers (`tkt_` keys) as finding identifiers** — they identify draft tickets, a different domain.
4. **Never combine the three algorithms into a single generator** — three generators, three namespaces, three domains.

**Preference policy:** `finding_uid` is the preferred cross-consumer finding identity; the uuid5 `finding_id` and ticket semantics remain fully preserved in their own domains. Every consumer chain becomes `finding_uid → finding_id → id → [legacy fallback]` — an ADDITION at the head, never a replacement.

**Relationship fields (R-2):** `related_finding_id` (defined in `core/evidence_schema.py:97,111,124,155`; populated by `core/evidence_adapter.py:100-103` via the chain `finding_id → id → fingerprint`) **currently resolves to the UUID5 domain** — because `normalize_payload` stamps uuid5 `finding_id` before evidence qualification runs. After Phase B prepends uid to the evidence_adapter chain, `related_finding_id` will carry the b3id uid for uid-bearing findings; legacy findings keep the uuid5/id/fingerprint fallbacks. Relationship semantics change ONLY by prepend-in-chain — never by redefinition. `analysis/tickets/model.py`'s ticket keys are unaffected.

---

## 3. Migration contract

### A. Finding identity — UID propagation (Rev.2 precision per R-5/F-7)

The Phase A `finding_uid` (contract-exact, unmodified) is the preferred stable finding identifier. Phase B propagation rule, uniform across every consumer:

```
preference chain: finding_uid → finding_id (uuid5, legacy) → id → [consumer-specific legacy fallback]
```

- **UID generation ownership (R-5):** `core/finding_identity.py` is the SOLE generator of `finding_uid` — assigned at exactly one pipeline site (`build_report_payload` post-finalize, `core/analyzer.py:1192`). No Phase B consumer may generate, derive, or re-wrap a uid; consumers are PROHIBITED from creating `b3id1-`-prefixed values.
- **Propagation vs generation responsibilities:** consumers PROPAGATE (read and emit) identity fields; they never compute them. A consumer finding `finding_uid` absent must fall through the chain — never fabricate.
- **Exact precedence:** `finding_uid` first (line-shift-stable), then the uuid5 `finding_id` (V11-legacy, line-anchored — retained, never removed), then `id`, then the consumer's documented legacy fallback. When `finding_uid` AND `finding_id` are both present (the universal case post-Phase A — §2.5), `finding_uid` WINS; the uuid5 value is not discarded, reinterpreted, or overwritten (§2.5 prohibitions).
- **Missing / null / empty / malformed / conflicting behavior:**
  - `finding_uid` missing, None, or empty string → fall through to `finding_id` (uuid5) — deterministic, no crash, no fabrication.
  - `finding_uid` present but malformed (fails `^b3id1-[0-9a-f]{32}$`) → treated as ABSENT (fall through); consumers must not "repair" malformed tokens — malformed values are surfaced by the B8 extension gate, not by consumer-side fixing.
  - Conflicting identifiers (uid vs uuid5 vs id with disagreeing semantics): uid wins by policy (§2.5); all conflicting values remain present on the finding (nothing deleted); conflicts are NOT an error condition because the two systems coexist by design (§2.5).
  - Non-string values coerced via `str()`; `None`/`""` treated as missing (matching existing consumer chains' semantics).
- **Legacy consumer compatibility:** every consumer keeps its ENTIRE legacy fallback chain; a consumer fed pre-Phase-A findings (no uid) behaves byte-identically to today. No output field is removed or repurposed.
- **Relationship-field handling:** `related_finding_id` (evidence_schema) resolves through the SAME prepended chain via evidence_adapter — currently UUID5-domain (§2.5), b3id-domain for uid-bearing findings after Phase B; ticket keys unaffected.
- **Fallback observability (R-5):** fallback use IS observable and testable — each consumer's G2 test asserts BOTH the uid-preferred resolution (positive) and the exact fallback value reached when uid is absent (negative), so incomplete migration is visible, not masked (R-B10).

**Normalization-flow preservation tests (R-5; PLANNED — not yet executed; new G-gate G13):**

| # | Planned test (against `main.py:3870` and `main.py:3956` flows) | Assertion |
|---|---|---|
| N1 | `finding_uid` survives the FIRST `normalize_payload` (`main.py:3870`, pre-dedup per-finding) | uid byte-identical before/after |
| N2 | `finding_uid` survives the SECOND `normalize_payload` (`main.py:3956`, post-payload) | uid byte-identical before/after |
| N3 | Existing uuid5 `finding_id` remains unchanged in meaning and is NOT overwritten by Phase B | uuid5 value byte-identical; format asserted; no b3id token in the field |
| N4 | Repeated normalization is deterministic for unchanged inputs | two `normalize_payload` passes → identical finding dicts |
| N5 | Missing uids are not independently generated by consumers | consumer fed a uid-less finding emits no `b3id1-` value anywhere in its output |
| N6 | Conflicting identifiers follow the documented policy | uid wins the chain; uuid5 retained on the finding; nothing deleted |
| N7 | Line-shift test distinguishes uuid5 anchoring from B3-ID stability | line shift → uuid5 `finding_id` CHANGES (anchored) while `finding_uid` is UNCHANGED — both asserted, documenting the coexistence rationale |

### B. Group identity — separation from finding identity

- **Group keys are NOT unified in Phase B.** Engine `group_key` shapes (sast `rule|path|line|snippet[:120]`, java-jN, secret, api_abuse, git-sha) and `root_key` remain exactly as-is (Phase A contract legacy policy; §F). Group identity answers "same underlying root cause?"; finding identity answers "which instance is this?" — Phase B must not conflate them.
- The only group-adjacent change: NONE. `analysis/ufib_brain.py`, `parity_gate.py`, repro modules are excluded (§2.3).
- A dedicated group-key unification (if ever wanted) is a SEPARATE contract with its own oracle and dedup-behavior analysis — explicitly out of this scope.

### C. SARIF migration

- ADD one key: `results[i].partialFingerprints["rsecopsxFindingUid/v1"] = <uid>`.
- `primaryLocationLineHash` formula AND values byte-identical (per-finding: `uri:line:ruleId`); results/rules ordering already canonical via Phase A S2.
- `automationDetails.id`, `properties`, decision properties: unchanged.
- Consumer compatibility: SARIF 2.1.0 treats partialFingerprints as a string map; compliant consumers ignore unknown keys. Verified consumers in-repo (report_audit B8 context, tests) updated additively.
- Test impact disclosure: `tests/test_finding_identity.py::test_t10` currently PINS uid absence in SARIF — Phase B updates that assertion (in-scope, disclosed; the Phase A report documented T10 as the non-migration pin).

### D. Rename tolerance — evaluated, NOT shipped

A deterministic rename-matching policy was evaluated and is **rejected for Phase B**:

- **Feasible sketch** (for a future contract): match a renamed file's findings via `rule_id + code_digest` equivalence + git `diff -M` rename detection; on exactly one candidate → continuity mapping `old_uid → new_uid` emitted as a separate `rename_map` artifact (uid itself never changes — renames change uids by design, L3).
- **Disqualifying conditions found:** (1) scan targets are not guaranteed to be git repositories (rename detection unavailable → silent no-op or hard dependency); (2) ambiguity: N identical copies of the same snippet in the post-rename tree make the match non-unique — any tie-break would be a false-match generator; (3) false matches: refactors that preserve snippet text but change semantics would be silently linked; (4) provenance burden: every mapped uid would need a provenance record distinguishing "same finding moved" from "coincidentally identical finding".
- **Phase B position:** renames change uids (L3 stands). A `rename_map` is only shippable under a dedicated, separately authorized contract with the testable policy above (ambiguity → no match, git-optional detection, provenance records). **No rename tolerance is promised, implemented, or implied by Phase B.**

### E. Legacy compatibility — staged transition

Stage | Rule
---|---
**B0 (now)** | All legacy fields (fingerprint, root_key, group_key, primaryLocationLineHash) live and byte-identical.
**B1 (Phase B)** | uid ADDED to consumer outputs; legacy fields untouched; every consumer keeps its full legacy fallback chain.
**B2 (later, separate authorization)** | Consumer-parity evidence collected (≥1 release cycle of dual emission; triage/webhook artifacts show uid resolution rates).
**B3 (only after parity)** | Consider deprecating positional fallbacks (`UNIDENTIFIED_FINDING_%06d`, `FINDING_%06d`) — never the legacy fingerprint/root_key/group_key formulas, which persist indefinitely unless a future contract proves otherwise.

**No legacy field is removed or redefined at any stage of Phase B.**

### F. Deduplication — frozen

`deduplicate()` (L1/L2), `group_findings()`, `root_key`, `_root_cause_key`, engine_priority, confidence ranks: **byte-unchanged**. Phase B must not alter membership, survivor selection, or occurrence assembly. Baseline comparison procedure (§4) exists precisely to prove this. Any dedup-behavior change requires its own contract.

---

## 4. Baseline plan (procedure for the separately authorized implementation phase — NOT executed now)

**Capture location:** `audit_output/b3id_phase_b_baseline/`. Run BEFORE the first Phase B edit, on the working tree as accepted (`aa4e2be` + Phase A files).

| # | Capture | Exact command / procedure | Notes |
|---|---|---|---|
| 1 | Tool versions | `python --version && python -m pytest --version` | record verbatim |
| 2 | Full totals + failure node IDs + **tracebacks** (Rev.2: `--tb=no` REMOVED per R-3/F-3) | summary: `python -m pytest -q -rf 2>&1 \| tail -60`; tracebacks: `python -m pytest -q --tb=short -rf 2>&1 > baseline_failures_short_tb.log` | two artifacts: failure-node-ID summary AND a short-traceback log sufficient to identify and compare failures; background, timeout 3000000; expect ≈5,222 passed / 3±1 failed (flake) / 74 skipped |
| 3 | **Full skip identities + reasons** | `python -m pytest -q -rs 2>&1 \| tail -120` | **closes N-6** — this capture has never existed before |
| 4 | Protected-file hashes | `python -c "import hashlib;[print(f,hashlib.sha256(open(f,'rb').read()).hexdigest()) for f in ['data/.vuln_cache.json','audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md']]"` | re-verify after implementation |
| 5 | Repeated-scan comparison | twice: `sast.scan_directory(tests/vuln-test-corpus subset)` → build payload → dump sorted `(rule_id,file,line,finding_uid)` list; diff | expect byte-identical |
| 6 | Worker-count comparison | same with `workers=1` vs `workers=4` | expect identical sequences |
| 7 | Cross-CWD comparison | same from two CWDs (`monkeypatch.chdir` harness exists in T4) | expect identical |
| 8 | Cross-engine comparison | `scan_directory` (sast) vs `rust_engine.scan_directory` on the same fixture → payload uids | rust path lacks S1 (pre-existing, disclosed); uid assignment still via S2 — record survivor differences as baseline facts, not regressions |
| 9 | SARIF output comparison | `build_sarif(payload)` pre-implementation → snapshot `partialFingerprints` per result | post-implementation: old key values identical; new key added |
| 10 | Dedup membership + survivor comparison | for each standing fixture: `deduplicate()` survivors `(rule_id,file,line)` + occurrences + representative snippets | expect byte-identical (§F) |
| 11 | Full vs grouped payload parity | `payload["findings"]` rows vs `payload["grouped"]` bucket rows: same multiset, buckets strictly ordered | expect equal |
| 12 | **Git state snapshot** (Rev.2, R-3) | record: `git rev-parse HEAD`, `git branch --show-current`, `git status --short` (staged = must be empty), `git stash list`, and the list of relevant untracked files (Phase A code files + B3-ID documents) | baseline is invalid unless captured against the exact recorded state |
| 13 | **Evidence paths + reproduction instructions** (Rev.2, R-3) | every capture writes to `audit_output/b3id_phase_b_baseline/<nn>_<name>.txt|log|json`; a `REPRODUCE.md` in that directory lists each command verbatim, the working directory, and the environment caveats | reproducibility: any auditor can re-derive every artifact from REPRODUCE.md |
| 14 | **Environment + timing caveats** (Rev.2, R-3) | record `python --version`, `pip freeze` (dependency versions), CPU/core count; state the CPU/thread-serialization rule: **no concurrent heavy jobs during any pytest run** — the `test_redos_budget` S2 envelope test is timing-sensitive (R-FR3-2 environmental class) and must never run alongside other load | prevents misclassifying load-induced flake variance as regression |

**Explicitly NOT run now** (per the planning authorization): the full regression is NOT executed for this package; the procedure above is the definition the implementation phase executes.

**N-6 clarification (Rev.2):** the future Phase B baseline (procedure #3, `pytest -q -rs`) **closes the skip-identity capture gap prospectively only**. It cannot retroactively reconstruct the Phase A-era skip identities that were never recorded — historical Phase A skip comparison remains `NOT ESTABLISHED` (Phase A acceptance criterion 9 / N-6) forever, by evidence limitation. From the Phase B baseline onward, skip identities become a comparable baseline artifact for every subsequent phase.

## 5. Test and acceptance gates (defined; implemented only under Phase B authorization)

New file `tests/test_finding_identity_phase_b.py` (plus the disclosed T10 update and `test_sarif_codeflows.py` additions):

| Gate | Positive case | Negative case | Pass criterion |
|---|---|---|---|
| G1 stable UIDs | standing corpus scan → uid multiset equal across two runs | perturbed tree → changed uid only for changed finding | multiset identical for identical input; diff confined to edits |
| G2 UID propagation | every Tier-1/2 consumer output carries uid where input has one | feed legacy finding (no uid) → consumer falls back, never crashes, never fabricates | uid present; fallback chain intact |
| G3 SARIF compatibility | uid key present + equals JSON uid; old key byte-identical | malformed uid (no `b3id1-` prefix) → B8 flags | schema-shaped; old values unchanged |
| G4 group-key consistency | group_key values identical pre/post Phase B on standing fixtures | mutated group_key string → flagged | byte-identical (§B) |
| G5 finding/group separation | finding uid ≠ group key for every finding; grouping output invariant | n/a | separation asserted; group SET + representatives unchanged |
| G6 rename ambiguity | renamed file, unique digest match → (future contract only) | two identical copies post-rename → NO match claimed | Phase B: renames change uids; no rename_map emitted at all |
| G7 duplicate findings | identical code twice → ordinals 0/1 distinct uids (Phase A pins) | insertion-above re-bind → documented behavior asserted | T6 semantics preserved |
| G8 cross-engine | sast + taint at same location → distinct stable uids in SARIF + JSON | missing engine field → "unknown" token | both artifacts agree |
| G9 missing identity evidence | finding without rule_id/vuln_type/title → `UNRULED` token uid | empty snippet → `sha256("")` digest uid | no crash; deterministic |
| G10 legacy-field compatibility | fingerprint/root_key/group_key golden values unchanged | legacy-only consumer fed new payload → resolves via fallback | formulas byte-identical |
| G11 deterministic reports | two payload builds → identical (findings, grouped, SARIF, Excel row order) | shuffled input → same output | byte-identical modulo `detected_at` |
| G12 dedup survivors | baseline procedure #10 diff = empty | n/a | membership + survivors + occurrences unchanged (§F) |

**Standardized gate attributes (Rev.2, R-4 — applies to every gate row above; per-gate values below):**

| Gate | Preconditions | Test procedure | Regression case | Expected result | Evidence artifact | Stop condition |
|---|---|---|---|---|---|---|
| G1 | baseline #5/#6 captured | run the two-scan comparison script | standing-corpus re-run after EACH wave | identical uid multiset | `baseline/05_repeat_scan.json` | any uid change on unchanged input → STOP, report, no further wave |
| G2 | Phase A payload fixture | per-consumer resolution test (new `tests/test_finding_identity_phase_b.py`) | re-run after Waves 1–2 | uid preferred; fallback intact | `baseline/g2_consumer_matrix.json` | ANY consumer fabricating or dropping a legacy field → STOP |
| G3 | SARIF snapshot (baseline #9) | build_sarif diff old-key vs new-key | `test_sarif_codeflows` + T10 suites post-Wave-1 | new key present; old key + codeFlows byte-identical | `baseline/09_sarif_snapshot.json` | old-key value change or codeFlows change → STOP |
| G4 | baseline #10 dedup capture | group_key golden diff on standing fixtures | post-Wave-2 re-run | byte-identical group_keys | `baseline/10_dedup_survivors.json` | any group_key mutation → STOP (§B violation) |
| G5 | G4 pass | uid-vs-group-key separation assert; grouping invariant | post-Wave-2 | separation holds; group SET unchanged | `baseline/g5_separation.json` | group SET or representative change → STOP (§F) |
| G6 | policy documentation only | no rename_map emission anywhere | n/a (no code) | renames change uids; no matching logic exists | package §3.D | ANY rename-matching code appearing in Phase B → out-of-scope violation, STOP |
| G7 | Phase A T6 pins | T6 semantics re-run | post-Wave-2 | ordinals 0/1; positional re-bind documented | Phase A test output | pin break → STOP (identity contract violation) |
| G8 | dual-engine fixture | sast+taint uid comparison in SARIF+JSON | post-Wave-1 | distinct stable uids; "unknown" fallback | `baseline/g8_cross_engine.json` | engine collapse or instability → STOP |
| G9 | degenerate findings fixture | UNRULED / empty-snippet uid derivation | post-Wave-2 | deterministic tokens, no crash | `baseline/g9_degenerate.json` | crash or nondeterminism → STOP |
| G10 | golden formulas (Phase A T9) | fingerprint/root_key/group_key golden diff | post- EVERY wave | formulas byte-identical | `baseline/g10_legacy_golden.json` | ANY formula change → STOP (§E violation) |
| G11 | canonical payload builds | two-build diff (findings/grouped/SARIF/Excel) | post- EACH wave | identical modulo `detected_at` | `baseline/g11_report_diff.txt` | row-order or uid divergence on identical input → STOP |
| G12 | baseline #10 | dedup survivor tuple + occurrence diff | post- EACH wave | zero diff | `baseline/10_dedup_survivors.json` | survivor/membership change → STOP (§F violation) |
| G13 (Rev.2, R-5) | `main.py:3870/3956` flows | N1–N7 normalization-flow tests (§3.A) | post-Wave-2 | uid survives both passes; uuid5 unchanged; determinism; no consumer generation; conflict policy; line-shift distinction | `baseline/g13_normalization.json` | uid loss at either normalize_payload site → STOP (Phase A regression) |

**Universal gate rules:** gates run in order after each wave; a STOP condition halts Phase B and requires a written disposition before any further wave; every gate's evidence artifact lands in `audit_output/b3id_phase_b_baseline/`.

**Acceptance gate for Phase B implementation:** G1–G12 green; full regression with zero new failures and baseline failure identities preserved (± the classified flake); skip identities match the newly captured `-rs` baseline (closing N-6); B8 clean on standing artifacts; independent review before FF; no push.

## 6. Dependencies and risks

### Dependency graph (Phase B edit order constraints)

```
core/finding_identity.py (Phase A, frozen)
   └─ payload findings carry finding_uid (Phase A, done)
        ├─ reporting/sarif_export.py (#1) ──► tools/report_audit.py (#6) ──► tests/test_sarif_codeflows.py (#9), T10 update
        ├─ reporting/webhook_export.py (#3)
        ├─ reporting/triage_spa.py (#2)                       [chain consumers, independent of each other]
        ├─ core/evidence_adapter.py ─ core/attack_graph.py ─ reporting/attack_path_view.py
        ├─ accuracy/layer.py ─ scanner/changed_line_security.py ─ scanner/change_intelligence.py (#7)
        ├─ scanner/pr_review_integration.py ─ scanner/security_test_generator.py ─ scanner/fix_patch_intelligence.py
        ├─ core/v11_intelligence.py ─ analysis/dast/correlate.py
        ├─ reporting/excel_report.py (#4) ─ reporting/pdf_report.py (#8)   [presentation]
        └─ reporting/vex_export.py (#5)                       [independent behavior change]
FROZEN (no Phase B edits): core/deduplicator.py, core/analyzer.py dedup logic, scanner/sast.py grouping,
engine group_key producers, analysis/ufib_brain.py, parity_gate, SBOM/AI-BOM identity schemes
```

### Risk register

| ID | Risk | Sev | Mitigation |
|---|---|---|---|
| R-B1 | SARIF consumer chokes on unknown partialFingerprints key | Low | SARIF 2.1.0 string-map semantics; additive; old key untouched |
| R-B2 | Excel column shift breaks column-index readers | Low-Med | repo search found no positional readers; layout-parity tests recomputed |
| R-B3 | VEX id change breaks hypothetical uuid-assuming consumers | Low | correlation was impossible before (uuid4); improvement; disclosed |
| R-B4 | T10 pin flip treated as test-weakening | Medium | disclosed in-scope change; the assertion INVERTS with the migration, both directions pinned |
| R-B5 | Tier-2 chain insertions change consumer outputs (ids appear where None/UNIDENTIFIED was) | Medium | additive-only; each consumer keeps fallbacks; per-consumer tests G2 |
| R-B6 | Group/dedup semantics accidentally touched | High (if hit) | §B/§F freeze + G4/G5/G12 comparisons against captured baseline |
| R-B7 | rust-engine path lacks S1 (pre-existing) | Low | baseline procedure #8 records it as a fact; separate fix if ever authorized |
| R-B8 | `created` field of VEX still `now()` | Low | only document ID becomes deterministic; timestamps remain metadata |

**Risk register additions (Rev.2, R-4 — full attribute format: impact / likelihood / mitigation / detection / owner-decision requirement):**

| ID | Risk | Impact | Likelihood | Mitigation | Detection | Owner decision required |
|---|---|---|---|---|---|---|
| R-B9 | **Conflicting identity fields** — every payload finding carries BOTH the uuid5 `finding_id` (line-anchored, V11-legacy) AND `finding_uid` (line-free); a consumer picking the wrong one produces line-shift-unstable ids | Medium (correlation churn across scans) | High (universal coexistence, §2.5) | §2.5 preference policy; §3.A chain `finding_uid → finding_id → id → fallback`; prohibitions 1-2 | G2 consumer matrix + G13/N6 conflict-policy test | confirm the precedence policy (uid first) before Wave 2 |
| R-B10 | **Legacy fallback masking incomplete migration** — a consumer silently falling back to uuid5/positional ids hides a missed uid-preference insertion | Medium (undetected partial migration) | Medium | G2 asserts uid-preferred resolution AND the exact fallback value per consumer | G2 negative cases; consumer-matrix evidence artifact | accept per-consumer fallback matrices as migration-completion proof |
| R-B11 | **Shared-fixture / shared-implementation defect** — all consumer tests built from one synthetic generator mask a generator bug across every test | Medium (false green) | Low | G2 uses per-consumer fixtures mirroring REAL payload findings (post-`normalize_payload` shape, uuid5+uid both present); G13 uses the real `main.py` flows | cross-check G2 fixtures against a real `data/outputs` payload | approve fixture realism criteria |
| R-B12 | **Newly discovered consumer ordering** — a Phase B consumer added later sorts by a non-stable key, reintroducing file-order nondeterminism | Medium (determinism regression) | Low | canonical-sort invariant (Phase A S2) + G11 row-order diff after EVERY wave; new consumers must reuse `sort_key`/stable sorts | G11 + baseline #5/#6 re-runs | require determinism sign-off for any post-plan consumer addition |

### Safest migration order and why

- **Wave 1 (machine surfaces, zero legacy change):** #1 SARIF key → #9 test additions → #6 B8 → T10 update → #3 webhook. Rationale: purely additive emissions; consumers gain the uid; nothing existing changes; independently revertible.
- **Wave 2 (preference-chain consumers):** triage (#2), evidence_adapter, accuracy, changed_line_security, change_intelligence (#7), pr_review, security_test_generator, fix_patch_intelligence, attack_graph, attack_path_view, v11_intelligence, dast correlate. Rationale: each is a one-line preference insertion with retained fallbacks; no cross-file ordering constraints; failures are local and testable (G2).
- **Wave 3 (presentation):** #4 Excel column, #8 PDF (optional). Human-only; layout parity re-verified.
- **Wave 4 (behavior change, last):** #5 VEX deterministic id. Only behavior-changing item; isolated; disclosed.
- Rationale for the order: risk-monotonic — every wave changes strictly more visible behavior than the previous, each is gated by the baseline comparisons, and a failure in any wave cannot contaminate earlier waves.

## 7. Deliverable confirmation

- `audit_output/B3_ID_PHASE_B_PLANNING.md` — created by this session; **did not previously exist** (conflict check performed first: `ls` returned "No such file or directory").

## 8. Final preservation verification (performed after writing this document)

| Check | Result |
|---|---|
| HEAD | `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` unchanged ✓ |
| Branch | `feature/r2-multiecosystem-graph` unchanged ✓ |
| Staged area | empty (unchanged) ✓ |
| Stash | `stash@{0} WIP on fix/dependency-quarantine-edge-join: d39b2aa` preserved ✓ |
| Protected modifications | `data/.vuln_cache.json`, `audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md` preserved (same pre-existing tracked mods) ✓ |
| Source/test files modified | NONE (grep of status shows only the 2 pre-existing Phase A code files + 2 protected files as tracked mods; new untracked = Phase A files + B3-ID documents incl. this one) ✓ |
| Existing evidence overwritten | NONE (all four prior B3-ID documents still present: plan 23,924 B, contract 20,313 B, impl report 12,925 B, review 13,347 B, acceptance — plus this new file) ✓ |
| Remote operations | NONE (no push/fetch) ✓ |
| V11 access | NONE ✓ |
| Ledgers | NOT updated (per STOP instructions) ✓ |

**STOP honored:** no Phase B implementation, no staging/commit, no ledger updates. This planning package awaits independent review and explicit owner authorization before any Phase B implementation begins.

---

## 10. Revision traceability (Rev.2 — F-1..F-9 and R-1..R-5)

**Revision hashes:** Rev.1 sha256 `143c042c1d41bf744ab65d0e4d055884e3e254b0b766ca4ae8b742f0eb95173c` (26,233 bytes). The Rev.2 sha256 and byte count are recorded in the revision completion report (a document cannot contain its own hash); Rev.2 content = Rev.1 + the R-1..R-5 edits traceable in the table below, nothing else changed. The independent-review record `audit_output/B3_ID_PHASE_B_INDEPENDENT_REVIEW.md` is preserved byte-for-byte; all Phase A evidence byte-for-byte.

| Finding | Requirement | Resolution | Revised section | Status |
|---|---|---|---|---|
| F-1 (High) | R-1 | uuid5 `finding_model` system documented; webhook "usually None" claim corrected; dual-ID coexistence + preference policy + four prohibitions | §2.5; §2.2 row 3 | RESOLVED |
| F-2 (Med) | R-2 | `core/evidence_schema.py` added to Tier-2 include; `analysis/tickets/model.py` documented as ticket-domain exclusion | §2.3 (Rev.2 rows); §2.5 | RESOLVED |
| F-3 (Med) | R-3 | Baseline #2 split: `-rf` summary + `--tb=short` traceback log; `--tb=no` removed | §4 row 2 | RESOLVED |
| F-4 (Med) | R-3 | Baseline rows 12–14 added: Git-state snapshot, evidence paths + REPRODUCE.md, environment + CPU-serialization caveat | §4 rows 12–14 | RESOLVED |
| F-5 (Low-Med) | R-4 | Gates standardized: precondition/procedure/regression/expected/evidence-artifact/stop-condition per gate (G1–G12 + new G13); codeFlows-unchanged added to G3 | §5 standardized table | RESOLVED |
| F-6 (Low-Med) | R-4 | R-B9..R-B12 added with impact/likelihood/mitigation/detection/owner-decision | §6 additions table | RESOLVED |
| F-7 (Low) | R-5 | §3.A precision: ownership, propagation-vs-generation, precedence, missing/null/empty/malformed/conflict handling, legacy compatibility, relationship fields, fallback observability | §3.A | RESOLVED |
| F-8 (Info) | R-2 | patch_finding_identity_v4/v6 recorded as non-runtime historical artifacts; v6 hardcoded-V11-path warning ("Do not execute") | §2.3 Rev.2 row | RESOLVED |
| F-9 (Info) | R-2/R-1 | tickets `tkt_` scheme documented as third domain, domain-separated, no unification | §2.5; §2.3 Rev.2 row | RESOLVED |
| — | R-1 | Preference policy stated: `finding_uid` preferred cross-consumer finding identity; uuid5 + ticket semantics preserved | §2.5 | RESOLVED |
| — | R-5 | Seven normalization-flow tests (N1–N7) planned as gate G13 — explicitly PLANNED, NOT executed | §3.A G13 block | RESOLVED (planned) |
| — | R-2 | related_finding_id domain established: UUID5 today (via evidence_adapter chain reading uuid5 `finding_id`), b3id for uid-bearing findings after Phase B prepend; semantics change only by prepend-in-chain | §2.5 Relationship fields | RESOLVED |
| — | R-3 | N-6 clarification: new baseline closes the capture gap prospectively; historical Phase A skip identities remain NOT ESTABLISHED forever | §4 N-6 note | RESOLVED |
| — | R-4 | Four-wave sequence and Wave-4 VEX isolation preserved unchanged | §6 (unchanged from Rev.1) | PRESERVED |

**OPEN items: none.** Every F-finding and R-requirement was resolvable from verified repository evidence (all cited sources were read during the planning and review sessions; no source behavior was invented; no test is claimed to have passed — G1–G13 and N1–N7 are PLANNED, executable only under Phase B implementation authorization).