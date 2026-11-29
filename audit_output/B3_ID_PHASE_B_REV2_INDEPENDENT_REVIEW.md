# B3-ID Phase B Planning Rev.2 — Independent Re-Review Record

**Date:** 2026-11-19
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified)
**Mode:** Read-only documentation review. One new file (this record). Planning document and all evidence untouched. V11 not accessed. No Git state change.

---

## 1. Revision hash and size verification

| Artifact | Reported | Actual | Verdict |
|---|---|---|---|
| Rev.2 planning doc | sha256 `68326727d513e0eafbbf66222974d1a4d6f791b208b6e44ea6a4544882f6c777`, 46,770 B | **identical** (recomputed this session) | MATCH |
| Rev.1 (pre-revision) | `143c042c1d41bf744ab65d0e4d055884e3e254b0b766ca4ae8b742f0eb95173c`, 26,233 B | recorded in Rev.2 §10 traceability; not independently recomputable (superseded in place) | TRACEABLE via §10 revision record + section-level diffs |
| Phase A evidence | acceptance 13,581 / contract 20,313 / impl report 12,925 / review 13,347 B | **byte-identical** | PRESERVED |
| Phase B Rev.1 review | 19,514 B | **byte-identical** | PRESERVED |

**Surgical-revision check:** Rev.2 = Rev.1 content with exactly the R-1..R-5 additions/amendments (Rev.1's sections 1–3, 5–8 survive with targeted edits; §2.5, §3.A-expansion, §4 rows 12–14, §5 standardized table + G13, §6 additions, §10 are new). No unrelated content replaced. ✓

## 2. Repository preservation status

HEAD `aa4e2be` unchanged ✓ · branch `feature/r2-multiecosystem-graph` ✓ · staged empty ✓ · stash@{0} intact ✓ · tracked mods = the 4 pre-existing ✓ · ignored groups untouched ✓ · V11 not accessed ✓ · ledgers not updated ✓ · deliverable conflict check: `B3_ID_PHASE_B_REV2_INDEPENDENT_REVIEW.md` did not exist ✓.

## 3. F-1..F-9 assessment (verification matrix)

| Finding | Revised section (Rev.2) | Supporting evidence in Rev.2 | Status |
|---|---|---|---|
| F-1 (High) uuid5 system omitted; "usually None" wrong | §2.5 (three-domain table, stamp sites `main.py:3870`/`:3956`, namespace, line-anchoring); §2.2 row 3 corrected | Table lists uuid5 namespace `rsecopsx-v11:finding:`, uuid5 algorithm, anchoring fields, both stamp sites — matches verified source (`finding_model.py:16-32,140`; `main.py:50,3870,3956`); webhook row corrected with the factual statement | **RESOLVED** |
| F-2 (Med) evidence_schema + tickets missed | §2.3 Rev.2 rows; §2.5 relationship-fields paragraph | `evidence_schema.py:97` include; tickets `tkt_` domain-excluded with prohibition 3 | **RESOLVED** |
| F-3 (Med) `--tb=no` drops tracebacks | §4 row 2 | `--tb=no` removed; two artifacts: `-rf` summary + `--tb=short` log | **RESOLVED** |
| F-4 (Med) baseline gaps | §4 rows 12–14 | Git-state snapshot; evidence paths + REPRODUCE.md; environment + CPU-serialization caveat | **RESOLVED** |
| F-5 (Low-Med) gate standardization | §5 standardized table | precondition/procedure/regression/expected/evidence/stop-condition per gate (G1–G13); codeFlows-unchanged in G3 | **RESOLVED** |
| F-6 (Low-Med) missing risks | §6 additions | R-B9..R-B12 with impact/likelihood/mitigation/detection/owner-decision | **RESOLVED** |
| F-7 (Low) §A precision | §3.A | ownership, propagation-vs-generation, precedence, missing/null/empty/malformed/conflict, legacy compatibility, relationship fields, fallback observability — all five mandated bullets present | **RESOLVED** |
| F-8 (Info) patch tools | §2.3 Rev.2 row | v4/v6 historical, non-runtime, **v6 hardcoded-V11-path "Do not execute" warning** | **RESOLVED** (note: a `v5` variant also exists — see §9 N-3) |
| F-9 (Info) tickets scheme | §2.5; §2.3 | third domain documented; prohibition 3; domain separation | **RESOLVED** |

## 4. R-1..R-5 assessment

| Req | Section | Acceptance criterion check | Status |
|---|---|---|---|
| R-1 | §2.5 | Three domains with distinct semantics/ownership/lifecycle; four prohibitions verbatim; preference policy; factual correction applied | **RESOLVED** |
| R-2 | §2.3, §2.5 | New files classified generate/store/propagate/reference/consume; `related_finding_id` domain established (UUID5 today — §2.5); historical tools non-runtime; Tier-1/Tier-2 + exclusions retained | **RESOLVED** (see §5/C below for two additive items) |
| R-3 | §4 | Tracebacks retained; git-state/repro/environment rows; N-6 prospective-only clarification; baseline NOT executed | **RESOLVED** |
| R-4 | §5, §6 | Standardized gate attributes incl. stop conditions + evidence artifacts; R-B9..B12 full-attribute format; four-wave sequence + Wave-4 isolation preserved | **RESOLVED** |
| R-5 | §3.A | All seven specified behaviors documented; N1–N7 planned tests mapped to `main.py:3870/3956`; uid-generation ownership explicit; consumers prohibited from generating | **RESOLVED** |

## 5. Relationship-field safety assessment (Review C)

- **Schema safety — verified, not assumed:** `validate_uuid` (`evidence_schema.py:186-191`) is called ONLY on `self.evidence_id` (:131) — the evidence record's own id, which defaults to a random `uuid4()` (:117). `related_finding_id` is a plain `str | None` with **no format validation** → the b3id prepend cannot break schema validation.
- **The field is already polymorphic:** `analysis/repro/bundler.py:531` populates `related_finding_id` from `group_key` — mixed-domain values exist TODAY (uuid5 via evidence_adapter; group_key via repro). No consumer in the repo parses the field as UUID (only value-equality assertions).
- **Precision of the transition statement:** §2.5/§3.A specify prepend-in-chain with uuid5/id/fingerprint fallbacks retained; mixed-version payloads are covered by the per-finding fallback (uid-absent → uuid5); missing/conflicting references fall through deterministically.
- **Historical evidence compatibility:** previously valid relationships do not become unresolved — but **live tests pin the current linkage** and will require disclosed updates: `tests/test_v11_finding_identity_evidence_linkage_v6.py:19`, `tests/test_v11_evidence_normalization_integration_v1.py:30`, `tests/test_v11_llm01_end_to_end_persistence_audit_v3.py:121`, `tests/test_v11_real_llm_finding_traceability.py:38-50` all assert/print `related_finding_id == finding_id`. **This test-impact set was NOT enumerated in Rev.2** → new finding N-1 (§9).
- **UUID-format assumption:** none found on `related_finding_id` or `finding_id` in live code. (`patch_finding_identity_v5`'s historical self-test asserted `len(finding_id) == 36` — a one-time patch self-test, not a runtime constraint.)

## 6. UID conflict-policy assessment (Review D)

Missing / null / empty / malformed / conflicting / legacy-only: all specified (§3.A) — malformed treated as absent (never repaired consumer-side; surfaced by B8); conflicts retain ALL values with uid winning by stated policy; conflicts are design-coexistence, not errors. **Gap:** duplicate-UID policy (two findings carrying the same uid) is not stated → new finding N-2 (§9). Consumers prohibited from generating uids: explicit (§3.A + N5). Conflicts observable: G2 positive/negative per consumer + N6.

## 7. Normalization test assessment (Review E)

N1–N7 cover both `normalize_payload` sites, uuid5 preservation, determinism, line-shift distinction, conflicts, missing-uid, and consumer non-generation. The tests correctly do NOT assume `normalize_payload` generates uids — §3.A assigns generation solely to `core/finding_identity.py` at `analyzer.py:1192`, and N5 asserts consumers emit no `b3id1-` value when fed uid-less findings. Source facts re-verified: `normalize_finding` copies the dict and sets `finding_id`/classification only — it does not touch `finding_uid` (mechanism consistent with N1/N2 expectations). **PASS** (tests remain PLANNED — correctly not represented as executed).

## 8. Gate and baseline assessment (Review F)

Baseline now 14 procedures: tracebacks retained (two artifacts), Git-state capture, evidence paths + REPRODUCE.md, environment + CPU-serialization rule; N-6 framing correct (prospective only, historical skips unrecoverable). G1–G13 standardized — every gate has preconditions, positive/negative/regression cases, expected result, evidence artifact, stop condition; universal wave-ordering + STOP rules stated. All tests labeled PLANNED. **PASS.**

## 9. Remaining findings (all additive; none re-opens F-1..F-9 or the A–F contract)

| ID | Sev | Finding | Required action |
|---|---|---|---|
| N-1 | Low-Med | Linkage-test impact set not enumerated: the four `related_finding_id == finding_id` pinning tests (paths above) require disclosed updates when evidence_adapter gains the uid prepend | **R-6 (binding):** the Phase B implementation contract's test-impact inventory MUST list these four test files (plus T10 and `test_sarif_codeflows.py`) with their disclosed assertion changes |
| N-2 | Low | Duplicate-UID policy unstated (same uid on two findings — impossible by ordinal construction unless collision/assignment defect) | **R-7 (binding):** §3.A gains one sentence: a duplicated uid within one payload is an assignment DEFECT → fails G13/B8, never silently tolerated |
| N-3 | Info | `tools/patch_finding_identity_v5.py` exists (between v4 and v6; same historical class, installed the `related_finding_id=finding.get("finding_id")` linkage) — add to the historical-artifact list | record in the contract's historical-artifact note |
| N-4 | Info | `evidence_id` (evidence-record identity) is a separate random-uuid4 domain with its own UUID validation — document domain separation alongside §2.5 when Phase B touches evidence_adapter | one clarifying line in the implementation contract |

## 10. Final verdict

# **APPROVED FOR OWNER AUTHORIZATION**

All F-1..F-9 findings and R-1..R-5 requirements are RESOLVED in Rev.2 — verified against the delivered document and the actual sources, not against intentions. The identity coexistence model is now accurate, the relationship-field transition is schema-safe and precisely specified, the propagation contract is precise, the baseline is complete and reproducible, and the gates carry stop conditions and evidence artifacts.

**Two binding conditions attach to the owner authorization itself** (they do not require another planning-revision cycle; they must appear in the Phase B implementation contract and be enforced by its gates):
1. **R-6:** enumerate the linkage-test impact set (N-1) in the contract's disclosed test-impact inventory.
2. **R-7:** add the duplicate-UID defect policy (N-2) to §3.A of the contract.

Phase B implementation remains unauthorized. It requires: owner approval of this re-reviewed package, a separate implementation contract (carrying R-6/R-7), a fresh baseline captured per the revised 14-procedure plan, explicit coding authorization, and the standard gates + independent review before any FF. **STOP honored** — no source/test changes, no baseline execution, no staging or commit.