# B3-ID — Phase A Implementation Contract

**Date:** 2026-11-18
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`, **HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e`** (verified at session start)
**Mode:** PLAN-ONLY, READ-ONLY. No files modified. V11 not accessed. Working-tree state preserved untouched (2 tracked mods + untracked evidence verified present).
**Supersedes:** the algorithm details of `audit_output/B3_ID_STABLE_FINDING_IDS_PLAN.md` §4 (whitespace policy, path canonicalization, sort points, Phase A file scope). Its §1–3, §5–6 findings and D1–D6 evidence stand unchanged.
**Evidence basis:** all pinned values below were produced by an in-memory oracle (`%TEMP%\b3id_oracle.py`, run under `python -I`, zero repository writes). Two spec defects were caught and fixed *by the oracle before contract*: collapse-to-space whitespace failed formatting-equivalence; separator-mismatched relativization silently pinned absolute (root-dependent) paths.

---

## UID specification (exact)

```
finding_uid = "b3id1-" + sha256( UTF8( "b3id/v1|" || engine || "|" || rule_id || "|"
                                      || canonical_path || "|" || code_digest || "|" || ordinal ) )[:32]
```

- `engine` — `str(finding.get("engine") or "unknown")`, verbatim dotted-module form (`scanner.sast`, `scanner.taint_engine`, `scanner.secret_intelligence`; verified producers `scanner/sast.py:2264`, `scanner/taint_engine.py:1882,2923`, `scanner/secret_intelligence.py:262`).
- `rule_id` — first non-empty of `rule_id → vuln_type → title`, else `"UNRULED"`.
- `canonical_path`, `code_digest`, `ordinal` — specified in §2, §3, §1.
- Field order in the token is normative; `|` is a reserved separator (fields must not contain `|` — engine/rule values today never do; the implementation asserts this).

## Ordinal algorithm (exact)

```
group_key   = (engine, rule_id, canonical_path, code_digest)
ordinal     = 0-based index of the finding within its group_key,
              groups sorted by (line, raw_snippet) before indexing
```

Line uniqueness inside a group is guaranteed by the existing dedup stack: `deduplicate()` Level 1 collapses on `vuln_type|file|line` (`core/analyzer.py:202-250`) and same-rule ⇒ same `vuln_type` ⇒ same-line duplicates cannot survive; a `(line, raw_snippet)` tie-break is nevertheless normative.

**Ordinal determinism does NOT come from the ordinal formula alone — it comes from the mandated pipeline position (§4).** Three candidate positions were analyzed:

| Position | Verdict | Reason |
|---|---|---|
| UID pre-dedup | REJECTED | duplicates mint distinct ordinals whose survivor depends on arrival order (the D2 instability) |
| UID post-dedup without pre-sort | REJECTED | the survivor's *snippet* is arrival-dependent (D2), so `code_digest` — a UID input — is arrival-dependent |
| **pre-sort → dedup → enrich → UID+ordinal** | **SPECIFIED** | demonstrated: 6 shuffled arrival orders → identical survivors, identical uid sequences, identical row order (O9) |

**Deduplication before/after UID demonstration (O9, 6 trials, `deduplicate()` from the real `core/analyzer.py`):**

```
6 shuffled trials -> survivor snippets identical: True
6 shuffled trials -> uid sequences identical:      True
6 shuffled trials -> row order identical:          True
survivor tie winner (deterministic): 'SESSION.get(target)'
pinned row order: [('SSRF', 5), ('SSRF', 10), ('SSRF', 30)]
pinned uid sequence:
  b3id1-df156624bfe53ccc369caad18615c6ec   # line 5  (dedup tie survivor)
  b3id1-1d0e95138a6bf270764745c8bcba5fcf   # line 10 (dup code, ordinal 0)
  b3id1-908f4164ef4ff385d9825cd1f853873b   # line 30
```

## Code-digest normalization specification (exact)

```
normalize_code(s):
  1. CRLF/CR  -> LF                                  (line-ending normalization)
  2. remove ALL whitespace characters          (WHITESPACE POLICY v1)
  3. no other transformation
code_digest = sha256(UTF8(normalize_code(snippet)))    # full 64-hex in the UID token
```

Rationale, fixed by oracle evidence (v1's collapse-runs-to-single-space FAILED formatting equivalence: `f( x )` ≠ `f(x)` — pinned `2d533cb3…` vs `6c08e214…`; remove-all-whitespace passes):

- **Case preserved** (security literals are case-sensitive).
- **Quoted strings, URLs, paths, command arguments, SQL fragments preserved verbatim** — the D6 defect (`deduplicator.normalize` replaces quoted spans with `STR`, `core/deduplicator.py:10`) is explicitly not repeated.
- No comment stripping, no NFKC, no escape interpretation in v1 (disclosed §8).

**Oracle pins (16-hex prefixes; equality relations are the assertions, full values pinned in the implementation test file):**

| ID | Case | Input(s) | Result |
|---|---|---|---|
| P1 | formatting equivalence | `requests.get(url, timeout=5, verify=True)`; extra-ws; CRLF; tab variants | all → norm `requests.get(url,timeout=5,verify=True)`, digest `7dee58fcfcc59b70` — **EQUAL** |
| P1x | argument-list change | reflow variant missing `verify=True` | digest `1cd290fdb78a0fbf` — **DIFFERS** (correct: token change, not whitespace) |
| P2 | pure reflow | `foo(a,\n        b)` vs `foo(a, b)` | both `2dfe2081f7b10a12` — **SAME** |
| N1 | SQL literal change | `DELETE FROM users` vs `DELETE FROM orders` | `42b6ac58f52213e0` vs `2bc7530c60989e85` — **DIFFER** |
| N2 | URL change | `http://10.0.0.1/admin` vs `http://10.0.0.2/admin` | `512eefc9a84b6faf` vs `78cced2f0770aed6` — **DIFFER** |
| N3 | case change | `"Admin"` vs `"admin"` | `0891836940cbb3fa` vs `d97fd315a0891136` — **DIFFER** |
| N4 | quoted content preserved | `password="root"` vs `password="toor"` | `ffeef55b1b185824` vs `2960fdef18116380` — **DIFFER** (legacy `normalize()`: both → STR) |
| N5 | whitespace-only edit | `exec("rm -rf /tmp/x")` vs `exec( "rm -rf /tmp/x" )` | both `dee9f6e5c1ae690a` — **SAME** |
| N6 | pathological conflation (DISCLOSED) | `x = y - -1` vs `x = y --1` | both `7ff6492fc36aeb91` — **CONFLATED BY DESIGN** (whitespace carries no identity; accepted §8) |

One-line-shift behavior: the snippet text itself is invariant under a shift, so `code_digest` is unchanged — covered with UID-level pins in §1 (O8) and §7 (T5).

## Canonical-path specification (exact)

```
canonical_path(file_str, target_root):
  1. replace all "\" with "/"          (Windows/POSIX separators unified FIRST)
  2. lexically normalize (os.path.normpath on both, "."/".." resolved, trailing "/" stripped)
  3. casefold both sides               (case-insensitive identity; display path keeps original case)
  4. relativize: strip root prefix + "/" when the path is under target_root
  5. outside-root paths: keep the lexical absolute POSIX form        (no escape, no collision
     with in-root relative paths: they retain a separator-free-ambiguous "drive:"/"abs" shape —
     collision impossibility is asserted by a test)
  6. symlinks NOT resolved — lexical only
```

**Oracle pins (O11):**

| Input | canonical_path |
|---|---|
| `D:\...\target_app\src\a.py` (root `D:\...\target_app`) | `src/a.py` |
| same, root given as `d:/data/code test/target_app/` (win-slash) | `src/a.py` |
| `./src/a.py` | `src/a.py` |
| `D:\...\SRC\A.PY` (case variants) | `src/a.py` |
| `C:/other/repo/src/a.py` (outside root) | `c:/other/repo/src/a.py` |

Verified properties (O10): uid identical across CWD change **and** across a mount-point copy (`E:\mirror\target_app` → same uid `b3id1-a9930bf9cafaa9afd7304754697a4bb5`) — the property `root_key`'s `abspath` lacks (W1/D3).

- **CWD independence:** achieved by relativization against `target_root`, never `os.path.abspath`.
- **Case sensitivity:** casefolded for identity (Windows-`normcase`-equivalent, platform-stable). POSIX case-distinct filenames collapse at the UID layer — disclosed §8.
- **Files outside the repository:** absolute lexical fallback (git-history secret rows with out-of-tree display paths land here).
- **Renames:** new canonical path ⇒ new UID. **No rename tolerance is claimed in B3-ID v1** — mandated non-goal.
- **Symlinks:** lexical only; a file reached via a symlinked path yields a different canonical path than via its real path — disclosed §8.

## Canonical-sorting specification

**Inventory of every collection whose order is nondeterministic today:**

| # | Collection | Nondeterminism source | Deterministic after |
|---|---|---|---|
| 1 | `all_findings` in `scan_directory` | `as_completed` gather (`scanner/sast.py:2905-2910`; walk itself is sorted, `core/file_index.py:602`, absolute resolved paths `:471`) | sort point **S1** |
| 2 | `group_findings` output order, representative ties, "first meaningful value" metadata, `affected_files` order (`core/deduplicator.py:155-244`) | inherits #1 (group SET is arrival-invariant) | S1 |
| 3 | `deduplicate()` L1 survivor ties / L2 representative ties (`core/analyzer.py:200-290`) | inherits #1 via #2 | sort point **S2** |
| 4 | `payload["findings"]` order | inherits #3 | S2 output |
| 5 | `group_by_severity` within-bucket order (`core/analyzer.py:784-790` — **stable** sort keyed severity/confidence only; `payload["grouped"]` for Excel) | inherits #4 | #4 |
| 6 | SARIF `results` and `rules` order (`reporting/sarif_export.py:135-159,195-225`) | inherits #4 | #4 |
| 7 | accuracy-layer `by_key` insertion + "duplicate of an **earlier** finding" verdict (`accuracy/layer.py:175-186`) | inherits #4 | #4 |
| 8 | Excel `#` positions (`reporting/excel_report.py:841`) | inherits #5 | #5 |
| 9 | `change_intelligence` rows | already self-sorts (`scanner/change_intelligence.py:411`) | n/a |

**Sort points (normative):**
- **S1** — inside `scan_directory`, after the worker pool and all engine post-passes (J5, servlets, model artifacts), immediately before `grouped = group_findings(all_findings)` (`scanner/sast.py:3028`). Uses the `target` parameter already in scope.
- **S2** — inside `build_report_payload` immediately after `adapt_findings`, before `deduplicate` (`core/analyzer.py:1143-1144`). Uses the `target_path` parameter already in scope.
- UID+ordinal assignment runs **after** enrichment (which stamps the final snippet) in `build_report_payload`; the payload list is then already in canonical survivor order and is re-sorted with the same key as a final invariant assertion (cheap, idempotent).

**Sort key (total order, applied at S1, S2, and post-UID):**

```
sort_key(f) = ( canonical_path(f.file, target_root),
                rule_id_fallback(f),        # rule_id → vuln_type → title → "UNRULED"
                int(f.line or 0),
                engine(f),                  # engine → "unknown"
                code_digest(f.snippet),
                raw_snippet(f) )            # final textual tie-break
```

**Invariants verified by argument + pinned demonstration:**
- **Dedup winners:** the SET of survivors is order-invariant under L1/L2 rules (all conflict rules are order-symmetric: SSRF/http wins regardless of side `analyzer.py:219-236`; taint upgrade replaces only if incoming taints `:227-236`). Sorting changes ONLY the previously-nondeterministic tie winners, making them deterministic — e.g. O9's `SESSION.get(target)`. Disclosed as intentional.
- **Severity ranking:** `group_by_severity` keys untouched; buckets identical; within-bucket order becomes deterministic (inherited).
- **Root-cause grouping:** group set and counts order-invariant (fold over a set of keys); representative selection becomes deterministic.
- **Finding counts:** no count depends on order anywhere in the dedup stack.
- **Report semantics:** all count/summary/aggregation paths are order-insensitive (the existing fuzz contract already declares row order out-of-contract, `analysis/validation/fuzz_targets.py:31`); row ORDER of reports changes intentionally — disclosed §8.

## Legacy compatibility policy

| Legacy item | Phase A behavior |
|---|---|
| `f["fingerprint"]` (`md5(vuln_type|file|line)`, `analyzer.py:674`) | **Unchanged formula, unchanged value.** Remains location-anchored; disclosed as legacy. UID is additive. |
| `root_key()` (`core/deduplicator.py:14-55`) | **Unchanged.** Grouping-layer semantics preserved; its CWD/line anchoring (W1/W2) persists in *grouping* and is disclosed — UID fixes identity, not grouping. |
| engine `group_key`s (sast `snippet[:120]`, git-sha, java, etc.) | **Unchanged.** |
| SARIF `partialFingerprints` | **Unchanged in Phase A** (uid not yet emitted in SARIF — Phase B). |
| `primaryLocationLineHash` (`sarif_export.py:203-205`) | Formula and values byte-identical; only result ORDER changes (inherits canonical sort) — disclosed. |
| Findings without rule IDs | UID falls back `vuln_type → title → "UNRULED"`; legacy fields untouched. |
| Engine-specific findings (no `engine` field) | `"unknown"` in the UID token; nothing else altered. |
| Historical reports | Never rewritten, never re-UIDed; no cross-version correlation promised. Set-identity regression metric (f62c7e25 class) unaffected — verified by T12. |

**B3-ID is strictly additive in Phase A:** no legacy field is removed, redefined, or relocated.

## Exact Phase A implementation scope

| # | File | Current responsibility | Proposed change | Why required | Consumer impact | Tests |
|---|---|---|---|---|---|---|
| 1 | `core/finding_identity.py` **(NEW)** | — | `normalize_code`, `code_digest`, `canonical_path`, `id_fields`, `assign_uids`, `sort_key` exactly as specified above | single normative implementation of the UID spec; unit-testable in isolation | none (new module) | T13, T14, unit pins |
| 2 | `core/analyzer.py` (M) | payload assembly: adapt → dedup → enrich → scoring (`:1141-1144+`) | S2 sort before `deduplicate`; UID+ordinal assignment after enrichment; final invariant re-sort. `fingerprint`/`detected_at` untouched | UID must be computed post-enrich (final snippet) and post-dedup (§1 position analysis); S2 makes dedup ties deterministic | JSON findings gain `finding_uid`; row order becomes canonical (disclosed) | T1–T12 |
| 3 | `scanner/sast.py` (M) | scan pipeline, worker pool, `group_findings` at `:3028` | S1 canonical sort of `all_findings` before `group_findings` | makes cross-engine representative selection, metadata tie-breaks and `affected_files` order deterministic at the earliest dedup stage | grouped output order deterministic; report row order changes (disclosed) | T2, T3, T11 |
| 4 | `tests/test_finding_identity.py` **(NEW)** | — | T1–T14 per §7, including the pinned oracle values from this contract | acceptance evidence | none | — |

**Why the remaining files from the 12-file B3-ID program are necessary — and deferred:** the original list (plan §9) is a three-phase program. Phase A's UID + ordering core requires exactly files 1–4; every other file consumes the UID and is deferred as a coherent Phase B batch, each still necessary for the full program:

| Deferred file | Phase B change | Why it can be deferred |
|---|---|---|
| `reporting/sarif_export.py` | additive `partialFingerprints["rsecopsxFindingUid/v1"]` | SARIF identity fields are byte-stable already; additive key has no dependency on Phase A internals |
| `reporting/triage_spa.py` | UID-first identity chain (`:85`, `:253`) | legacy chain keeps working unchanged |
| `reporting/webhook_export.py` | add `finding_uid` to field tuple (`:48`) | additive projection field |
| `reporting/excel_report.py` | `Stable ID` column (`:809-845`) | presentation-only |
| `reporting/vex_export.py` | deterministic `uuid5` document id (`:110`) | independent of UID plumbing |
| `tools/report_audit.py` | extend B8 with UID format check (`:206-236`) | audit tooling, not runtime |
| `scanner/change_intelligence.py` | replace index fallback (`:297-303`) with UID lookup | consumer-side only |
| `reporting/pdf_report.py` | identity column | presentation-only |
| `tests/test_sarif_codeflows.py` additions | UID-key assertions | depends on Phase B SARIF key |

## Acceptance test plan

| ID | Requirement | Test | Assertion |
|---|---|---|---|
| T1 | Repeat-scan stability | scan one synthetic tree twice in-process | identical `finding_uid` multiset |
| T2 | Worker-count independence | scan with `workers=1` vs `workers=4` | identical uid **sequence** and identical report row order |
| T3 | Thread-order independence | shuffled pre-dedup arrival orders ×6 (oracle O9 pattern, real `deduplicate`) | identical survivors, uids, row order |
| T4 | CWD + root-mount independence | run pipeline under two CWDs; same tree at two roots | identical uids (O10 pins) |
| T5 | Line-shift stability | blank lines inserted above vulnerable line | uid unchanged; `line` changed; pinned `TOK_UID0 = b3id1-09bde52221c281601387248b7b1d325e` |
| T6 | Duplicate-instance separation | identical code at 2 lines; two distinct snippets | distinct uids, ordinals 0/1; distinct digests (O6/O7 pins) |
| T7 | Rule identity preservation | same snippet under two rule_ids | distinct uids; rule change ⇒ uid change (explainable) |
| T8 | Cross-engine identity | `scanner.sast` + `scanner.taint_engine` finding at same location | distinct stable uids; representative deterministic under permutation |
| T9 | Legacy compatibility | golden assertions on `fingerprint`, `root_key`, `group_key` formulas | byte-identical to pre-change values on a fixed fixture |
| T10 | SARIF compatibility | build SARIF before/after | `primaryLocationLineHash` per-finding values identical; results order = canonical (disclosed) |
| T11 | Deterministic report ordering | full payload build, two runs | `payload["findings"]` and severity buckets row-identical |
| T12 | Historical compatibility | standing regression + set-identity metric | zero new failures; identity unchanged; no prior artifact mutated |
| T13 | Digest oracles | P1, P1x, P2, N1–N6 with pinned values | equality/inequality exactly as the §2 table |
| T14 | Path oracles | O11 table cases + outside-root non-collision assertion | canonical paths exactly as §3 table |

## Risks and limitations (disclosed)

| # | Limitation | Disposition |
|---|---|---|
| L1 | Whitespace-free equivalence conflates pathological forms (`x - -1` ≡ `x --1`, N6 pin) | accepted; whitespace carries no identity in v1; pinned oracle prevents silent policy drift |
| L2 | Casefold collapses POSIX case-distinct filenames at the UID layer | accepted (Windows-first codebase; `root_key` already `normcase`); display paths keep case |
| L3 | Renames change UIDs | mandated non-goal — no rename tolerance claimed |
| L4 | Symlinked vs real path of the same file yield different UIDs | lexical-only normalization; disclosed |
| L5 | Engine-side snippet-extraction changes (incl. AST re-anchoring `ast_validators.py:315-329`) change digests ⇒ UIDs | by design: source identity changed; re-anchoring happens pre-UID so results stay deterministic |
| L6 | Trailing-comma/token reflow changes digest | correct behavior (token change); P1x pin |
| L7 | Report row order changes everywhere (SARIF results/rules, Excel, PDF, JSON) | intentional, disclosed; set-identity metric unaffected |
| L8 | `detected_at` timestamps still make payloads non-byte-stable | unchanged v1 (not an identity field; out of B3-ID scope) |
| L9 | UID token requires `|`-free field values | asserted at assignment; no current engine value contains `|` in engine/rule fields |

---

## Verdict

**READY FOR IMPLEMENTATION AUTHORIZATION**

Scope: exactly files 1–4 above, behavior exactly as specified (UID token, ordinal algorithm, digest normalization, path canonicalization, S1/S2 sort points, legacy-additive policy). All nine previously identified instability classes are addressed with pinned, reproducible evidence; both oracle-caught spec defects (whitespace policy, root-relative canonicalization) are fixed *in this contract* before implementation. Conditions: Phase A ships additive-only (§Legacy policy), the row-order change and L1–L9 are disclosed in the implementation report, standard gates apply (core 121/121, broader targeted, full regression with zero new failures and unchanged set-identity, independent review before FF, no push). Phase B (9 deferred files) requires separate authorization.

No implementation is authorized by this prompt; nothing has been implemented.