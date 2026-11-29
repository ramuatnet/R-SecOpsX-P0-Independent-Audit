# B3-ID: Stable Finding Identifiers — Plan-Only Assessment

**Date:** 2026-11-18
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT`
**Branch:** `feature/r2-multiecosystem-graph` — **HEAD `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e`** (verified at session start)
**Mode:** PLAN-ONLY, READ-ONLY. No implementation, staging, commit, or Git history change. V11 not accessed.
**Deliverable:** this file (new, untracked, in `audit_output/` — the established read-only plan-deliverable pattern; D/V ledgers deliberately not updated).

---

## 1. Current architecture and relevant source files

### 1.1 The identity pipeline (SAST path)

```
scanner.sast.scan_directory(target, workers=N)          main.py:3495 (default workers=2, main.py:3164)
  └─ ThreadPoolExecutor + as_completed                   scanner/sast.py:2905-2910   ← arrival-order gather
  └─ engine post-passes (J5, servlets, model artifacts)  scanner/sast.py:2913-3027
  └─ grouped = group_findings(all_findings)              scanner/sast.py:3028
core.analyzer.build_report_payload(findings, sbom, …)    core/analyzer.py:1141
  ├─ findings = adapt_findings(findings)                 core/analyzer.py:1143 (core/rule_contract_adapter.py:261)
  ├─ deduped  = deduplicate(findings)                    core/analyzer.py:1144 (Level1 keep-first :200-250, Level2 root-cause :251-290)
  ├─ enrich_finding(f) per finding                       sets f["fingerprint"] (analyzer.py:674) and f["detected_at"]=now (analyzer.py:675)
  └─ payload["findings"] / ["grouped"]                   consumed by every report writer, in payload order
```

**Central architectural fact:** the pipeline never assigns a durable finding ID to payload findings. Every consumer fends for itself:

| Consumer | Identity resolution | Site |
|---|---|---|
| Triage SPA | `finding_id → fingerprint → JS fallback rule_id:file:line` | reporting/triage_spa.py:85, :253 |
| Webhook export | `finding_id` field (usually absent from pipeline findings) | reporting/webhook_export.py:48 |
| Accuracy layer | `finding_id → group_key → rule_id\|file\|line`; "DUPLICATE of an **earlier** finding" | accuracy/layer.py:183-186, :175-181 |
| Change intelligence | `id → finding_id → rule_id → key`, else `UNIDENTIFIED_FINDING_%06d % (index+1)` | scanner/change_intelligence.py:297-303, :402 |
| Changed-line security | `finding_id → id → ""` (None) | scanner/changed_line_security.py:113-124 |
| Attack graph | `finding_id → id → ""` | core/attack_graph.py:196-199, :225-228 |
| V11 intelligence | consumes `f.get("finding_id")` — may be None | core/v11_intelligence.py:47 |
| Evidence adapter | `evidence_id` only, never generated | core/evidence_adapter.py:279-283 |

The only formalized identity contract is **B8** (`tools/report_audit.py:206-236`): every SAST finding must carry non-empty `rule_id`, a file, and a positive line — presence only, not stability.

### 1.2 Relevant source files (complete census)

| File | Role |
|---|---|
| `core/deduplicator.py` (250 L) | `root_key()` cross-engine grouping key; `group_findings()` insertion-order grouping |
| `core/analyzer.py` (2058 L) | `_path_fp()` :77-81; `deduplicate()` :200-290; `_root_cause_key()` :~293-325; `f["fingerprint"]` :674; SBOM pkg fingerprint :799; payload assembly :1141+ |
| `scanner/sast.py` | worker pool :2905; local `group_findings` fallback :56-67; `group_key` with `snippet[:120]` :2268 |
| `reporting/sarif_export.py` (262 L) | `partialFingerprints.primaryLocationLineHash` :203-205; rules first-encounter order :135-159 |
| `reporting/vex_export.py` | random `uuid.uuid4()` document id + `datetime.now()` created :110 |
| `reporting/triage_spa.py` | identity chain :85 (Python), :253 (JS mirror) |
| `reporting/excel_report.py` | Findings sheet, positional `#`, no ID column :809-845 |
| `reporting/webhook_export.py` | field projection incl. `finding_id` :48 |
| `scanner/change_intelligence.py` | index-derived finding IDs :297-303, :402 |
| `scanner/ast_validators.py` | post-hoc mutation of `line` **and** `group_key` :315-329 |
| `scanner/git_history_secrets.py` | `group_key = rule_id|rel|commit_sha` :199 |
| `scanner/abom.py` | AI-BOM local dedup on `(framework, component, file, line, asset_scope)` :524-545 |
| `analysis/validation/fuzz_targets.py` | existing order-insensitivity contract :31 |
| `tools/report_audit.py` | B8 SAST identity check :206-236 |

---

## 2. Existing identifier-generation flow

Four coexisting, mutually inconsistent schemes:

| # | Scheme | Formula | Site | Line-anchored? |
|---|---|---|---|---|
| S1 | `fingerprint` (per finding) | `md5(vuln_type + "|" + file + "|" + line)` — **raw** file string | core/analyzer.py:674-676 (also `_path_fp` :77-81) | YES |
| S2 | `root_key` (grouping) | `md5(normalize(vuln_type) + "|" + normalize(normcase(abspath(file))) + "|" + line)` | core/deduplicator.py:34-55 | YES |
| S3 | SARIF `primaryLocationLineHash` | `f"{uri}:{line}:{rule_id}"` — **plain concat, not a hash**; rule-keyed, not vuln_type-keyed | reporting/sarif_export.py:203-205 | YES |
| S4 | engine `group_key` | per-engine shapes (see §6) — sast carries `snippet[:120]`, git-secrets carries commit sha, Java carries sink | scanner/sast.py:2268 et al. | MIXED |
| S5 | SBOM pkg fingerprint | `md5(name + "|" + cve)` | core/analyzer.py:799-801 | no (content) |
| S6 | AI-BOM dedup key | `(framework, component, file, line, asset_scope)` tuple | scanner/abom.py:527 | YES |

Flow: worker findings → `deduplicate()` L1 exact dedup keyed on S1 → L2 root-cause grouping keyed on `group_key`/LLM/sink fallback → `enrich_finding` stamps S1 `fingerprint` + `detected_at` → reports render in payload order (no sort anywhere in main.py on `payload["findings"]`).

---

## 3. Demonstrated weaknesses with exact source evidence

All W-items below were **live-reproduced in-memory** (D1–D6, zero repo writes; script retained at `%TEMP%\b3id_demo.py`, run under `python -I`):

**W1 — Grouping identity is CWD-dependent.** `root_key` canonicalizes with `os.path.abspath` (core/deduplicator.py:39-41), so the same relative file scanned from a different working directory yields a different key.
- D3: `root_key({"vuln_type":"sql_injection","file":"a/b.py","line":3})` → `da2ebe2cf4012007…` from repo CWD vs `01475c15461e35cc…` from home CWD. **Same file, different identity.**

**W2 — Identity is line-number-only in effect.** Any shift of the vulnerable line (inserted blank line, added import above) creates a new identity and orphans the old one.
- D4: line 3 → `01475c15461e35cc…`, line 4 → `752b5b445426577a…`. Directly violates the stated design principle "avoid line-number-only identity."

**W3 — Report row order is arrival-order dependent.** Worker results are gathered via `as_completed` (scanner/sast.py:2905-2910) into `all_findings`; `group_findings` emits groups in first-encounter order (core/deduplicator.py:155-157, 240-244); `affected_files` order follows arrival (:236-238); "first meaningful semantic value" metadata is a tie-break on arrival (:216-219). No sort intervenes before reports.
- D1: `group_findings([A,B])` vs `group_findings([B,A])` — same set, **different row order**.

**W4 — Dedup survivor selection is arrival-order dependent.** `deduplicate()` Level 1 keeps the first arrival and only replaces on strictly-greater rank (TAINT-VALIDATED upgrade :227-236; confidence-rank `incoming_rank > existing_rank` :267-274). Equal-rank duplicates → first arrival wins.
- D2: identical-fingerprint SSRF pair with different snippets and equal confidence — survivor snippet `SESSION.get(target)` vs `requests.get(url)` depending on input order. Reported snippet/evidence is nondeterministic.

**W5 — Three fingerprint schemes disagree on the same finding.**
- D5: for `{vuln_type: ssrf, file: ./s.py, line: 5, rule_id: SSRF_HTTP}`: S1(`./s.py`) = `1232025a…`, S1(`s.py`) = `e97e1d10…` (dot-slash changes it), S2 = `369de61c…` (dot-slash does not), S3 = `s.py:5:SSRF_HTTP` (rule-keyed concat). Cross-artifact correlation (SARIF ↔ JSON ↔ triage) therefore cannot assume a shared identifier.

**W6 — Fallback finding IDs are list-position based.** `_finding_id` emits `UNIDENTIFIED_FINDING_%06d % (index+1)` (scanner/change_intelligence.py:303) — IDs change with any reorder. Accuracy-layer fallback `rule_id|file|line` (accuracy/layer.py:184-185) is line-anchored (W2 class).

**W7 — Identity fields are mutated post-hoc.** AST re-anchoring rewrites `finding["line"]` **and** `finding["group_key"]` after the fact (scanner/ast_validators.py:315-329) — identity assigned, then moved.

**W8 — Randomness/timestamps in identity-adjacent fields.** VEX document id is `urn:uuid:{uuid.uuid4()}` with `created = now()` (reporting/vex_export.py:110) — two scans of identical input produce two uncorrelatable VEX documents. Every finding carries `detected_at = now()` (core/analyzer.py:675) — payload never byte-stable across runs.

**W9 — SARIF artifact ordering follows payload order** (`_build_results`/`_build_rules` first-encounter, reporting/sarif_export.py:135-159, 195-225) — inherits W3, so SARIF result order flips between runs.

**W10 — Engine group_key shapes diverge and embed fragile content:**
- sast: `rule_id|filepath|lineno|snippet[:120]` (scanner/sast.py:2268) — a code edit inside the first 120 chars changes identity even when the vulnerability is unchanged (opposite failure mode of W2).
- git-history secrets: `rule_id|rel|sha` (scanner/git_history_secrets.py:199) — rebase/amend changes identity.
- java J4/J5: `java-jN|vuln|filepath|line|sink` (scanner/java_semantic_j4.py:176, scanner/java_semantic_j5.py:2467).
- secret_intelligence: `rule_id|file|line` (scanner/secret_intelligence.py:267); api_abuse: `rule_id|path|route` (analysis/api_abuse_engine.py:264).

**W11 — Reports carry no stable ID at all.** Excel Findings sheet `#` is positional (`enumerate(..., start=3)`, reporting/excel_report.py:841); PDF has no identity column; B8 checks presence of rule/file/line only (tools/report_audit.py:206-236).

**W12 — Dedup semantics collapse or split instances by construction.** `root_key` groups strictly on `vuln_type|file|line` (two *different* vulnerable statements on the same line — e.g. two sinks on one line — collapse); `snippet[:120]` in S4 splits one logical finding when its text is edited. The existing fuzz contract already declares row order out-of-contract ("the set of (rule_id, file, line) is", analysis/validation/fuzz_targets.py:31) — B3-ID formalizes this.

**D6 note:** `normalize()` replaces quoted spans with `STR` (core/deduplicator.py:10) — quoted content in `vuln_type`/path normalization is discarded; harmless for grouping but unsuitable as a code-digest primitive (it would erase the very content that distinguishes findings).

---

## 4. Proposed stable-ID algorithm (B3-ID `finding_uid`)

### 4.1 Identity vs location separation

- **Identity** (what the finding *is*): engine family + rule identity + canonical file + content digest of the matched span + occurrence ordinal.
- **Location** (where it was found): canonical path + line + column — reported as data, **never hashed into identity**.

### 4.2 Algorithm

New module `core/finding_identity.py`:

```
code_digest   = sha256(normalize_code(snippet))            # whitespace-collapsed, comment-insensitive,
                                                           # quote-preserving (NOT deduplicator.normalize — D6)
canonical_path= target-relative POSIX path, normcase’d, "./"-stripped   # target root from build_report_payload
occurrence_ordinal = index of this finding among findings sharing
                     (engine, rule_id, canonical_path, code_digest),
                     assigned after a deterministic sort by (line, raw snippet)

finding_uid   = "b3id1-" + sha256(
                    f"b3id/v1|{engine}|{rule_id}|{canonical_path}|{code_digest}|{ordinal}"
                )[:32]                                     # 128-bit truncation
```

Properties:
- **Deterministic** — no random, no timestamps (principles 1-2).
- **Line-shift stable** — a one-line shift changes `line` (location) but not `code_digest` (principle 4). Fixes W2/D4.
- **Source-edit sensitive** — an edit inside the matched span changes the digest; identifier change is *explainable*: the vulnerable source text itself changed (principle 8). Fixes the opposite failure mode of W10 (snippet[:120] truncation) via full-span, normalized digest.
- **Rule identity preserved** — `rule_id` (or `vuln_type` when rule_id absent) is a mandatory tuple member (principle 5). Fixes the S3 rule/vuln_type divergence at the *new* layer.
- **Instances never collapsed** — identical code twice in one file is disambiguated by `ordinal`, deterministically assigned (principle 7). Fixes W12's collapse mode.
- **Engine-scoped** — engine family in the tuple prevents cross-engine identity collisions; existing dedup semantics decide *merging*, uid decides *naming* (principle 9 preserved where practical).
- **File rename → uid changes** (path is part of source identity). Rename-tolerance (git rename detection / content-only mode) is explicitly **out of scope v1** and disclosed (principle 8's "explain changes": rename = source identity changed).
- CWD-independence by construction: canonical path is target-root-relative, never `abspath` — fixes W1/D3 at the new layer.

Assignment point: a single deterministic pass in `build_report_payload` (core/analyzer.py:1141) — it already receives `target_path` — after dedup+enrich, before scoring/reports. `enrich_finding`'s legacy `fingerprint` (analyzer.py:674) is **kept unchanged** for backward compatibility and disclosed as location-anchored.

### 4.3 Canonical ordering (prerequisite fix for W3/W4/W9)

At the end of `build_report_payload`, sort `payload["findings"]` by `(canonical_path, rule_id, line, code_digest, finding_uid)`. Every downstream consumer (SARIF results/rules order, Excel rows, PDF, triage, webhook, accuracy DUPLICATE-of-earlier, dedup survivor ties) then becomes deterministic **regardless of worker count** — this is the single change that kills the D1/D2 instability classes at the source, and it makes `workers=1` and `workers=16` produce byte-identical payloads modulo `detected_at`.

---

## 5. Collision and duplicate-handling strategy

| Situation | Handling |
|---|---|
| Two findings, same tuple, different lines (identical snippet copies) | distinct uids via `ordinal` (0, 1, …) — instances preserved |
| Two findings, same (rule, path, line), different sinks | distinct `code_digest` → distinct uids; `root_key` collapse remains v1 behavior of the *grouping* layer (disclosed, unchanged) |
| Cross-engine same location (taint + regex) | each carries its own engine-scoped uid; merged representative is chosen by the existing deterministic priority (core/deduplicator.py:174-190) — after canonical ordering the merge is fully arrival-independent |
| uid collision (128-bit) | probabilistically negligible (birthday bound ≈ 2⁶⁴ findings); B8 extension asserts format, not uniqueness of truncation |
| Legacy `fingerprint` kept | dual-emission; consumers migrate at their own pace; triage chain gains uid as *first* preference |

---

## 6. Cross-engine compatibility assessment

| Engine | Current identity | uid impact |
|---|---|---|
| SAST regex + rules | S1 + sast group_key `…|snippet[:120]` (sast.py:2268) | uid layered on; group_key untouched v1 |
| Taint (intra/interproc, J4/J5) | group_key `…|line|sink`; codeFlows sink-only locations (sarif_export.py:167-193) | uid after dedup sees final (post-AST-reanchor) snippet — deterministic; inter-file findings carry real path/line, fully eligible |
| SCA | pkg fingerprint `md5(name|cve)` (analyzer.py:799) + CVE-keyed CycloneDX/VEX ids | already content-stable; optional uniform `b3id1-` prefix in a later phase |
| Secrets (working tree) | group_key `rule_id|file|line` (secret_intelligence.py:267) | eligible; secret content deliberately **not** in digest (redaction policy) — rule+path+ordinal suffices |
| Secrets (git history) | group_key embeds commit sha (git_history_secrets.py:199) | sha stays in group_key (historical provenance, correct); uid computed over emitted (redacted) evidence + path — sha changes rebase→new uid, disclosed |
| AI-BOM | local dedup `(framework, component, file, line, asset_scope)` (abom.py:527) | eligible; component is the content anchor, line excluded from uid |
| DAST / correlation | consumes `finding_id` (analysis/dast/correlate.py:285) | gains a real value once uid is assigned upstream |

`contract_ref` / UFIB layer is unaffected: uid names findings; contracts classify rules.

---

## 7. Migration and backward-compatibility strategy

1. **Dual emission.** `fingerprint` (legacy, location-anchored) and `finding_uid` (new) both present in JSON findings; nothing removed.
2. **SARIF additive.** `partialFingerprints` gains `"rsecopsxFindingUid/v1": <uid>`; `primaryLocationLineHash` byte-unchanged (tests/test_sarif_codeflows.py:55-66 continues to pass).
3. **Triage chain** becomes `finding_uid → finding_id → fingerprint → JS fallback` (triage_spa.py:85 and the JS mirror :253 — both sites).
4. **Webhook** adds `finding_uid` to `_WEBHOOK_FINDING_FIELDS` (webhook_export.py:48) — additive, schema version bump disclosed.
5. **Excel** adds a `Stable ID` column; positional `#` retained.
6. **VEX** document id switches from `uuid4` to deterministic `uuid5(NAMESPACE_URL, canonical-findings-digest + release_decision)` — previously-unlinkable documents become linkable; change disclosed.
7. **Row-order change is intentional and disclosed** — canonical ordering alters report row order (JSON, SARIF, Excel, PDF). The regression identity metric is set-based (f62c7e25 class) and is unaffected; row-order-sensitive tests are inventoried and updated as part of implementation, never silently.
8. **Not changed in v1** (disclosed): engine `group_key` shapes (W10), `root_key` CWD/line semantics inside the grouping layer (W1/W2 at grouping level — uid fixes *identity*, grouping behavior is preserved to avoid a dedup-behavior regression), historical reports (never rewritten; uid applies to newly generated payloads).

---

## 8. Proposed tests and acceptance criteria

New `tests/test_finding_identity.py`:

| # | Test | Asserts |
|---|---|---|
| T1 | determinism | same synthetic tree, `workers=1` vs `workers=4` → identical uid multiset **and** identical payload row order |
| T2 | permutation | same findings list shuffled 10× → identical uids (ordinal assignment deterministic) |
| T3 | line shift | insert blank lines above the vulnerable line → uid unchanged, `line` changed |
| T4 | source edit | edit inside matched span → uid changes; edit outside span → uid unchanged |
| T5 | rename | file renamed → uid changes; old uid never reused |
| T6 | instances | identical snippet twice in one file → two distinct uids |
| T7 | cross-engine | taint + regex finding at same location → distinct stable uids; representative deterministic under permutation |
| T8 | SARIF | `partialFingerprints["rsecopsxFindingUid/v1"]` present and equals JSON uid; legacy key byte-identical |
| T9 | VEX | two builds of identical input → identical document id (no `uuid4`) |
| T10 | B8 extension | every payload finding matches `^b3id1-[0-9a-f]{32}$`; missing uid = audit problem |
| T11 | triage/webhook/excel | uid visible in all three artifacts |

**Acceptance criteria:** T1–T11 green; core suite 121/121; broader targeted suite green; full regression with **zero new failures** and the set-identity metric unchanged (f62c7e25 for the standing corpus); B8 extension clean on `data/outputs` artifacts; the intentional row-order change and all §7 disclosures recorded in the implementation report.

---

## 9. Exact proposed implementation files

| # | File | Change |
|---|---|---|
| 1 | `core/finding_identity.py` | **NEW** — uid algorithm, `code_digest`, canonical path + canonical sort key |
| 2 | `core/analyzer.py` | assign uid in `build_report_payload`; canonical sort of `payload["findings"]`; leave `fingerprint`/`detected_at` untouched |
| 3 | `reporting/sarif_export.py` | additive `partialFingerprints` key (:203-205 region) |
| 4 | `reporting/triage_spa.py` | uid-first chain (:85, :253) |
| 5 | `reporting/webhook_export.py` | add `finding_uid` to field tuple (:48) |
| 6 | `reporting/excel_report.py` | `Stable ID` column in `_findings` (:809-845) |
| 7 | `reporting/vex_export.py` | deterministic document id (:110) |
| 8 | `tools/report_audit.py` | extend `_check_sast_identity` (:206-236) with uid format check |
| 9 | `tests/test_finding_identity.py` | **NEW** — T1–T11 |
| 10 | `tests/test_sarif_codeflows.py` | additive assertions (uid key present; legacy assertions intact) |
| 11 | *(phase 2)* `scanner/change_intelligence.py` | replace index fallback (:297-303) with uid lookup |
| 12 | *(phase 2)* `reporting/pdf_report.py` | optional identity column in SAST tables |

**Out of scope v1 (disclosed):** unifying engine `group_key` shapes (W10); `root_key` grouping-layer semantics; rename-tolerance; PDF identity column (phase 2); incremental-scan cache (design note only: cache keys = finding_uid, invalidation on file content digest — natural extension, no v1 code).

---

## 10. Risk assessment and implementation sequence

| # | Risk | Severity | Mitigation |
|---|---|---|---|
| R1 | Canonical sort changes every report's row order → order-sensitive tests / human diff noise | Medium | inventoried and updated explicitly; disclosed in report; set-identity metric proves finding content unchanged |
| R2 | `code_digest` normalization choices (comments, whitespace) could over- or under-stabilize | Medium | normalization pinned by T3/T4 oracle tests before anything consumes uid |
| R3 | Excel/PDF layout shifts break layout-sensitive report-parity tests | Low | additive column; parity counts recomputed and disclosed |
| R4 | VEX id change breaks hypothetical existing correlation | Low | currently impossible to correlate (uuid4) — change is strictly an improvement; disclosed |
| R5 | Dual-identity confusion (fingerprint vs uid) in docs/consumers | Medium | B8 extension + triage chain precedence + disclosure table in the implementation report |
| R6 | Grouping-layer W1/W2 behavior retained may be mistaken for "fixed" | Low | explicit scope statement: uid fixes *identity*; grouping semantics unchanged v1 |

**Sequence:**
- **Phase A (core):** `finding_identity.py` + `analyzer.py` uid assignment + canonical sort + JSON emission + T1–T7.
- **Phase B (surfaces):** SARIF / triage / webhook / Excel / VEX + T8–T11 + B8 extension.
- **Phase C (integration):** change_intelligence uid lookup, optional PDF column, incremental-cache design note.
- Gates per existing discipline: red-first where feasible, core 121/121, broader targeted, full regression with failure-identity diffing against the standing baseline, independent review before any FF.

---

## Recommendation

**READY FOR IMPLEMENTATION AUTHORIZATION** — with four conditions:

1. The canonical row-order change (§4.3) is disclosed as intentional in the implementation report, with an inventory of updated order-sensitive tests.
2. `code_digest` normalization is pinned by T3/T4 oracle tests **before** any consumer ships.
3. v1 scope excludes `group_key` unification and rename-tolerance (both disclosed, not silently dropped).
4. Standard gates apply: full regression with zero new failures and unchanged set-identity; independent review before FF; no push.

The three hardcoded instability sources (arrival-order survivor selection, line-anchored identity, absent pipeline-level ID) are all reproducible today (D1–D6) and are each addressed by exactly one Phase A change.