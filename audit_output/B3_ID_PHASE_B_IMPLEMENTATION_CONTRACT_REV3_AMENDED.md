# B3-ID Phase B — Implementation Contract (Preparation Artifact)

**Date:** 2026-11-19
**Repo:** `D:\Data\Code test\R-SecOpsX_P0_AUDIT` — branch `feature/r2-multiecosystem-graph`
**HEAD at preparation:** `aa4e2bef53fdccbe7010efb7c97e3cdc70d7267e` (verified at preparation start)
**Mode:** DOCUMENTATION-ONLY PREPARATION. One new file (this contract). No source/test modification, no baseline execution, no staging/commit/push, no ledger updates, V11 not accessed. Working tree preserved byte-for-byte.
**Status:** **THIS CONTRACT DOES NOT AUTHORIZE IMPLEMENTATION.** See §14.
**Revision:** Rev.2 (2026-11-19) — review corrections C-1..C-9 applied surgically; Rev.1 (79,934 B, sha256 `6376faef0fbdb8e5c459d7bd26fa94276f9a7105338cacf45673d09ea07ee021`) superseded; revision record at §16.1.
**Rev.3 amendment (2026-11-19):** controlled Tier-1 #6 UID-validation clarification, executed under explicit owner authorization (19novtask.md PART A #5/#6; F-W1-3 ruling = Interpretation A). The original Rev.2 is preserved unchanged as immutable historical evidence (sha256 `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239`, 92,556 B). This amendment changes exactly one requirement cell (§6.1 #6) and adds the amendment record at §17; no other requirement is modified and no security control is weakened. Amendment record: §17.

## Authoritative inputs (read in full; not replaced, not reinterpreted)

| # | Document | Size (B) | SHA-256 (verified at preparation) | Role |
|---|---|---|---|---|
| 1 | `audit_output/B3_ID_PHASE_A_IMPLEMENTATION_CONTRACT.md` | 20,313 | `018b330ba19ea408d742b9b0b4b1ac1485bc538a5d23a8deb2a2e77ff36326fc` | Phase A UID/ordinal/digest/path/sort specification (frozen) |
| 2 | `audit_output/B3_ID_PHASE_A_IMPLEMENTATION_REPORT.md` | 12,925 | `725d0fdc05f5259c9b5ff27c39f9e146692f73556d3967d48568191111add13e` | Phase A implementation evidence + the disclosed §4 sort-key amendment |
| 3 | `audit_output/B3_ID_PHASE_A_INDEPENDENT_REVIEW.md` | 13,347 | `2aa3e6f50247734a185a50cd384a51c61c07549087cf390c458f71edee758be0` | Phase A independent review (APPROVED; limitations N-1..N-6) |
| 4 | `audit_output/B3_ID_PHASE_A_ACCEPTANCE.md` | 13,581 | `f794dd52dfd171a01b54a48a5aa23614c7750f2ff4c26d2ce7de5467bd150917` | Phase A acceptance (**ACCEPTED WITH DOCUMENTED LIMITATIONS**) |
| 5 | `audit_output/B3_ID_PHASE_B_PLANNING.md` (Rev.2) | 46,770 | `68326727d513e0eafbbf66222974d1a4d6f791b208b6e44ea6a4544882f6c777` | Approved Phase B planning baseline (consumer inventory, A–F migration contract, 14-procedure baseline, G1–G13, R-B1..R-B12, four waves) |
| 6 | `audit_output/B3_ID_PHASE_B_INDEPENDENT_REVIEW.md` | 19,514 | `bed18e3ea7f45275fc89d8411c22055c86e4d5881e1e3da55c13b2ea22e87a65` | Phase B planning review (APPROVED WITH REQUIRED REVISIONS; F-1..F-9, R-1..R-5) |
| 7 | `audit_output/B3_ID_PHASE_B_REV2_INDEPENDENT_REVIEW.md` | 11,002 | `d756d6383aabc2a3cb91d048feea33c0fab1ede4408fd4372cd9128ba1677e2b` | Rev.2 re-review (**APPROVED FOR OWNER AUTHORIZATION**; binding conditions R-6, R-7; notes N-3, N-4) |

This contract is a NEW document, separate from the planning and review records. It converts the approved planning baseline into an implementation-ready contract carrying the binding conditions **R-6** and **R-7**. Where this contract restates planning content it does so verbatim-in-intent; where it adds precision it is flagged `[CONTRACT ADDITION]` and derives only from source-verified facts recorded in the inputs above or re-verified during preparation.

---

## §1 — Executive scope

### 1.1 Phase B objective

Complete the B3-ID program's consumer layer. Scope composition (C-9):

1. **Additive finding-identity propagation** — strictly additive to legacy identity behavior: uid-preferred consumer chains, the additive SARIF `rsecopsxFindingUid/v1` key, the R-6 evidence-chain prepend, and the R-7 duplicate-UID detection gates. No legacy identity field is removed, redefined, or repurposed.
2. **Existing UUID5 preservation** — strictly non-destructive: the uuid5 `finding_id` system (`core/finding_model.py`) stays byte-unchanged; dual-ID coexistence per §2.
3. **ONE separately isolated behavior change** — NOT additive: the VEX document-ID determinism in Wave 4 (`reporting/vex_export.py`, §6.1 #5) changes the document id from random `uuid.uuid4()` to a deterministic `uuid5(...)`. It is deliberately isolated as the last wave and requires owner re-confirmation (§10, Wave 4).

The four-wave order and the Wave-4 owner re-confirmation requirement are preserved (§10).

### 1.2 Relationship to accepted Phase A

Phase A delivered the identity core and is closed with the verdict **`ACCEPTED WITH DOCUMENTED LIMITATIONS`** (`B3_ID_PHASE_A_ACCEPTANCE.md` §1). Phase A scope was exactly four files (`core/finding_identity.py` NEW, `core/analyzer.py` +18/−0, `scanner/sast.py` +16/−0, `tests/test_finding_identity.py` NEW) — the UID generator, the S1/S2 canonical sorts, and the uid assignment site. Phase B **consumes** that core; it does not modify it. `core/finding_identity.py` is FROZEN in Phase B. The Phase A limitations (contract L1–L9; review N-1..N-6) and the disclosed §4 sort-key amendment (draft full key superseded by stable `(canonical_path, line)`) remain in force exactly as accepted — Phase B does not reopen them.

### 1.3 Approved Phase B planning baseline

`audit_output/B3_ID_PHASE_B_PLANNING.md` **Rev.2** (sha256 `68326727d513e0eafbbf66222974d1a4d6f791b208b6e44ea6a4544882f6c777`, 46,770 B), whose review chain produced verdict **`APPROVED FOR OWNER AUTHORIZATION`** with binding conditions R-6 and R-7. This contract is the required "separate implementation contract (carrying R-6/R-7)" named in that authorization sequence.

### 1.4 Implementation boundaries

- **In scope:** the Tier-1 nine items (8 production files + 1 test file), the Tier-2 twelve includes (source-prepend files + read-only/test-scope files), the disclosed test-impact set (T10 flip, `test_sarif_codeflows.py` additions, four linkage-test updates per R-6), the new test file `tests/test_finding_identity_phase_b.py`, and the R-6/R-7 test coverage defined in §4/§5.
- **Frozen (no Phase B edits):** `core/finding_identity.py`, `core/analyzer.py` dedup logic, `scanner/sast.py` grouping, `core/deduplicator.py`, engine `group_key` producers, `analysis/ufib_brain.py`, `analysis/validation/parity_gate.py`, repro modules, all SBOM/AI-BOM identity schemes.
- **Out of scope:** rename tolerance (§3.D of planning — rejected; no rename_map), group-key unification (separate contract), UUID5 generator changes, ticket-domain changes, any deprecation of legacy fields (stage B2/B3 of the legacy transition are later, separately authorized).

### 1.5 Explicit exclusions (carried from the reviewed inventory; full list in §6.3)

Ticket-domain `tkt_` keys; historical non-runtime scripts `tools/patch_finding_identity_v4.py`/`v5.py`/`v6.py` (**v6 contains hardcoded `D:\Data\Code test\R-SecOpsX_V11` paths — never execute**); `tools/patch_abom_ast_alias_resolution.py`/`patch_abom_ast_method_resolution.py`; `analysis/ufib_brain.py`; `analysis/validation/parity_gate.py`; `analysis/repro/bundler.py` + `repro/fix_validation.py` internal grouping; `tools/oracle_gradle.py`; `analysis/lock_graph/contract.py` + `scanner/dependency_intelligence.py` edge fingerprints; `analysis/asm/fingerprint.py`; SBOM/AI-BOM identity schemes.

### 1.6 Required authorization sequence

1. Owner review and approval of **this contract**.
2. Explicit acceptance of binding conditions **R-6** (§4) and **R-7** (§5).
3. Confirmation of implementation scope and file inventory (§6, §13).
4. Authorization to capture the fresh 14-procedure baseline (§9) — a separately authorized step.
5. Baseline review and acceptance.
6. **Separate explicit owner authorization to begin coding** (§14).

### 1.7 Verdicts (verbatim, accurate)

| Object | Verdict | Source |
|---|---|---|
| Phase A | **`ACCEPTED WITH DOCUMENTED LIMITATIONS`** | `B3_ID_PHASE_A_ACCEPTANCE.md` §1 |
| Phase B planning Rev.2 | **`APPROVED FOR OWNER AUTHORIZATION`** | `B3_ID_PHASE_B_REV2_INDEPENDENT_REVIEW.md` §10 |
| Phase B implementation | **NOT AUTHORIZED** — this contract is preparation only | this document §14 |

---

## §2 — Identity architecture

Three distinct identity domains coexist. They MUST NOT be merged, reinterpreted, or substituted for one another. A fourth field-level domain (`evidence_id`) is documented for separation.

### 2.1 Domain A — B3-ID finding identity

| Attribute | Value |
|---|---|
| Field | `finding_uid` |
| Format | `b3id1-` + 32 lowercase hex (`^b3id1-[0-9a-f]{32}$`, asserted at assignment) |
| Namespace | `b3id/v1` |
| Algorithm | `sha256(UTF8("b3id/v1\|engine\|rule_id\|canonical_path\|code_digest\|ordinal"))[:32]` — SHA-256-based |
| Generator | `core/finding_identity.py` **SOLE** (Phase A, frozen) |
| Stamp site | `build_report_payload` post-finalize, `core/analyzer.py:1192` |
| Anchoring | **line-free** (location excluded from the token); ordinal-disambiguated within `(engine, rule_id, canonical_path, code_digest)` groups sorted by `(line, raw_snippet)` |
| Stability | **Conditionally line-shift-stable:** stable across line shifts ONLY when the Phase A identity tuple (engine/rule_id/canonical_path/code_digest) and the ordinal assignment remain stable (T5 pin `b3id1-09bde52221c281601387248b7b1d325e`); renames change it (L3); for indistinguishable duplicates, ordinal re-binding on insertion-above is disclosed and RETAINED (Phase A N-2; asserted by N7b) — unconditional line-shift stability is NOT claimed |

### 2.2 Domain B — existing canonical finding identity (V11 legacy, live)

| Attribute | Value |
|---|---|
| Field | `finding_id` |
| Format | UUID5 string (e.g. `2fd1b5a2-30ec-57ce-bbea-0af449c67a55`) |
| Constant / namespace | `_RSECOPSX_CANONICAL_FINDING_ID_V1 = "rsecopsx-v11:finding:"` (`core/finding_model.py:14`) |
| Algorithm | `uuid.uuid5(uuid.NAMESPACE_URL, _RSECOPSX_CANONICAL_FINDING_ID_V1 + seed)` (`core/finding_model.py:32`; SHA-1-based UUIDv5, full 128-bit) |
| Generator | `core/finding_model.py::_canonical_finding_id` (:16-32) |
| Stamp site | `normalize_finding` (:140) via `normalize_payload` — wired at `main.py:3870` (every raw finding, pre-dedup) **and** `main.py:3956` (post-payload) |
| Anchoring | **line/column-anchored** — seed = rule_id\|vuln_type\|file\|**line\|column**\|sink_category\|source\|snippet[:1000] — semantics: "this code at this location", NOT "this vulnerable instance" |
| Stability | NOT line-shift stable; unchanged meaning since V11; **already present on every payload finding** alongside `finding_uid` |

### 2.3 Domain C — ticket identity

| Attribute | Value |
|---|---|
| Field | `tkt_<sha256[:12]>` draft keys (`analysis/tickets/model.py:81-89,151,219`) |
| Algorithm | json-canonical tuple (T-7.2 `finding_key`) → sha256[:12], `tkt_`-prefixed |
| Semantics | content-addressed **draft ticket** id — a different domain from finding identity |

### 2.4 Domain D — evidence record identity (separation note, N-4 of the Rev.2 review)

`evidence_id` is a separate identity domain: a random `uuid4()` default (`core/evidence_schema.py:117`) with its own UUID validation (`validate_uuid`, :186-191, called ONLY on `self.evidence_id` at :131). Phase B touches evidence **relationships** (`related_finding_id`), never `evidence_id`. The two must not be conflated.

### 2.5 Prohibitions (binding on Phase B and any later phase)

1. **Never replace** the UUID5 `finding_id` with `finding_uid`, and never overwrite the uuid5 value with a b3id token.
2. **Never change** UUID5 generation semantics (the uuid5 seed includes line/column/sink/source/snippet[:1000]; its meaning is "this code at this location").
3. **Never merge** the three identity generators into one — three generators, three namespaces, three domains.
4. **Never treat** ticket identifiers (`tkt_` keys) as finding identifiers.
5. **Never generate** UIDs inside consumers — consumers propagate or consume existing UIDs; they must never independently generate replacements (no consumer may create `b3id1-`-prefixed values).

### 2.6 Preference definition

`finding_uid` is the **preferred cross-consumer finding identity** — chosen because its line-free construction (location excluded from the token) makes it the only identity that survives line shifts **when its identity tuple and ordinal remain stable** (§2.1; tested by N7/N7b — unconditional line-shift stability is not claimed) — while the existing UUID5 `finding_id` identity and compatibility are fully preserved in their own domain. Every consumer chain becomes `finding_uid → finding_id → id → [consumer-specific legacy fallback]` — an ADDITION at the head, never a replacement. When both are present (the universal case post-Phase A), `finding_uid` WINS the chain; the uuid5 value is not discarded, reinterpreted, or overwritten.

---

## §3 — UID ownership and propagation contract

### 3.1 Sole generation owner

`core/finding_identity.py` is the **SOLE generator** of `finding_uid` (Phase A, frozen). Generation is assigned at exactly one pipeline site: `build_report_payload` post-finalize, `core/analyzer.py:1192` (`_finding_identity.assign_uids(enriched, target_path)`, after enrichment stamps the final snippet, after the S2 canonical sort at :1152, before `group_by_severity`). No Phase B consumer may generate, derive, or re-wrap a uid.

### 3.2 Propagation path through payload normalization

`normalize_payload` (`core/finding_model.py`) copies finding dicts and sets `finding_id`/classification only — it does **not** touch `finding_uid` (source-verified in the Rev.2 review §7). Observed call sites, with the two contract-pinned anchors first:

| # | Site | Flow | Stage | Role in this contract |
|---|---|---|---|---|
| 1 | `main.py:3870` | per-finding normalize of raw findings, pre-dedup (uuid5 stamped here) | **PRE-UID** (runs before uid assignment at `core/analyzer.py:1192`) | **N1 anchor (corrected per C-1):** verify UUID5 normalization and that any existing INCOMING `finding_uid` is not destroyed; a UID is NOT required to have been generated yet at this site |
| 2 | `main.py:3956` | post-payload normalize (after `build_report_payload` at :3904 assigns uids) | **POST-UID** | **N2 anchor:** verify actual B3-ID UID preservation |
| 3 | `main.py:3976` | second post-payload normalize (after `_apply_iac_metadata`) | **POST-UID** | `[CONTRACT ADDITION — verified fact]` same UID-preservation contract; G13 case N2b |
| 4 | `main.py:1694-1695` | inside `_final_report_integrity_pass` (defined :1579; called at `main.py:5734`, post-uid) | **POST-UID** | `[CONTRACT ADDITION — verified fact]` same UID-preservation contract; G13 case N2c |

The uid is born at `core/analyzer.py:1192` inside `build_report_payload` (sole call at `main.py:3904`). Stage semantics (C-1): at the PRE-UID site (:3870) no generated uid exists yet — the assertion is UUID5 normalization plus survival of any INCOMING uid (never fabrication); at the three POST-UID sites (:3956, :3976, :1694-1695) the assertion is byte-identical `finding_uid` preservation. G13 covers all four sites with stage-appropriate assertions (§11.1 G13; §11.2 N1/N2/N2b/N2c).

### 3.3 Supported identifier precedence

```
preference chain: finding_uid → finding_id (uuid5, legacy) → id → [consumer-specific legacy fallback]
```

- `finding_uid` first (line-free construction; conditionally stable across line shifts — stable only when the identity tuple and ordinal remain stable, §2.1), then the uuid5 `finding_id` (V11-legacy, line-anchored — retained, never removed), then `id`, then the consumer's documented legacy fallback.

### 3.4 Missing / null / empty / malformed / conflicting handling

| Case | Behavior |
|---|---|
| `finding_uid` missing, `None`, or empty string | fall through to `finding_id` (uuid5) — deterministic, no crash, no fabrication |
| `finding_uid` malformed (fails `^b3id1-[0-9a-f]{32}$`) | treated as ABSENT (fall through); consumers must NOT "repair" malformed tokens; malformed values are surfaced by the B8 extension gate (§6, Tier-1 #6), not by consumer-side fixing |
| Conflicting identifiers (uid vs uuid5 vs id, disagreeing semantics) | uid wins by policy (§2.6); **all conflicting values remain present on the finding — nothing deleted**; conflicts are NOT an error condition (the two systems coexist by design); conflict resolution rule: precedence order of §3.3 is the documented resolution |
| Non-string values | coerced via `str()`; `None`/`""` treated as missing (matching existing consumer chains' semantics) |
| Duplicate uid on two distinct findings | **assignment defect — see §5 (R-7); never silently tolerated** |

### 3.5 Legacy fallback behavior

Every consumer keeps its ENTIRE legacy fallback chain. A consumer fed pre-Phase-A findings (no uid) behaves byte-identically to today (sole disclosed nuance: #7's composed chain prefers `finding_id` over `id` where both exist and differ — §6.1 #7 note). No output field is removed or repurposed. Positional fallbacks (`UNIDENTIFIED_FINDING_%06d`, `FINDING_%06d`) are legacy chain elements and remain byte-verbatim; replacing distinct legacy fallback values with a shared constant is a legacy-semantics change OUT OF Phase B scope and requires separate authorization (C-3). Legacy transition stages B0–B3 (planning §3.E) govern any later deprecation; **Phase B implements stage B1 only** (uid added; legacy fields untouched).

### 3.6 Diagnostics and observability

- Fallback use IS observable and testable: each consumer's G2 test asserts BOTH the uid-preferred resolution (positive) AND the exact fallback value reached when uid is absent (negative) — incomplete migration is visible, not masked (R-B10).
- Malformed uids are flagged by the B8 extension gate with actionable diagnostics.
- Consumers must propagate or consume existing UIDs; they must never independently generate replacements (N5 test). Conflicting identifiers must not be silently deleted or treated as equivalent without the documented resolution rule of §3.4.

---

## §4 — R-6: Evidence relationship and linkage migration (BINDING)

> **R-6 is a binding implementation requirement.** The Phase B implementation test-impact inventory MUST list the four linkage tests below (plus T10 and `tests/test_sarif_codeflows.py`) with their disclosed assertion changes. Verbatim from `B3_ID_PHASE_B_REV2_INDEPENDENT_REVIEW.md` §10: *"R-6: enumerate the linkage-test impact set (N-1) in the contract's disclosed test-impact inventory."*

### 4.1 Current `related_finding_id` behavior (verified)

| Aspect | Verified fact |
|---|---|
| Definition | `core/evidence_schema.py:97` (`related_finding_id: str \| None = None`), ctor :111, stored :124, serialized :155 |
| Population | `core/evidence_adapter.py:99-103`: `_first_nonempty(finding.get("finding_id"), finding.get("id"), finding.get("fingerprint"))` |
| Current domain | **UUID5** — `normalize_payload` stamps uuid5 `finding_id` before evidence qualification runs, so the chain resolves to the uuid5 value |
| UUID-format validation | **NONE on `related_finding_id`.** `validate_uuid` (`evidence_schema.py:186-191`) guards ONLY `evidence_id` (called :131). `related_finding_id` is a plain `str \| None` → the b3id prepend **cannot break schema validation** (schema-safe transition) |
| Separate `evidence_id` domain | random `uuid4()` default (:117) with its own validation — a distinct domain (§2.4); never conflated with relationship values |
| Existing polymorphic behavior | `analysis/repro/bundler.py:531` populates `related_finding_id` from `group_key` (`str(finding.get("group_key") or "") or None`) — **mixed-domain values exist TODAY** (uuid5 via evidence_adapter; group_key via repro). No consumer in the repo parses the field as UUID (value-equality assertions only) |

### 4.2 New UID-preferred relationship behavior

The `core/evidence_adapter.py` chain gains a uid prepend:

```
_new chain: _first_nonempty(finding.get("finding_uid"),
                           finding.get("finding_id"),
                           finding.get("id"),
                           finding.get("fingerprint"))
```

- For **uid-bearing findings**, `related_finding_id` carries the b3id uid. The field is **singular** and carries exactly ONE value (the preferred); it never stores both identifiers simultaneously (C-4).
- For **legacy findings** (no uid), the chain falls through exactly as today (uuid5/id/fingerprint).
- Relationship semantics change ONLY by prepend-in-chain — never by redefinition. `core/evidence_schema.py` is not redefined (no schema change; the field already accepts arbitrary strings).

### 4.3 Historical UUID5 relationship resolution — status (C-2)

**Resolver-existence finding (established by repository-wide source search during Rev.2 preparation):** NO real relationship resolver or alias lookup exists in the codebase. `related_finding_id` is PRODUCED (`core/evidence_adapter.py:99-103`; `analysis/repro/bundler.py:531`), STORED and serialized (`core/evidence_schema.py:97,111,124,155,257`), and value-compared in tests only. No function maps a `related_finding_id` reference back to a finding object; no uuid5↔b3id alias table exists. A producer-side prepend therefore does NOT by itself make historical UUID5 references resolvable.

Three distinct properties, kept separate:

1. **Preservation of historical UUID5 values** — IN SCOPE, TESTED: pre-Phase-B records keep their `related_finding_id` values byte-identical; uid-less findings keep producing uuid5-domain relationships through the unchanged chain tail (R6-T2; §4.4 historical-compatibility assertions).
2. **Creation of new UID-preferred relationships** — IN SCOPE, TESTED: evidence created from uid-bearing findings carries the uid (R6-T1).
3. **Actual historical-reference resolution** (mapping a historical uuid5 `related_finding_id` onto the referenced finding as it exists today, including any uuid5↔b3id alias translation) — **OPEN**. No supported resolver exists; this remains OPEN until a resolver and its proving test are separately specified and authorized. Phase B does NOT claim historical records are automatically resolvable.

- Mixed-version evidence records (uuid5-ref records created before, uid-ref records created after) coexist in one payload without schema failure — R6-T3 uses a historical UUID5 relationship record referencing a current finding that carries BOTH the uuid5 `finding_id` and the b3id `finding_uid`; value correspondence is asserted, resolution is not (property 3, OPEN).
- Missing or ambiguous references are reported, not guessed: with no resolver in place, an unresolved reference remains exactly its stored value — never rewritten, never fabricated. Any future resolver must define its own missing/ambiguous reference reporting under separate authorization.
- Unrelated relationship values (group_key-derived from the repro bundler) pass through untouched — never reinterpreted as finding identifiers (R6-T5).

### 4.4 The four affected live tests — per-test inventory (R-6 deliverable)

All four currently pin/assert `related_finding_id == finding_id` (uuid5). Assertion-characterization below was source-verified during contract preparation. **Rule: do not weaken or remove tests merely to make the migration pass — updates must be strengthening and disclosed.**

#### Test 1 — `tests/test_v11_finding_identity_evidence_linkage_v6.py`

| Aspect | Specification |
|---|---|
| Assertion site | :19 `assert getattr(ev,"related_finding_id",None) == f1["finding_id"]` (hard assert, script-style `main()`; 0 pytest-collected `test_` functions) |
| Existing expectation | `related_finding_id` equals the finding's uuid5 `finding_id` (fixtures carry no uid) |
| New intended expectation | For uid-bearing findings: `related_finding_id == finding_uid`. For uid-less findings: unchanged (`== finding_id`) |
| Assertion change? | **YES — disclosed update.** Extend the fixture set with a uid-bearing case asserting uid-preferred linkage; RETAIN the existing uuid5 equality assertion as the historical-compatibility case. No assertion removed or weakened |
| Historical UUID5 compatibility assertion | uid-less fixture → `ev.related_finding_id == f1["finding_id"]` (existing assertion retained verbatim) |
| Evidence required for acceptance | updated-file diff (disclosed); script run output (`FINDING_ID_EVIDENCE_LINKAGE_ACCEPTED` + new uid-case prints); before/after linkage values for both fixture classes |

#### Test 2 — `tests/test_v11_evidence_normalization_integration_v1.py::test_normalization_attaches_canonical_evidence`

| Aspect | Specification |
|---|---|
| Assertion site | :30 `assert evidence["related_finding_id"] == f["finding_id"]` (hard assert; module is pytest-collected, 6 `test_` functions) |
| Existing expectation | `canonical_evidence.related_finding_id == finding_id` (uuid5, from `normalize_finding`) |
| New intended expectation | uid-bearing finding → `== finding_uid`; uid-less → `== finding_id` |
| Assertion change? | **YES — disclosed update.** Add uid-preferred case; retain existing assertion as historical-compatibility case |
| Historical UUID5 compatibility assertion | uid-less fixture case asserts `evidence["related_finding_id"] == f["finding_id"]` (existing assertion retained) |
| Evidence required for acceptance | updated-file diff (disclosed); pytest green run of the module; before/after linkage values |

#### Test 3 — `tests/test_v11_llm01_end_to_end_persistence_audit_v3.py`

| Aspect | Specification |
|---|---|
| Assertion site | :121-127 — soft audit: `if raw.get("finding_id") and related == raw.get("finding_id"): print("[PASS] ...") else: print("[REVIEW] ...")` (script-style; 0 pytest-collected `test_` functions) |
| Existing expectation | `[PASS]` when `related_finding_id == finding_id` (uuid5); `[REVIEW]` otherwise |
| New intended expectation | `[PASS]` when `related_finding_id == finding_uid` for uid-bearing findings; uid-less findings keep `[PASS]` on uuid5 match; any mismatch remains `[REVIEW]` |
| Assertion change? | **YES — disclosed update.** The `[PASS]` criterion becomes uid-preferred; the `[REVIEW]` mismatch signal is retained (audit strictness preserved — not weakened) |
| Historical UUID5 compatibility assertion | uid-less case: uuid5 match still yields `[PASS]` (criterion retained for that class) |
| Evidence required for acceptance | updated-file diff (disclosed); run output showing uid-case `[PASS]` and mismatch-case `[REVIEW]` |

#### Test 4 — `tests/test_v11_real_llm_finding_traceability.py`

| Aspect | Specification |
|---|---|
| Assertion site | :38-50 — `assert related == fid` (:41) where `fid = finding.get("finding_id")`; plus `assert fid` and `assert checked > 0` (hard asserts; pytest-collected `test_prompt` :15) |
| Existing expectation | `normalize_finding_evidence(finding).related_finding_id == finding_id` (uuid5) for every normalized finding |
| New intended expectation | uid-bearing findings → `related == finding_uid`; uid-less findings → `related == fid` (unchanged) |
| Assertion change? | **YES — disclosed update.** Add uid-preferred equality for uid-bearing fixtures; retain `assert related == fid` as the historical-compatibility case; `assert fid` and `assert checked > 0` unchanged |
| Historical UUID5 compatibility assertion | uid-less fixture: `assert related == fid` retained verbatim |
| Evidence required for acceptance | updated-file diff (disclosed); pytest green run (`test_prompt`); before/after linkage values |

**Also in the disclosed test-impact inventory (per R-6):** `tests/test_finding_identity.py::test_t10` (SARIF uid-absence pin flips to presence pin — §7) and `tests/test_sarif_codeflows.py` (additive uid-key assertions — §7).

### 4.5 Binding migration rules

- The four tests above are updated, never deleted, never skipped, never weakened.
- Each keeps a linkage requirement in BOTH domains: uid-preferred (new) and uuid5 (historical).
- The evidence relationship chain change is confined to `core/evidence_adapter.py`; `core/evidence_schema.py` is not redefined.

### 4.6 Required explicit tests (new coverage; PLANNED — not yet executed)

| # | Planned test | Assertion |
|---|---|---|
| R6-T1 | New UID-preferred relationships | evidence record built from a uid-bearing finding has `related_finding_id == finding_uid` |
| R6-T2 | Historical UUID5 value preservation + uid-less producer behavior | uid-less finding → NEW relationship resolves through the unchanged chain tail to `finding_id` (uuid5); historical record VALUES preserved byte-identical (value preservation only — reference RESOLUTION per §4.3 property 3 is OPEN) |
| R6-T3 | Mixed-version evidence records, including a HISTORICAL UUID5 relationship record referencing a current finding that carries BOTH uuid5 `finding_id` and b3id `finding_uid` (C-2) | historical record's `related_finding_id` equals the finding's uuid5 `finding_id` (value correspondence preserved byte-identical); NEW relationships for that finding carry the uid; records coexist with no schema validation failure; cross-version reference RESOLUTION remains OPEN (§4.3) |
| R6-T4 | Missing UID fallback | uid absent → chain falls through to uuid5 `finding_id`; deterministic, no fabrication |
| R6-T5 | Unrelated group-key relationship values | `related_finding_id` values populated from `group_key` (repro/bundler class) pass through untouched — never interpreted or rewritten as finding identifiers |
| R6-T6 | Dual-ID finding vs singular relationship field (C-4) | the FINDING retains both `finding_uid` and uuid5 `finding_id` (normalization preserves both byte-identical on the finding); the evidence relationship field `related_finding_id` is SINGULAR and carries exactly ONE value — the preferred `finding_uid` when present, else the uuid5 `finding_id` — never both simultaneously; historical relationship values are preserved as-is (§4.3) |

---

## §5 — R-7: Duplicate UID policy (BINDING)

> **R-7 is a binding implementation requirement.** Verbatim from `B3_ID_PHASE_B_REV2_INDEPENDENT_REVIEW.md` §10: *"R-7: add the duplicate-UID defect policy (N-2) to §3.A of the contract."* Restated here as a full contract section and enforced by the gates.

### 5.1 Defect definition

A duplicate `finding_uid` assigned to **two distinct findings** is an **identity-assignment defect**. (By construction, ordinals disambiguate identical code within one group; a duplicate uid across distinct findings can only arise from a collision or an assignment defect.)

### 5.2 Required behavior

1. **Detect** duplicate UIDs within a payload.
2. **Preserve both findings** for diagnostic investigation — never silently merge them.
3. **Never silently accept** the duplicate.
4. Produce an **explicit diagnostic or gate failure**.
5. **Fail G13/B8 acceptance** — a payload carrying a duplicate uid is a failed gate, not a tolerated state.

### 5.3 Required tests (PLANNED — not yet executed)

| # | Planned test | Assertion |
|---|---|---|
| R7-T1 | Two identical UID values on distinct findings | detection fires; both findings preserved; explicit failure/diagnostic produced |
| R7-T2 | Duplicate UID across different files | detected (same policy — file boundaries do not mask it) |
| R7-T3 | Duplicate UID across different rules | detected |
| R7-T4 | Repeated scans with legitimate stable identity | same finding re-scanned → same uid, **NOT flagged** (stability is not duplication) |
| R7-T5 | Duplicate occurrences belonging to one legitimate finding | multiple occurrences of ONE finding share the finding's uid by design — **NOT flagged** |

### 5.4 Duplicate finding identity vs. occurrence multiplicity

These are distinct concepts and MUST NOT be conflated:

| Concept | Meaning | Policy |
|---|---|---|
| **Duplicate finding identity** (defect) | two DISTINCT findings (different rule/file/line/digest/ordinal tuple) carrying the SAME `finding_uid` | R-7: detect, preserve, diagnose, fail G13/B8 |
| **Multiple occurrences of one finding** (legitimate) | one finding with several occurrence records (post-dedup occurrence assembly) sharing the finding's identity | NOT a defect; occurrence membership/counts are governed by the frozen dedup contract (§8) |

---

## §6 — Consumer inventory and migration matrix

Inventoried exactly as reviewed in planning Rev.2 §2 (Tier-1 nine items; Tier-2 twelve includes; exclusions preserved). No consumer path is invented; every path was verified to exist.

### 6.1 Tier 1 — the nine contract-deferred items

| # | File path | Current identifier source | Proposed preferred identifier | Legacy fallback | Caller / data-flow path | Identity domain | Required source change | Required tests | Dependencies | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `reporting/sarif_export.py` (262 L) | `partialFingerprints["primaryLocationLineHash"]` = raw concat `uri:line:rule` (:203-205) | ADD `partialFingerprints["rsecopsxFindingUid/v1"] = finding_uid` | old key retained byte-identical (additive key; no chain) | SARIF artifact consumers; `tools/report_audit.py` B8 context; tests `test_sarif_codeflows.py`, `test_c2_windows_script_rules.py:504`, `test_finding_identity.py::T10` | finding identity (machine surface) | one additive key emission | G3 positive/negative/compat; T10 flip (disclosed); `test_sarif_codeflows.py` additions | Phase A payload (`finding_uid` present) | remove the added key line (additive-only) |
| 2 | `reporting/triage_spa.py` | Python `fid = finding_id or fingerprint` (:85); JS mirror `finding_id \|\| fingerprint \|\| rule:file:line` (:253) | uid-first in BOTH chains: `finding_uid → finding_id → fingerprint → …` | full legacy chain retained verbatim | triage UI SPA payload (presentation consumer) | finding identity | prepend uid in Python + JS chains | chain-order assertions (uid preferred; fingerprint secondary); Python/JS parity | payload uid | revert the two prepends |
| 3 | `reporting/webhook_export.py` | `finding_id` in `_WEBHOOK_FINDING_FIELDS` (:48) — **populated with the uuid5 `finding_id` for every payload finding** (planning Rev.2 F-1 correction; Rev.1 "usually None" claim was WRONG) | ADD `finding_uid` to the field projection | uuid5 `finding_id` field retained unchanged | webhook consumers (additive JSON) | finding identity | additive field + disclosed schema version bump | projection contains uid; uuid5 field unchanged; legacy fields unchanged | payload uid | remove the field from the projection |
| 4 | `reporting/excel_report.py` | Findings sheet positional `#` (`enumerate(start=3)`, :841); NO identity column | ADD `Stable ID` column to `_findings` sheet | positional `#` retained | human consumers; report-parity count tests | finding identity (presentation) | new column | parity counts; column present; row order unchanged vs payload | payload order (canonical) | drop the column (layout tests recomputed) |
| 5 | `reporting/vex_export.py` | document id = `urn:uuid:{uuid.uuid4()}` + `created=now()` (:110) — RANDOM, unlinkable across runs | deterministic `uuid5(NAMESPACE_URL, canonical-findings-digest + release_decision)` document id | n/a — behavior change (document id becomes deterministic; per-vuln CVE ids unchanged; `created` timestamp stays metadata per R-B8) | VEX consumers (release gating) | **document identity** (VEX doc id — distinct from finding identity; finding uids feed the digest input) | deterministic document id | two identical builds → identical document id; different findings → different id; VEX schema validity | canonical findings digest (Phase A sort + uids) | revert to `uuid.uuid4()` (behavior change — isolated in Wave 4 for this reason) |
| 6 | `tools/report_audit.py` | B8 `_check_sast_identity` = (rule_id, file, line) presence only (:206-236) | extend B8 (Rev.3 clarified — Interpretation A): uid format `^b3id1-[0-9a-f]{32}$` checked on **every uid a finding carries**; an absent uid follows the §3.4 absence/fall-through behavior and is **NOT a B8 violation**; a malformed uid is flagged by B8 (never repaired consumer-side); uid == SARIF key when SARIF artifact present (drift flagged both ways); **duplicate-uid detection (R-7)** remains mandatory; residual risk documented: a wholly uid-less NEW artifact passes format/duplicate checks vacuously (mitigated by sole-generator assignment at `core/analyzer.py:1192` + G13/N1–N2c survival tests) | existing checks retained | audit gate (self-audit tooling) | finding identity (audit) | B8 extension | B8 clean on standing `data/outputs` artifacts; negative case (malformed uid) flagged; duplicate uid flagged | payload uid; #1 SARIF key | revert the extension |
| 7 | `scanner/change_intelligence.py` | `_finding_id(finding, index)` (:297-303, called with enumerate index :402): first non-empty of `id → finding_id → rule_id → key`, else `"UNIDENTIFIED_FINDING_%06d" % (index + 1)` | uid-first PREPEND only: `finding_uid → finding_id → id → rule_id → key → "UNIDENTIFIED_FINDING_%06d" % (index + 1)` (C-3; composed per §3.3 precedence with EVERY legacy fallback field and the exact positional formatting retained) | full legacy chain retained byte-verbatim including the positional fallback for legacy inputs | change-lifecycle rows; PR/diff consumers (main.py:6300, post-uid payload) | finding identity | prepend `finding_uid` at the head ONLY — no fallback field removed, no value replaced | 5 cases (C-3): (1) uid-bearing findings use the uid; (2) uuid5 fallback intact; (3) `id`/`rule_id`/`key` fallbacks intact; (4) positional fallback intact for legacy inputs; (5) distinct legacy findings do NOT collapse onto one identifier | payload uid | revert the prepend (chain returns to `id → finding_id → rule_id → key → positional`) |
| 8 | `reporting/pdf_report.py` | no identity column; SCA section sorts by (severity, name, version) (:1664) | optional identity column in SAST tables (**may be deferred again** — explicitly optional) | n/a (presentation-only) | human consumers | finding identity (presentation) | optional column | if implemented: column present, ordering unchanged | payload uid | drop the column |
| 9 | `tests/test_sarif_codeflows.py` | asserts `primaryLocationLineHash` equality between builds (:66) | ADDITIVE assertions: new uid key present and equal across builds | legacy assertions byte-unchanged | SARIF regression guard | finding identity (test) | test-only additions | runs green post-migration; existing asserts untouched | #1 | remove the additive assertions |

**#7 fallback note (C-3):** the draft proposal to replace the positional fallback with a shared `UNRULED` constant is **rejected** — it is a legacy-fallback semantics change (distinct legacy findings would collapse onto one identifier) and is OUT OF Phase B scope; any such change requires separate authorization. Ordering nuance, disclosed: legacy `_finding_id` checks `id` before `finding_id`; the composed chain follows the universal §3.3 precedence (`finding_id` before `id`, consistent with every other consumer chain). This refinement is pinned by case (5) and the G2 matrix; if the owner requires byte-exact legacy intra-order, that is a one-line ordering decision to confirm at authorization — not a silent change.

### 6.2 Tier 2 — repository-discovered passive consumers (twelve includes)

| # | File path | Current identifier source | Proposed preferred identifier | Legacy fallback | Caller / data-flow path | Identity domain | Required source change | Required tests | Dependencies | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `scanner/pr_review_integration.py:16,21` | `finding_id or "UNIDENTIFIED_FINDING"` | uid-first | legacy chain retained | main.py:6333 (post-uid payload) | finding identity | prepend uid | G2 chain assertions (uid preferred; exact fallback value) | payload uid | revert prepend |
| 2 | `scanner/changed_line_security.py:113-124` | `finding_id or id or None` | uid-first | retained | main.py:6303 (post-uid payload) | finding identity | prepend uid | G2 chain assertions | payload uid | revert prepend |
| 3 | `scanner/security_test_generator.py:109-111` | `finding_id or id or FINDING_{i+1:06d}` (positional) | uid-first | positional fallback **retained for legacy inputs** | main.py:6327-class enricher (post-uid payload) | finding identity | prepend uid | G2; no positional ids for uid-bearing findings | payload uid | revert prepend |
| 4 | `scanner/fix_patch_intelligence.py:688` | `_deterministic_finding_id` — prefers existing ids; content-derived fallback (rule+file+location+message); **design precedent only, NOT reusable/unifiable** | prepend uid preference | its own fallback kept | fix-patch row assembly (patch-row domain — distinct entity) | patch-row identity (consumes finding identity at the head) | minimal prepend | G2 minimal | payload uid | revert prepend |
| 5 | `core/attack_graph.py:196,225` | `finding_id or id or ""` | uid-first | retained | `get_attack_paths` (analyzer.py:1215, after uid assignment :1192) | finding identity | prepend uid | G2 | payload uid | revert prepend |
| 6 | `reporting/attack_path_view.py:184` | `finding_id or id or ""` | uid-first | retained | attack-path presentation | finding identity | prepend uid | G2 | payload uid | revert prepend |
| 7 | `core/v11_intelligence.py:47` | consumes `finding_id` | uid rides along once set (**read-only**) | n/a | main.py:4012 (post-uid payload) | finding identity | **no source change** — read-only; documentation + test coverage only | G2 observation | payload uid | n/a |
| 8 | `analysis/dast/correlate.py:285,390,395` | `finding_id` correlation refs | uid rides along (**read-only**) | n/a | main.py:6098 (post-uid payload) | finding identity | **no source change** — read-only | G2 observation | payload uid | n/a |
| 9 | `core/evidence_adapter.py:100-103` | `related_finding_id = _first_nonempty(finding_id → id → fingerprint)` | **uid-first** (`finding_uid → finding_id → id → fingerprint`) — the R-6 change | tail retained (uuid5/id/fingerprint) | evidence qualification/normalization (`core/finding_model.py:99` import; runs with `normalize_finding`/`normalize_payload` flows) | **evidence relationship** (links to finding identity) | prepend uid to the chain | R6-T1..T6; the four linkage-test updates (§4.4) | payload uid | revert the prepend |
| 10 | `accuracy/layer.py:183-186` | `fid = finding_id → group_key → rule\|file\|line` (DUPLICATE-of-earlier verdict) | uid-first | retained; **DUPLICATE verdict semantics unchanged** | main.py:4005 (post-uid payload) | finding identity (verdict keyed on it) | prepend uid | G2; DUPLICATE semantics asserted unchanged | payload uid | revert prepend |
| 11 | `core/finding_model.py` | **GENERATES + STAMPS** uuid5 `finding_id` (`_canonical_finding_id` :16-32 → `normalize_finding` :140; wired `main.py:3870`/`:3956`) | n/a — generator stays byte-unchanged (dual-ID coexistence) | n/a | `normalize_payload` flows (§3.2) | finding identity (uuid5 domain) | **NO generator change** — only (a) preservation test that `normalize_payload` never removes/overwrites `finding_uid`, (b) documentation of dual-ID coexistence (§2) | N1/N2/N3/N4 + R6-T6 | Phase A uid; uuid5 semantics frozen | n/a (no change) |
| 12 | `core/evidence_schema.py:97,111,124,155` | **STORES/propagates** `related_finding_id` (populated by evidence_adapter) | relationship-field handling per §4 — **no schema redefinition** | n/a | evidence record construction/serialization | evidence relationship | **NO schema change** — handled via evidence_adapter chain; test coverage asserts schema tolerance of uid values | R6-T1..T6 | #9 | n/a (no change) |

### 6.3 Reviewed exclusions (preserved verbatim-in-intent, with explanations)

| Excluded item | Reason (reviewed) |
|---|---|
| `analysis/tickets/model.py:81-89,151,219` (`tkt_` keys) | ticket-domain identity — distinct domain (§2.3, prohibition 4); documented, no code change |
| `tools/patch_finding_identity_v4.py`, `v5.py`, `v6.py` | historical non-runtime artifacts (v5 installed the `related_finding_id=finding.get("finding_id")` linkage — Rev.2 review N-3); **v6 contains hardcoded V11 paths — DO NOT EXECUTE**; retained as historical evidence only |
| `tools/patch_abom_ast_alias_resolution.py`, `patch_abom_ast_method_resolution.py` | one-time historical string-patch scripts for `scanner/abom.py` — not runtime consumers |
| `analysis/ufib_brain.py:526` | reads `group_key` for UFIB disposition — group-identity consumer; group semantics frozen (§8) |
| `analysis/validation/parity_gate.py:6,93,166` | derives engine/evidence/group_key — parity-gate derivation unchanged; verify-only in baseline |
| `analysis/repro/bundler.py`, `analysis/repro/fix_validation.py` | internal group_key use — internal grouping, unchanged (but see R6-T5: their `related_finding_id` values pass through untouched) |
| `tools/oracle_gradle.py:245` | `fingerprint` in evidence rows — oracle tooling, different domain |
| `analysis/lock_graph/contract.py:129`, `scanner/dependency_intelligence.py` | graph/edge fingerprints — same name, different identity domain (edges, not findings) |
| `analysis/asm/fingerprint.py` | asset fingerprinting — different domain |
| SBOM / AI-BOM identity (`core/analyzer.py:799-803` pkg fingerprint `md5(name\|cve)`; `analysis/sbom_inventory_engine.py:47`; `scanner/abom.py` dedup tuple; `abom_v2/_v3` local dedup) | content-keyed and already stable; deliberately NOT migrated (uniform `b3id1-` prefixing is a possible later contract, not this one) |
| `reporting/jira_export.py`, `spdx_export.py`, `pr_decoration.py`, `companion_artifacts.py`, `analysis/compare_ai_benchmarks.py` | verified: no finding-identity references — correctly absent |

---

## §7 — SARIF migration

### 7.1 Behavior specification

1. **Additive UID fingerprint:** ADD `results[i].partialFingerprints["rsecopsxFindingUid/v1"] = <finding_uid>`. SARIF 2.1.0 treats `partialFingerprints` as a string map; compliant consumers ignore unknown keys.
2. **Existing UUID5 preservation:** the payload's uuid5 `finding_id` is untouched (§2.5); SARIF gains the uid key without removing or altering any existing identity surface.
3. **`primaryLocationLineHash` byte-identical:** formula AND per-finding values unchanged (`uri:line:ruleId`, `sarif_export.py:203-205`). Only result ORDER was canonicalized in Phase A (already disclosed).
4. **codeFlows preservation:** existing codeFlows output byte-unchanged (G3 carries the explicit codeFlows-unchanged assertion — planning Rev.2 F-5).
5. **No unrelated SARIF schema or behavior changes:** `automationDetails.id`, `properties`, decision properties unchanged.

### 7.2 Tests (PLANNED — not yet executed)

| Class | Planned assertions |
|---|---|
| Positive | new key present on every result; key value == the finding's JSON `finding_uid`; schema-shape assertions hold |
| Negative | malformed uid (no `b3id1-` prefix) → B8 flags the artifact; missing uid on a finding → key absent/absent-value behavior per §3.4 fall-through (never fabricated) |
| Compatibility | old key values byte-identical to pre-migration snapshot (baseline #9); codeFlows byte-identical; results/rules ordering unchanged from Phase A canonical order |
| Test-impact (disclosed) | `tests/test_finding_identity.py::test_t10` flips from ABSENCE pin to PRESENCE pin (in-scope disclosed change; the assertion INVERTS with the migration, both directions pinned); `tests/test_sarif_codeflows.py` gains additive uid-key assertions, legacy asserts byte-unchanged |

---

## §8 — Deduplication invariance

### 8.1 Frozen behaviors (Phase B must not alter any of these)

`deduplicate()` (L1/L2), `group_findings()`, `root_key`, `_root_cause_key`, engine_priority, confidence ranks: **byte-unchanged**. Membership, survivor selection, and occurrence assembly are frozen. The introduction of UID metadata must not silently alter deduplication behavior. Any dedup-behavior change requires its own contract.

### 8.2 Explicit acceptance requirements

| # | Requirement | Acceptance criterion |
|---|---|---|
| 1 | Dedup membership | the SET of findings surviving dedup is identical pre/post Phase B on every standing fixture |
| 2 | Survivor selection | survivor tuple `(rule_id, file, line)` + representative snippet identical (baseline #10 diff empty) |
| 3 | Occurrence membership | occurrence records attached to each finding identical |
| 4 | Occurrence counts | per-finding occurrence counts identical |
| 5 | Existing severity grouping | `group_by_severity` buckets identical (within-bucket order already canonical from Phase A) |
| 6 | Existing group identity behavior | `root_key`/`group_key` formulas and values byte-identical (G4 golden diff) |

### 8.3 Baseline comparison and evidence

- Baseline procedure #10 (§9) captures, for each standing fixture: `deduplicate()` survivors `(rule_id,file,line)` + occurrences + representative snippets. Post-implementation diff MUST be empty.
- Evidence artifacts: `audit_output/b3id_phase_b_baseline/10_dedup_survivors.json` (pre/post pair) + G12 run record.
- Comparison granularity: survivor TUPLES + occurrences + representative snippets — NOT whole-report byte comparison (byte-level variance comes only from the disclosed additive uid fields and `detected_at`).

---

## §9 — Baseline capture

**Purpose:** the 14-procedure baseline defined in planning Rev.2 §4. **The baseline MUST be captured before Phase B source changes. It is NOT executed during contract preparation** (this contract is documentation-only).

**Capture location:** `audit_output/b3id_phase_b_baseline/`. Run against the working tree as accepted (`aa4e2be` + Phase A files).

| # | Capture | Exact command / procedure | Required artifacts / notes |
|---|---|---|---|
| 1 | Tool versions | `python --version && python -m pytest --version` | record verbatim |
| 2 | Full totals + failure node IDs + **tracebacks** (`--tb=no` REMOVED per R-3/F-3) | summary: `python -m pytest -q -rf > audit_output/b3id_phase_b_baseline/02_failure_summary.log 2>&1`; tracebacks: `python -m pytest -q --tb=short -rf > audit_output/b3id_phase_b_baseline/02_failures_short_tb.log 2>&1` (stdout+stderr captured, correct redirection order — C-7) | TWO separate, reproducible artifacts: failure-node-ID summary AND a short-traceback log (a console excerpt may be generated separately; it is NOT the artifact). **Record the ACTUAL pass/fail/skip counts + failure node IDs + tracebacks from the exact captured repository state** — no approximate historical count is an acceptance criterion (C-8); any variance is compared with the captured baseline and classified by evidence. Background execution, timeout 3000000 |
| 3 | **Full skip identities + reasons** | `python -m pytest -q -rs > audit_output/b3id_phase_b_baseline/03_skip_identities.log 2>&1` — the **complete** `pytest -q -rs` output is persisted to the evidence file (all skip node identities + reasons); a console summary (e.g. `tail -120`) may be generated separately but is NOT the evidence artifact (C-6) | complete `-rs` output stored as the persistent evidence artifact; **skip node IDs and reasons captured in full** — closes N-6 prospectively (first-ever capture; historical Phase A skip identities remain `NOT ESTABLISHED` forever by evidence limitation) |
| 4 | Protected-file hashes | `python -c "import hashlib;[print(f,hashlib.sha256(open(f,'rb').read()).hexdigest()) for f in ['data/.vuln_cache.json','audit_output/SAST_OVERNIGHT_EXECUTION_REPORT.md']]"` | protected-file hashes recorded; re-verify after implementation |
| 5 | Repeated-scan comparison | twice: `sast.scan_directory(tests/vuln-test-corpus subset)` → build payload → dump sorted `(rule_id,file,line,finding_uid)` list; diff | expect byte-identical |
| 6 | Worker-count comparison | same with `workers=1` vs `workers=4` | expect identical sequences |
| 7 | Cross-CWD comparison | same from two CWDs (`monkeypatch.chdir` harness exists in T4) | expect identical |
| 8 | Cross-engine comparison | `scan_directory` (sast) vs `rust_engine.scan_directory` on the same fixture → payload uids | rust path lacks S1 (pre-existing, disclosed); record survivor differences as baseline FACTS, not regressions |
| 9 | SARIF output comparison | `build_sarif(payload)` pre-implementation → snapshot `partialFingerprints` per result | post-implementation: old key values identical; new key added |
| 10 | Dedup membership + survivor comparison | for each standing fixture: `deduplicate()` survivors `(rule_id,file,line)` + occurrences + representative snippets | expect byte-identical (§8) |
| 11 | Full vs grouped payload parity | `payload["findings"]` rows vs `payload["grouped"]` bucket rows: same multiset, buckets strictly ordered | expect equal |
| 12 | **Git-state snapshot** (R-3) | record: `git rev-parse HEAD`, `git branch --show-current`, `git status --short` (staged must be empty), `git stash list`, and the list of relevant untracked files (Phase A code files + B3-ID documents) | baseline is INVALID unless captured against the exact recorded state (HEAD + branch recorded) |
| 13 | **Evidence paths + reproduction instructions** (R-3) | every capture writes to `audit_output/b3id_phase_b_baseline/<nn>_<name>.txt\|log\|json`; a `REPRODUCE.md` in that directory lists each command verbatim, the working directory, and environment caveats | any auditor can re-derive every artifact from REPRODUCE.md |
| 14 | **Environment + execution parameters + timing caveats** (R-3) | record `python --version`, `pip freeze` (dependency versions), CPU/core count, relevant environment variables and execution parameters | state the CPU/thread-serialization rule: **no concurrent heavy jobs during any pytest run** — `test_redos_budget.py::test_fr3_s2_one_spinner_thread_envelope` is timing-sensitive (R-FR3-2 environmental class) and must never run alongside other load |

**Failure-identity requirement (§2 of the table):** failure identities AND their tracebacks are captured — sufficient to identify and compare failures across future runs. Exact pass/fail/skip counts recorded in every run artifact.

---

## §10 — Implementation waves and dependency order

The four-wave **risk-monotonic** order from Rev.2 §6 is preserved: every wave changes strictly more visible behavior than the previous; each is gated by the baseline comparisons; a failure in any wave cannot contaminate earlier waves. **Wave 4 must not be moved earlier without a documented technical justification and owner approval.**

### Wave 1 — machine-readable identity surfaces (zero legacy change)

- **Scope:** purely additive emissions; consumers gain the uid; nothing existing changes.
- **Prerequisites:** baseline captured and accepted (§9); this contract approved.
- **Modified-file candidates:** `reporting/sarif_export.py` (#1), `tools/report_audit.py` (#6), `reporting/webhook_export.py` (#3); tests: `tests/test_sarif_codeflows.py` additions (#9), `tests/test_finding_identity.py` T10 update (disclosed), new `tests/test_finding_identity_phase_b.py` (Wave-1 portion: G1/G3/G8).
- **Tests:** G1, G3, G8 positive/negative/compat; T10 flip; B8 clean + malformed-uid negative; webhook projection assertions.
- **Dependencies:** Phase A payload (`finding_uid` present) — #6 depends on #1's SARIF key.
- **Acceptance evidence:** `baseline/05_repeat_scan.json`, `baseline/09_sarif_snapshot.json`, `baseline/g8_cross_engine.json`, Wave-1 gate run record.
- **Stop conditions:** G1 any uid change on unchanged input; G3 old-key/codeFlows change; B8 non-actionable failures → STOP, written disposition before any further wave.
- **Rollback:** each change additive and independently revertible (remove added key/field/extension lines).

### Wave 2 — preference and propagation chains

- **Scope:** one-line uid-preference insertions with retained fallbacks; the R-6 evidence-chain prepend; the R-7 detection wiring; disclosed linkage-test updates.
- **Prerequisites:** Wave 1 green.
- **Modified-file candidates:** `reporting/triage_spa.py` (#2), `core/evidence_adapter.py` (#9 of Tier-2), `accuracy/layer.py` (#10), `scanner/changed_line_security.py` (#2 T2), `scanner/change_intelligence.py` (#7), `scanner/pr_review_integration.py` (#1 T2), `scanner/security_test_generator.py` (#3 T2), `scanner/fix_patch_intelligence.py` (#4 T2), `core/attack_graph.py` (#5 T2), `reporting/attack_path_view.py` (#6 T2). Read-only (no source change, test coverage only): `core/v11_intelligence.py`, `analysis/dast/correlate.py`, `core/finding_model.py`, `core/evidence_schema.py`. Tests: four linkage-test updates (§4.4, disclosed), R6-T1..T6, R7-T1..T5, G2/G4/G5/G7/G9/G10/G12/G13, N1–N7 + N2b/N2c/N7b.
- **Tests:** per-consumer G2 resolution matrix; R-6 relationship tests; R-7 duplicate tests; G13 normalization N1–N7 + N2b/N2c/N7b; dedup invariance G4/G5/G7/G12.
- **Dependencies:** no cross-file ordering constraints among chain consumers; #9 (evidence_adapter) drives the linkage-test updates.
- **Acceptance evidence:** `baseline/g2_consumer_matrix.json`, `baseline/g5_separation.json`, `baseline/g9_degenerate.json`, `baseline/g13_normalization.json`, R-6/R-7 run records.
- **Stop conditions:** ANY consumer fabricating or dropping a legacy field; group SET/representative change (§8 violation); uid destruction/loss at ANY of the four normalize sites (§3.2; Phase A regression); duplicate-uid defect not detected → STOP.
- **Rollback:** per-file prepend reverts; wave isolation ensures Wave-1 artifacts unaffected.

### Wave 3 — presentation/report consumers

- **Scope:** human-facing surfaces only.
- **Prerequisites:** Wave 2 green.
- **Modified-file candidates:** `reporting/excel_report.py` (#4), `reporting/pdf_report.py` (#8, optional — may be deferred again with disclosure).
- **Tests:** parity counts; new column present; row order unchanged vs payload; layout parity recomputed.
- **Dependencies:** payload order (canonical, from Phase A).
- **Acceptance evidence:** `baseline/g11_report_diff.txt` (Excel row order), parity run record.
- **Stop conditions:** row-order or count divergence on identical input → STOP.
- **Rollback:** drop the added column(s); layout tests recomputed.

### Wave 4 — VEX behavior changes (LAST; the only behavior-changing item)

- **Scope:** deterministic VEX document id (§6.1 #5).
- **Prerequisites:** Waves 1–3 green; owner re-confirmation of the behavior change.
- **Modified-file candidates:** `reporting/vex_export.py` (#5). Tests: two identical builds → identical document id; different findings → different id; VEX schema validity.
- **Dependencies:** canonical findings digest (Phase A sort + uids).
- **Acceptance evidence:** VEX determinism run record + schema validation artifact.
- **Stop conditions:** schema invalidity; identical builds producing different ids; different findings producing identical ids → STOP.
- **Rollback:** revert to `uuid.uuid4()` (isolated item; the revert restores prior random behavior exactly).
- **Isolation rule:** do NOT move Wave 4 earlier without a documented technical justification and owner approval (risk-monotonic order).

---

## §11 — Acceptance gates

**Status of every test in this section: PLANNED — not yet executed.** All gates and tests may be executed only under a separately authorized implementation task. G1–G13 carry forward the approved planning gate set with the standardized attributes (planning Rev.2 §5); N1–N7 (with C-1/C-5 extensions N2b/N2c/N7b) are the G13 normalization-flow tests.

### 11.1 Gate register

#### G1 — stable UIDs
- **Preconditions:** baseline #5/#6 captured.
- **Procedure:** run the two-scan comparison script (§9 #5, #6).
- **Positive cases:** standing corpus scan → uid multiset equal across two runs.
- **Negative cases:** perturbed tree → changed uid only for the changed finding.
- **Regression cases:** standing-corpus re-run after EACH wave.
- **Expected outcome:** multiset identical for identical input; diff confined to edits.
- **Evidence artifact:** `baseline/05_repeat_scan.json`.
- **Exact pass criteria:** identical uid multiset on identical input; every uid delta maps to a source edit.
- **Stop condition:** any uid change on unchanged input → STOP, report, no further wave.

#### G2 — UID propagation
- **Preconditions:** Phase A payload fixture.
- **Procedure:** per-consumer resolution test (new `tests/test_finding_identity_phase_b.py`).
- **Positive cases:** every Tier-1/Tier-2 consumer output carries uid where input has one.
- **Negative cases:** feed legacy finding (no uid) → consumer falls back, never crashes, never fabricates; exact fallback value asserted (R-B10 observability); for #7: uuid5/`id`/`rule_id`/`key`/positional fallbacks each exercised and distinct legacy findings must NOT collapse onto one identifier (shared-constant collapse prohibited — C-3).
- **Regression cases:** re-run after Waves 1–2.
- **Expected outcome:** uid preferred; fallback chain intact; no consumer generates `b3id1-` values (N5).
- **Evidence artifact:** `baseline/g2_consumer_matrix.json`.
- **Exact pass criteria:** uid present in every consumer output for uid-bearing inputs; exact fallback values match the documented chains; zero fabricated uids.
- **Stop condition:** ANY consumer fabricating or dropping a legacy field → STOP.

#### G3 — SARIF compatibility
- **Preconditions:** SARIF snapshot (baseline #9).
- **Procedure:** build_sarif diff old-key vs new-key.
- **Positive cases:** uid key present + equals JSON uid; schema-shaped.
- **Negative cases:** malformed uid (no `b3id1-` prefix) → B8 flags.
- **Regression cases:** `test_sarif_codeflows` + T10 suites post-Wave-1.
- **Expected outcome:** new key present; old key + codeFlows byte-identical.
- **Evidence artifact:** `baseline/09_sarif_snapshot.json`.
- **Exact pass criteria:** new key present on every uid-bearing result; `primaryLocationLineHash` values byte-identical to snapshot; codeFlows byte-identical.
- **Stop condition:** old-key value change or codeFlows change → STOP.

#### G4 — group-key consistency
- **Preconditions:** baseline #10 dedup capture.
- **Procedure:** group_key golden diff on standing fixtures.
- **Positive cases:** group_key values identical pre/post Phase B.
- **Negative cases:** mutated group_key string → flagged.
- **Regression cases:** post-Wave-2 re-run.
- **Expected outcome:** byte-identical group_keys.
- **Evidence artifact:** `baseline/10_dedup_survivors.json`.
- **Exact pass criteria:** zero group_key diffs across standing fixtures.
- **Stop condition:** any group_key mutation → STOP (§8 violation).

#### G5 — finding/group separation
- **Preconditions:** G4 pass.
- **Procedure:** uid-vs-group-key separation assert; grouping invariant check.
- **Positive cases:** finding uid ≠ group key for every finding; grouping output invariant.
- **Negative cases:** n/a (separation is structural).
- **Regression cases:** post-Wave-2.
- **Expected outcome:** separation asserted; group SET + representatives unchanged.
- **Evidence artifact:** `baseline/g5_separation.json`.
- **Exact pass criteria:** separation holds for every finding; group SET and representatives unchanged vs baseline #10.
- **Stop condition:** group SET or representative change → STOP (§8 violation).

#### G6 — rename ambiguity (policy gate)
- **Preconditions:** policy documentation only.
- **Procedure:** verify no rename_map emission anywhere in the implementation.
- **Positive cases:** renames change uids (L3 stands); no matching logic exists.
- **Negative cases:** two identical copies post-rename → NO match claimed (no code claims any).
- **Regression cases:** n/a (no code).
- **Expected outcome:** no rename-matching code exists in Phase B.
- **Evidence artifact:** this contract §13 + planning §3.D reference.
- **Exact pass criteria:** repository grep confirms no rename_map/rename-matching emission.
- **Stop condition:** ANY rename-matching code appearing in Phase B → out-of-scope violation, STOP.

#### G7 — duplicate findings (ordinal semantics)
- **Preconditions:** Phase A T6 pins.
- **Procedure:** T6 semantics re-run.
- **Positive cases:** identical code twice → ordinals 0/1, distinct uids.
- **Negative cases:** insertion-above re-bind → documented behavior asserted (Phase A N-2).
- **Regression cases:** post-Wave-2.
- **Expected outcome:** T6 semantics preserved.
- **Evidence artifact:** Phase A test output.
- **Exact pass criteria:** Phase A T6 pins hold byte-identical.
- **Stop condition:** pin break → STOP (identity contract violation).

#### G8 — cross-engine
- **Preconditions:** dual-engine fixture.
- **Procedure:** sast+taint uid comparison in SARIF + JSON.
- **Positive cases:** sast + taint at same location → distinct stable uids in SARIF + JSON.
- **Negative cases:** missing engine field → `"unknown"` token.
- **Regression cases:** post-Wave-1.
- **Expected outcome:** both artifacts agree.
- **Evidence artifact:** `baseline/g8_cross_engine.json`.
- **Exact pass criteria:** distinct stable uids; SARIF uid key == JSON uid for every cross-engine finding.
- **Stop condition:** engine collapse or instability → STOP.

#### G9 — missing identity evidence
- **Preconditions:** degenerate findings fixture.
- **Procedure:** UNRULED / empty-snippet uid derivation.
- **Positive cases:** finding without rule_id/vuln_type/title → `UNRULED` token uid.
- **Negative cases:** empty snippet → `sha256("")` digest uid.
- **Regression cases:** post-Wave-2.
- **Expected outcome:** no crash; deterministic.
- **Evidence artifact:** `baseline/g9_degenerate.json`.
- **Exact pass criteria:** deterministic tokens across repeated runs; no exceptions.
- **Stop condition:** crash or nondeterminism → STOP.

#### G10 — legacy-field compatibility
- **Preconditions:** golden formulas (Phase A T9).
- **Procedure:** fingerprint/root_key/group_key golden diff.
- **Positive cases:** formulas byte-identical on fixed fixtures.
- **Negative cases:** legacy-only consumer fed new payload → resolves via fallback.
- **Regression cases:** post- EVERY wave.
- **Expected outcome:** formulas byte-identical.
- **Evidence artifact:** `baseline/g10_legacy_golden.json`.
- **Exact pass criteria:** zero diffs in all legacy identity formulas/values.
- **Stop condition:** ANY formula change → STOP (§8/legacy-policy violation).

#### G11 — deterministic reports
- **Preconditions:** canonical payload builds.
- **Procedure:** two-build diff (findings/grouped/SARIF/Excel).
- **Positive cases:** two payload builds → identical (findings, grouped, SARIF, Excel row order).
- **Negative cases:** shuffled input → same output.
- **Regression cases:** post- EACH wave.
- **Expected outcome:** byte-identical modulo `detected_at`.
- **Evidence artifact:** `baseline/g11_report_diff.txt`.
- **Exact pass criteria:** zero diffs modulo `detected_at`; worker-count (#6) and file-order determinism included.
- **Stop condition:** row-order or uid divergence on identical input → STOP.

#### G12 — dedup survivors
- **Preconditions:** baseline #10.
- **Procedure:** dedup survivor tuple + occurrence diff.
- **Positive cases:** baseline procedure #10 diff = empty.
- **Negative cases:** n/a.
- **Regression cases:** post- EACH wave.
- **Expected outcome:** membership + survivors + occurrences unchanged (§8).
- **Evidence artifact:** `baseline/10_dedup_survivors.json`.
- **Exact pass criteria:** zero diff on survivor tuples, occurrence membership, occurrence counts, representative snippets.
- **Stop condition:** survivor/membership change → STOP (§8 violation).

#### G13 — normalization-flow preservation + UID integrity (contains N1–N7 + N2b/N2c/N7b + R-7 detection)
- **Preconditions:** all four observed `normalize_payload` sites with stage semantics per §3.2 — pre-UID `main.py:3870`; post-UID `main.py:3956`, `:3976`, `:1694-1695`.
- **Procedure:** N1–N7 + N2b/N2c/N7b normalization-flow tests (below) + R7-T1..T5 duplicate-uid tests (§5.3).
- **Positive cases:** N1: correct UUID5 normalization + INCOMING uid preserved at :3870 (no generated uid required at this stage); N2/N2b/N2c: generated `finding_uid` byte-identical at each post-UID site; uuid5 unchanged; determinism; no consumer generation; conflict policy; constrained line-shift distinction (N7) + ordinal-rebinding disclosure (N7b).
- **Negative cases:** incoming uid destroyed at :3870; generated uid lost at ANY post-UID site (:3956, :3976, :1694-1695); duplicate uid not detected (R-7).
- **Regression cases:** post-Wave-2.
- **Expected outcome:** uuid5 correct at the pre-UID site; uid byte-identical through every post-UID normalize pass; no uid fabrication anywhere; duplicates detected and failed.
- **Evidence artifact:** `baseline/g13_normalization.json`.
- **Exact pass criteria:** N1–N7 + N2b/N2c/N7b all pass; R7-T1..T5 all pass; no uid destruction/loss at any of the four sites; duplicate uid → explicit failure (G13/B8).
- **Stop condition:** incoming-uid destruction at `:3870` or uid loss at ANY of `:3956`/`:3976`/`:1694-1695` → STOP (Phase A regression); duplicate-uid defect tolerated → STOP (R-7 violation).

### 11.2 N1–N7 normalization-flow tests, with C-1/C-5 extensions N2b/N2c/N7b (G13 body; PLANNED — not yet executed)

| # | Planned test (normalization sites per §3.2) | Assertion |
|---|---|---|
| N1 | **Pre-UID** normalization (`main.py:3870`, per-finding pre-dedup — runs BEFORE uid assignment at `core/analyzer.py:1192`): verify UUID5 normalization and that any existing INCOMING `finding_uid` is not destroyed; a UID is NOT required to have been generated yet | uuid5 stamped correctly; incoming uid (if present on the raw finding) byte-identical before/after; no uid fabrication |
| N2 | **Post-UID** normalization (`main.py:3956`, post-payload — after uid assignment): verify actual B3-ID UID preservation | `finding_uid` byte-identical before/after |
| N2b | Post-UID normalization at `main.py:3976` (after `_apply_iac_metadata`) — same UID-preservation contract as N2 | `finding_uid` byte-identical before/after |
| N2c | Post-UID normalization at `main.py:1694-1695` (inside `_final_report_integrity_pass`, called at `main.py:5734`) — same UID-preservation contract as N2 | `finding_uid` byte-identical before/after |
| N3 | Existing uuid5 `finding_id` remains unchanged in meaning and is NOT overwritten by Phase B | uuid5 value byte-identical; format asserted; no b3id token in the field |
| N4 | Repeated normalization is deterministic for unchanged inputs | two `normalize_payload` passes → identical finding dicts |
| N5 | Missing uids are not independently generated by consumers | consumer fed a uid-less finding emits no `b3id1-` value anywhere in its output |
| N6 | Conflicting identifiers follow the documented policy | uid wins the chain; uuid5 retained on the finding; nothing deleted |
| N7 | **Constrained** line-shift test (C-5): blank lines inserted above the vulnerable line in a fixture where the B3-ID identity tuple (engine/rule/canonical_path/code_digest) and the ordinal assignment remain stable | uuid5 `finding_id` CHANGES (line-anchored seed changed) while `finding_uid` is UNCHANGED — both asserted. B3-ID stability holds ONLY under the stated precondition (Phase A identity inputs + ordinal stable); unconditional line-shift stability is NOT promised |
| N7b | Separate ordinal-rebinding limitation assertion (C-5): an indistinguishable duplicate inserted ABOVE an existing instance | uid VALUES re-bind across instances exactly as disclosed by Phase A limitation N-2 — asserted as documented behavior; Phase A behavior unchanged |

### 11.3 Required coverage map (every mandated item bound to a gate)

| Mandated item | Gate(s) |
|---|---|
| All four normalization sites — pre-UID `:3870` (C-1 stage semantics) + post-UID `:3956`/`:3976`/`:1694-1695` | G13 (N1, N2, N2b, N2c) |
| UUID5 preservation | G13 (N3, N4, N6) + G10 |
| UID stability across line shifts (constrained — C-5) + ordinal-rebinding disclosure | G13 (N7, N7b) + G1 (perturbed-tree case) |
| Historical relationship handling — value preservation + new uid-preferred links; reference RESOLUTION remains OPEN (C-2) | G2 + R6-T1..T6 (§4.6); §4.3 |
| R-6 linkage-test migration | §4.4 disclosed test updates + R6-T1..T6; acceptance evidence per §4.4 |
| R-7 duplicate UID detection | G13 (R7-T1..T5) + B8 (Tier-1 #6) |
| SARIF compatibility | G3 (positive/negative/compat) + G8 |
| Deduplication invariance | G4, G5, G7, G12 |
| Worker-count determinism | G11 (baseline #6) + G1 |
| File-order determinism | G11 (baseline #5/#7) + G1 |
| Legacy fallback behavior | G2 (negative cases) + G10 |

### 11.4 Universal gate rules

Gates run in order after each wave; a STOP condition halts Phase B and requires a written disposition before any further wave; every gate's evidence artifact lands in `audit_output/b3id_phase_b_baseline/`. **Acceptance gate for Phase B implementation:** G1–G13 green; full regression with zero new failures and baseline failure identities preserved (± the classified R-FR3-2 flake); skip identities match the newly captured `-rs` baseline (closing N-6); B8 clean on standing artifacts; independent review before FF; no push. **All tests in this section are PLANNED until executed under separately authorized implementation.**

---

## §12 — Risk and rollback register

R-B1..R-B12 carried forward from planning Rev.2 §6 (extended to full attribute format: impact / likelihood / mitigation / detection / rollback / owner decision). R-B13..R-B15 added per the contract mandate.

| ID | Risk | Impact | Likelihood | Mitigation | Detection | Rollback | Owner decision required |
|---|---|---|---|---|---|---|---|
| R-B1 | SARIF consumer chokes on unknown partialFingerprints key | Low (ignored by compliant consumers) | Low | SARIF 2.1.0 string-map semantics; additive; old key untouched | G3 compatibility tests; B8 on standing artifacts | remove the added key (Wave-1 additive revert) | none beyond Wave-1 approval |
| R-B2 | Excel column shift breaks column-index readers | Low-Med (layout consumers) | Low | repo search found no positional readers; layout-parity tests recomputed | G11 Excel row/column parity | drop the column (Wave-3 revert) | approve layout-test recomputation |
| R-B3 | VEX id change breaks hypothetical uuid-assuming consumers | Low (correlation was impossible before — uuid4 random) | Low | disclosed behavior change; cross-run linkability is an improvement | VEX determinism + schema tests (Wave-4) | revert to `uuid.uuid4()` | approve the Wave-4 behavior change explicitly |
| R-B4 | T10 pin flip treated as test-weakening | Medium (process integrity) | Medium | disclosed in-scope change; the assertion INVERTS with the migration, both directions pinned | §7.2 disclosure record; independent review | revert the pin flip and re-plan | approve the disclosed test change |
| R-B5 | Tier-2 chain insertions change consumer outputs (ids appear where None/UNIDENTIFIED was) | Medium (output drift) | Medium | additive-only; each consumer keeps fallbacks; per-consumer tests G2 | G2 matrix; downstream report diffs | revert the prepend(s) | accept per-consumer output deltas |
| R-B6 | Group/dedup semantics accidentally touched | High (if hit — report correctness) | Low | §8 freeze + G4/G5/G12 comparisons against captured baseline | baseline #10 diffs; gate STOPs | revert offending wave; baseline re-validation | any dedup change requires its own contract |
| R-B7 | rust-engine path lacks S1 (pre-existing) | Low | n/a (pre-existing) | baseline procedure #8 records it as a fact; separate fix if ever authorized | baseline #8 record | n/a | decide on a separate rust-S1 fix (out of Phase B scope) |
| R-B8 | `created` field of VEX still `now()` | Low (timestamp metadata only) | n/a | only document ID becomes deterministic; timestamps remain metadata | VEX tests pin document id only | n/a | none |
| R-B9 | **Conflicting identity fields** — every payload finding carries BOTH uuid5 `finding_id` (line-anchored) AND `finding_uid` (line-free); a consumer picking the wrong one produces line-shift-unstable ids | Medium (correlation churn across scans) | High (universal coexistence) | §2.6 preference policy; §3.3 chain; §2.5 prohibitions 1-2 | G2 consumer matrix + G13/N6 conflict-policy test | revert the chain prepend; policy documentation stands | confirm the precedence policy (uid first) before Wave 2 |
| R-B10 | **Legacy fallback masking incomplete migration** — a consumer silently falling back to uuid5/positional ids hides a missed uid-preference insertion | Medium (undetected partial migration) | Medium | G2 asserts uid-preferred resolution AND the exact fallback value per consumer | G2 negative cases; consumer-matrix evidence artifact | n/a (detection-first; fix by completing migration) | accept per-consumer fallback matrices as migration-completion proof |
| R-B11 | **Shared-fixture / shared-implementation defect** — all consumer tests built from one synthetic generator mask a generator bug across every test | Medium (false green) | Low | G2 uses per-consumer fixtures mirroring REAL payload findings (post-`normalize_payload` shape, uuid5+uid both present); G13 uses the real `main.py` flows | cross-check G2 fixtures against a real `data/outputs` payload | n/a | approve fixture realism criteria |
| R-B12 | **Newly discovered consumer ordering** — a Phase B consumer added later sorts by a non-stable key, reintroducing file-order nondeterminism | Medium (determinism regression) | Low | canonical-sort invariant (Phase A S2) + G11 row-order diff after EVERY wave; new consumers must reuse `sort_key`/stable sorts | G11 + baseline #5/#6 re-runs | revert the offending consumer change | require determinism sign-off for any post-plan consumer addition |
| R-B13 | **Duplicate UID assignment** — two distinct findings carrying the same uid (collision or assignment defect) | Medium (identity corruption; consumer mis-linkage) | Very Low (128-bit + ordinal construction makes it a defect signal, not a probability) | R-7 policy (§5): detect, preserve both, never merge/accept silently, fail G13/B8 | G13 R7-T1..T5; B8 duplicate check | fix the assignment defect at its source; both findings preserved for diagnosis | approve the R-7 defect policy (binding) |
| R-B14 | **Historical UUID5 relationship handling** — historical records carry uuid5 references while new records carry uids; NO in-repo resolver/alias lookup exists (§4.3), so cross-version reference RESOLUTION is unproven | Medium (provenance correlation gap) | Medium (any mixed-version evidence corpus) | producer-side: chain tail unchanged; historical VALUES preserved byte-identical (R6-T2/T3); resolution left explicitly OPEN — any future resolver is a separate authorization | R6-T2/T3 value-preservation assertions; four linkage-test compatibility assertions | revert the evidence_adapter prepend (values return to uuid5-domain) | acknowledge the resolution-OPEN status; authorize any future resolver separately (binding R-6 acceptance) |
| R-B15 | **Group-key and finding-identity confusion** — a consumer treating `group_key` values (or `related_finding_id` group_key-derived values) as finding identifiers | Medium (mis-linkage across findings) | Low | §2 prohibitions; §8 group freeze; R6-T5 pins group_key-derived relationship values pass through untouched | G5 separation asserts; R6-T5 | revert the offending consumer change | approve the domain-separation policy |

---

## §13 — File-level implementation boundaries

Scope is exactly the reviewed inventory (§6). **No source scope expansion without a documented review and owner authorization.**

### 13.1 Planned source modifications

`reporting/sarif_export.py`, `tools/report_audit.py`, `reporting/webhook_export.py`, `reporting/triage_spa.py`, `core/evidence_adapter.py`, `accuracy/layer.py`, `scanner/changed_line_security.py`, `scanner/change_intelligence.py`, `scanner/pr_review_integration.py`, `scanner/security_test_generator.py`, `scanner/fix_patch_intelligence.py`, `core/attack_graph.py`, `reporting/attack_path_view.py`, `reporting/excel_report.py`, `reporting/pdf_report.py` (optional), `reporting/vex_export.py` (Wave 4 only).

### 13.2 Planned test modifications

- NEW `tests/test_finding_identity_phase_b.py` (G1–G13 coverage, R6-T1..T6, R7-T1..T5, N1–N7 + N2b/N2c/N7b).
- `tests/test_finding_identity.py` — T10 pin flip (ABSENCE → PRESENCE; disclosed in-scope change).
- `tests/test_sarif_codeflows.py` — additive uid-key assertions.
- Four linkage tests (§4.4) — disclosed strengthening updates (uid-preferred case added; uuid5 compatibility retained).

### 13.3 Read-only includes (no source change; test/documentation coverage only)

`core/finding_model.py` (uuid5 generator byte-unchanged; preservation tests + dual-ID documentation), `core/evidence_schema.py` (no schema redefinition; tolerance tests), `core/v11_intelligence.py`, `analysis/dast/correlate.py` (uid rides along; G2 observation only).

### 13.4 Documentation-only artifacts

This contract; the Phase B implementation report (future); independent review records (future); `audit_output/b3id_phase_b_baseline/REPRODUCE.md` + capture artifacts (baseline step, separately authorized).

### 13.5 Historical non-runtime scripts (never execute; retained as evidence)

`tools/patch_finding_identity_v4.py`, `tools/patch_finding_identity_v5.py` (installed the original `related_finding_id=finding.get("finding_id")` linkage — Rev.2 review N-3), `tools/patch_finding_identity_v6.py` (**hardcoded `D:\Data\Code test\R-SecOpsX_V11` paths — DO NOT EXECUTE**), `tools/patch_abom_ast_alias_resolution.py`, `tools/patch_abom_ast_method_resolution.py`.

### 13.6 Explicit exclusions

All items in §6.3 plus the frozen set (§1.4): `core/finding_identity.py`, `core/deduplicator.py`, `core/analyzer.py` dedup logic, `scanner/sast.py` grouping, engine `group_key` producers, `analysis/ufib_brain.py`, `analysis/validation/parity_gate.py`, repro modules, SBOM/AI-BOM identity schemes.

---

## §14 — Authorization and stop conditions

**THIS CONTRACT IS A PREPARATION ARTIFACT AND DOES NOT ITSELF AUTHORIZE IMPLEMENTATION.**

Implementation may begin only after ALL of the following:

1. Owner review and approval of this contract.
2. Explicit acceptance of binding conditions **R-6** (§4) and **R-7** (§5).
3. Confirmation of implementation scope and file inventory (§6, §13).
4. Authorization to capture the fresh baseline (§9) — a separate step, NOT performed during contract preparation.
5. Baseline review and acceptance.
6. **Separate explicit owner authorization to begin coding.**

Additional standing stop rules: any gate STOP (§11) halts the wave sequence pending a written disposition; Wave 4 must not be moved earlier without documented technical justification and owner approval; no commit/push without separate authorization; independent review before any FF; V11 is never accessed.

---

## §15 — Traceability matrix

Status vocabulary: `RESOLVED` (documented resolution evidence exists in the inputs); `BINDING` (enforcement required by this contract; execution evidence OPEN); `OPEN` (evidence not yet produced — no resolution claimed); `PRESERVED` (decision carried unchanged).

| Origin item | Requirement / decision | Resolution path | Contract section | Status |
|---|---|---|---|---|
| Phase A contract L1 | whitespace-policy conflation class | disclosed + pinned (N6 class) | §2.1 (frozen), §12 R-B6 ref | PRESERVED |
| Phase A contract L2 | casefold collapse | disclosed | §2.1 | PRESERVED |
| Phase A contract L3 | renames change uids | mandated non-goal | G6, §1.4 | PRESERVED |
| Phase A contract L4 / review N-4 | lexical symlinks | disclosed + evidence-backed | §2.1 | PRESERVED |
| Phase A contract L5 | engine snippet sensitivity | disclosed | §2.1 | PRESERVED |
| Phase A contract L6 | token reflow | disclosed (P1x pin) | §2.1 | PRESERVED |
| Phase A contract L7 | intentional row-order change | disclosed | §11 G11 | PRESERVED |
| Phase A contract L8 | `detected_at` byte-instability | disclosed (out of scope) | §8.3 | PRESERVED |
| Phase A contract L9 | `|`-free token assertion | asserted at assignment | §2.1 | PRESERVED |
| Phase A review N-1 | NFC/NFD filename forms | documented limitation | §2.1 (carried in Phase A acceptance) | PRESERVED |
| Phase A review N-2 | ordinal positional re-bind | documented; no continuity promised | G7 | PRESERVED |
| Phase A review N-3 | POSIX `|` filenames fail-loud | intended fail-closed | §2.1 | PRESERVED |
| Phase A review N-5 | double sha256 in `assign_uids` | optional later cleanup | out of Phase B scope | OPEN (no action) |
| Phase A review N-6 | skip NAME-level baseline never captured | closed PROSPECTIVELY by baseline #3; historical comparison `NOT ESTABLISHED` forever | §9 #3 | BINDING (baseline step; execution OPEN) |
| Phase A acceptance | **ACCEPTED WITH DOCUMENTED LIMITATIONS** | closed | §1.2 | RESOLVED |
| Rev.2 §2.2 | Tier-1 nine items | carried | §6.1 | RESOLVED (inventory) |
| Rev.2 §2.3 | Tier-2 twelve includes + exclusions | carried | §6.2, §6.3 | RESOLVED (inventory) |
| Rev.2 §2.5 | three identity domains + 4 prohibitions | carried + extended (5 prohibitions; §2.4 evidence_id note per N-4) | §2 | RESOLVED |
| Rev.2 §3.A | propagation contract precision | carried | §3 | RESOLVED |
| Rev.2 §3.B | group identity frozen | carried | §8.1 | RESOLVED |
| Rev.2 §3.C | SARIF additive migration | carried | §7 | RESOLVED (spec); tests OPEN |
| Rev.2 §3.D | rename tolerance rejected | carried | G6, §1.4 | RESOLVED |
| Rev.2 §3.E | legacy stages B0–B3 | carried (Phase B = B1 only) | §3.5 | RESOLVED |
| Rev.2 §3.F | dedup frozen | carried | §8 | RESOLVED |
| Rev.2 §4 | 14-procedure baseline | carried | §9 | BINDING (execution OPEN) |
| Rev.2 §5 | G1–G13 + standardized attributes | carried | §11 | BINDING (execution OPEN) |
| Rev.2 §6 | four waves + R-B1..R-B12 | carried | §10, §12 | RESOLVED (plan); execution OPEN |
| Rev.1 review F-1 (High) | uuid5 system omitted; "usually None" wrong | R-1 | §2.2, §6.1 #3 | RESOLVED |
| Rev.1 review F-2 (Med) | evidence_schema + tickets missed | R-2 | §2.4, §6.2 #12, §6.3 | RESOLVED |
| Rev.1 review F-3 (Med) | `--tb=no` drops tracebacks | R-3 | §9 #2 | RESOLVED |
| Rev.1 review F-4 (Med) | baseline gaps | R-3 | §9 #12–14 | RESOLVED |
| Rev.1 review F-5 (Low-Med) | gate standardization + codeFlows | R-4 | §11.1 G3, §11.4 | RESOLVED |
| Rev.1 review F-6 (Low-Med) | missing risks | R-4 | §12 R-B9..R-B12 | RESOLVED |
| Rev.1 review F-7 (Low) | §3.A precision | R-5 | §3 | RESOLVED |
| Rev.1 review F-8 (Info) | patch tools historical | R-2 | §6.3, §13.5 | RESOLVED (+ v5 per Rev.2 N-3) |
| Rev.1 review F-9 (Info) | tickets third domain | R-2/R-1 | §2.3, §2.5 prohibition 4 | RESOLVED |
| Rev.2 review N-1 → **R-6** | linkage-test impact set not enumerated | **binding on this contract** | §4 (esp. §4.4) | **BINDING** (test execution OPEN) |
| Rev.2 review N-2 → **R-7** | duplicate-UID policy unstated | **binding on this contract** | §5 | **BINDING** (test execution OPEN) |
| Rev.2 review N-3 | `patch_finding_identity_v5.py` exists | historical-artifact note | §6.3, §13.5 | RESOLVED |
| Rev.2 review N-4 | `evidence_id` domain separation | clarifying line | §2.4, §4.1 | RESOLVED |
| G1–G12 | acceptance gates | carried | §11.1 | BINDING (execution OPEN) |
| G13 | normalization + R-7 detection gate (covers all four normalization sites — C-1) | carried + extended (R-7 tests) | §11.1 G13 | BINDING (execution OPEN) |
| N1–N7 + extensions (N2b/N2c/N7b) | normalization-flow tests (C-1/C-5 corrected) | carried + extended | §11.2 | BINDING (execution OPEN) |
| R6-T1..T6 | new relationship tests | this contract | §4.6 | OPEN (PLANNED) |
| R7-T1..T5 | new duplicate tests | this contract | §5.3 | OPEN (PLANNED) |
| Baseline capture | 14 procedures | §9 | §9 | OPEN (not executed at preparation) |
| Phase B implementation | coding | §14 | §14 | **OPEN — NOT AUTHORIZED** |
| C-1 | Normalization-stage semantics (N1 pre-UID; G13 covers all four sites) | review correction | §3.2, §11.1 G13, §11.2 (N1/N2/N2b/N2c) | RESOLVED (spec) |
| C-2 | Historical UUID5 relationship resolution — resolver existence established (NONE in repo); preservation / creation / resolution distinguished | review correction | §4.3, §4.6 (R6-T2/T3), §12 R-B14 | RESOLVED (spec) — reference resolution remains **OPEN** |
| C-3 | `change_intelligence` legacy fallback chain restored (uid-first prepend only; positional fallback byte-verbatim; no shared constant) | review correction | §6.1 #7 + note, §3.5, §11.1 G2 | RESOLVED (spec) |
| C-4 | R6-T6 singular relationship field clarified (dual-ID on finding; one value in the field) | review correction | §4.2, §4.6 (R6-T6) | RESOLVED (spec) |
| C-5 | N7 constrained line-shift fixture + separate ordinal-rebinding assertion N7b; §2.1/§2.6/§3.3 line-shift-stability claims qualified to the conditional guarantee (final consistency correction) | review correction | §2.1, §2.6, §3.3, §11.2 (N7/N7b), §11.3 | RESOLVED (spec) |
| C-6 | Baseline #3 persists complete `-rs` output (no tail-only artifact) | review correction | §9 #3 | RESOLVED (spec) |
| C-7 | Baseline #2 redirection order `> file 2>&1`; summary and traceback remain separate reproducible artifacts | review correction | §9 #2 | RESOLVED (spec) |
| C-8 | Expected-count anchoring removed; actual counts recorded and variance classified by evidence | review correction | §9 #2 | RESOLVED (spec) |
| C-9 | Additive vs behavior-changing scope distinguished (Wave-4 VEX change isolated) | review correction | §1.1 | RESOLVED (spec) |

**Unresolved evidence explicitly marked OPEN:** all test executions (G1–G13, N1–N7 with N2b/N2c/N7b, R6-T*, R7-T*, linkage-test updates), the baseline capture, implementation itself, and historical-reference resolution (§4.3 property 3). No test result is claimed anywhere in this contract.

---

## §16 — Document validation record (contract preparation)

Performed after writing this document (results recorded here; the document's own SHA-256/size are recorded in the completion report — a document cannot contain its own hash):

| # | Validation | Result |
|---|---|---|
| 1 | Document completeness — §1..§14 present, plus §15 traceability and §16 validation | verified by section scan after write |
| 2 | R-6 and R-7 present as explicit binding requirements | §4 header quote + §5 header quote (verbatim from the Rev.2 review) |
| 3 | No Phase A decision silently changed | Phase A verdict, L1–L9, N-1..N-6, the §4 amendment supersession chain, and the frozen-file set all restated as accepted; no re-interpretation |
| 4 | No test claimed to have passed when it is only planned | every test in §4.6/§5.3/§7.2/§11 marked PLANNED; §15 marks executions OPEN |
| 5 | Exact byte size + SHA-256 of this document | recorded in the session completion report (self-hash limitation, as in planning Rev.2 §10) |
| 6 | Repository state and protected evidence unchanged | re-verified after write: HEAD `aa4e2be`, branch, staged empty, 4 tracked mods, protected files present, stash intact |
| 7 | Only the new contract document was created | `git status` delta = exactly `audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md` (untracked) |

### 16.1 Rev.2 revision record (review corrections C-1..C-9)

| Item | Value |
|---|---|
| Rev.1 (superseded) | 79,934 bytes; sha256 `6376faef0fbdb8e5c459d7bd26fa94276f9a7105338cacf45673d09ea07ee021` |
| Rev.2 (this revision) | size + sha256 recorded in the session completion report (self-hash limitation) |
| Exact changed sections | §header (revision line), §1.1 (C-9), §3.2 (C-1), §3.5 (C-3), §4.2 (C-4), §4.3 (C-2), §4.6 R6-T2/T3/T6 (C-2/C-4), §6.1 #7 + fallback note (C-3), §9 #2 (C-7/C-8), §9 #3 (C-6), §10 Wave-2 (C-1 consistency), §11 intro + G2 + G13 (C-1/C-3), §11.2 title/header/N1/N2/N2b/N2c/N7/N7b (C-1/C-5), §11.3 map (C-1/C-2/C-5), §12 R-B14 (C-2), §13.2 (C-1 consistency), §15 C-rows + N/G13 rows (all), §16.1 (this record) |
| C-1..C-9 traceability | §15 rows C-1..C-9, each mapped to its exact corrected sections |
| Rev.2 final consistency correction (2026-11-19) | unconditional line-shift-stability claims in §2.1/§2.6/§3.3 qualified to the conditional guarantee (stable only when the identity tuple + ordinal remain stable; ordinal re-binding retained per Phase A N-2), agreeing with N7/N7b/G13 and the extended C-5 row; Rev.1→Rev.2 revision history preserved; final size + sha256 recorded in the session completion report (self-hash limitation) |
| Repository preservation verification | after revision: HEAD `aa4e2be`, branch `feature/r2-multiecosystem-graph`, staged empty, 4 tracked mods unchanged, stash@{0} intact, protected files preserved; all 8 prior B3-ID documents byte-identical (hashes re-verified); no source/test/script modification; no baseline execution; V11 not accessed |

**Mandatory stop honored:** no source or test files modified; no baseline executed; no implementation begun; nothing staged or committed.

---

## §17 — Rev.3 amendment record (controlled Tier-1 #6 clarification; 2026-11-19)

### 17.1 Authorization

- `19novtask.md` PART A #5 (F-W1-3 Interpretation A approval) and PART A #6 ("Authorize the corresponding controlled Tier-1 #6 contract clarification. Preserve the original approved contract as immutable historical evidence and create a versioned amended contract with a change record and hash.").
- Ruling basis: `B3_ID_PHASE_B_WAVE_1_CORRECTIVE_CLOSURE_REPORT.md` §5 (Interpretation A analysis) and `B3_ID_PHASE_B_WAVE_1_FINAL_REGATE_REPORT.md` §4/§8.

### 17.2 Exact change (verbatim before/after)

**Before (Rev.2 §6.1 row 6, "Required source change" cell):**
> extend B8: uid format `^b3id1-[0-9a-f]{32}$` on every finding + uid == SARIF key when SARIF artifact present + **duplicate-uid detection (R-7)**

**After (Rev.3, same cell):**
> extend B8 (Rev.3 clarified — Interpretation A): uid format `^b3id1-[0-9a-f]{32}$` checked on **every uid a finding carries**; an absent uid follows the §3.4 absence/fall-through behavior and is **NOT a B8 violation**; a malformed uid is flagged by B8 (never repaired consumer-side); uid == SARIF key when SARIF artifact present (drift flagged both ways); **duplicate-uid detection (R-7)** remains mandatory; residual risk documented: a wholly uid-less NEW artifact passes format/duplicate checks vacuously (mitigated by sole-generator assignment at `core/analyzer.py:1192` + G13/N1–N2c survival tests)

Plus: header Rev.3 marker line (after the Rev.2 revision line) and this §17. Nothing else.

### 17.3 Change record (hashes)

| Field | Value |
|---|---|
| Superseded contract (Rev.2) sha256 | `8feae8737f28a3d1f9ebe6bb784a9db8bbced84ff0593d36949161d78a905239` |
| Superseded size | 92,556 B |
| Amended contract (Rev.3, this file) sha256 | recorded in the autonomous execution journal + final acceptance report (self-hash limitation) |
| Amendment date | 2026-11-19 |
| Authorizer | owner via `19novtask.md` PART A #5/#6 |
| Status of Rev.2 | immutable historical evidence — file unmodified on disk; hash re-verified after this amendment |

### 17.4 Cross-check against unaffected sections (W1-04)

| Section | Requirement | Consistency with Rev.3 |
|---|---|---|
| §3.4 row 2 | malformed uid → treated as ABSENT (fall-through); surfaced by B8, not consumer-side fixing | CONSISTENT — Rev.3 restates "malformed flagged, never repaired consumer-side" |
| §3.4 row 1 | missing/None/empty uid → fall through to `finding_id`, deterministic, no crash, no fabrication | CONSISTENT — Rev.3 makes explicit that absence is not a B8 violation (removes the strict-reading tension flagged as F-W1-3) |
| §3.6 | fallback use observable; malformed uids flagged by the B8 extension gate | CONSISTENT — unchanged |
| §6.1 #6 "Required tests" cell | B8 clean on standing `data/outputs` artifacts; malformed flagged; duplicate flagged | CONSISTENT — the standing-artifact acceptance item (17 artifacts / 513 findings / 0 uids) is satisfiable under the clarified tolerant reading, exactly as implemented by AUD-S03 |
| §7.2 Negative row | missing uid → key absent per §3.4 fall-through (never fabricated); malformed → B8 flags | CONSISTENT — unchanged |
| §5 (R-7) | duplicate uid = defect; detect, preserve both, never silently accept; fail G13/B8 | UNCHANGED — Rev.3 restates "duplicate-uid detection (R-7) remains mandatory" |
| §11.1 G13 / §11.3 | R-7 detection gate + coverage map | UNCHANGED |
| §2.5 prohibition 5 / §3.1 | consumers never generate uids; sole generator | UNCHANGED |
| §12 R-B13 | duplicate-UID assignment risk + B8 duplicate check | UNCHANGED |

### 17.5 No-unrelated-change verification (W1-06)

Verifiable mechanically. Command (from repo root):

```
git diff --no-index --stat audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT_REV3_AMENDED.md
```

The diff consists of exactly three hunks: (1) the Rev.3 marker line after the Rev.2 revision line; (2) the single §6.1 #6 cell replacement; (3) the appended §17. No other line of the contract is altered. Security posture: no check is removed — malformed/duplicate/drift detection all retained; the only semantic clarification (absence = fall-through, not a violation) implements §3.4's already-approved consumer-side behavior at the audit gate and removes the F-W1-3 ambiguity. No control is weakened; the UID-less-bypass residual risk is documented and mitigated by pipeline-level sole-generator assignment plus the Wave-2 G13/N1–N2c survival tests.

### 17.6 Effect on Wave-1 evidence

No Wave-1 test result changes. AUD-S03 (`tools/report_audit.py`) was already implemented with Interpretation A semantics (tolerant absence; format/duplicate/drift fail-closed) — `test_b8_clean_on_standing_artifacts` (17 artifacts, 513 findings, 0 uids, clean) remains the acceptance evidence for the standing-artifact item under the clarified reading.
