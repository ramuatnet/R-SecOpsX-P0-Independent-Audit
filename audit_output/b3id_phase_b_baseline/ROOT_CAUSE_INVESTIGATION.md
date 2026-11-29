# B3-ID Phase B Baseline Anomaly — ROOT-CAUSE INVESTIGATION

**Date:** 2026-11-19
**Authorization:** owner decision "OPTION 2 — READ-ONLY ROOT-CAUSE INVESTIGATION" (narrow scope; boundaries in §7 below)
**Subject:** the two unexpected SCA failure identities in suite run 2a (`02_failure_summary.log`)
**Mode:** READ-ONLY inspection and analysis. No pytest, no baseline rerun, no cache modification/restoration, no advisory refresh, no network access, no source/test/fixture/label changes, no contract modification, no git mutations, V11 not accessed. All investigation output confined to `ROOT_CAUSE_INVESTIGATION_EVIDENCE/` plus this report.

---

## 0. Executive summary

| Unexpected failure | Root-cause classification | Status |
|---|---|---|
| A. `test_sca_family_scores_zero_false_positives` (pom.xml FP `GHSA-h383-gmxw-35v2`) | **External advisory-data drift**, surfaced by **vulnerability-cache state dependency** (TTL-triggered live refresh) | **ROOT-CAUSED** |
| B. `test_the_committed_corpus_is_measurable` (SCA-VULN-DEP recall 55/58 = 0.948…) | Composite: 1 miss = **external advisory-data drift + cache-state dependency** (CVE-2026-2950 record absent from the refreshed lodash entry — **RELATED** to the owner's CVE-2026-2950 lead, not independent); 2 misses = **Unresolved** (measurement-time record state not preserved; candidate set narrowed to 13 claims across 4 keys) | **1 of 3 ROOT-CAUSED; 2 UNRESOLVED (narrowed)** |

Neither failure is a scanner/identity-pipeline regression, a corpus-label defect, nor a Phase B artifact effect. Both are consequences of the SCA measurement's dependence on a live, mutable, TTL-expiring OSV advisory cache during suite run 2a. The committed offline pin (`tests/replay/vuln_cache_pinned.json`) answers **58/58** expected claims and contains **no** `GHSA-h383-gmxw-35v2` record — under the pin, both failing tests pass by static construction (§6). A normalized baseline rerun is therefore **technically justified** (§7).

---

## 1. Evidence examined (with hashes where taken)

| Artifact | sha256 (16-hex) | Size | Role |
|---|---|---|---|
| `data/.vuln_cache.json` (live cache, post-run) | `ad35c9cea30e984e` | 23,483,405 | measurement-time cache state (last write during run 2a) |
| `tests/replay/vuln_cache_pinned.json` (committed pin) | `9d7aa22614ce1162` | 122,555 | documented offline reference subset |
| `audit_output/b3id_phase_b_baseline/02_failure_summary.log` | `25554fc3fccb40fa` | 11,385 | complete run-2a output incl. failure tracebacks |
| `04_protected_hashes.txt` / `12_git_state.txt` | `c11a1122…` / `836074ab…` | 263 / 14,667 | PRE-capture time anchor + git snapshot |
| `tests/test_corpus_fp_closure_20261022.py` | `d6f41cac8d3dea74` | 21,069 | failure-A test logic |
| `tests/test_v02_normalizer_comparator.py` | `47ecf9dae655de1b` | 26,190 | failure-B test logic |
| `analysis/validation/run.py` | `384d389b90826738` | 30,235 | `run_corpus` / `_scan_sca` measurement pipeline |
| `analysis/validation/compare.py` | `de1b8035c8a9aa39` | 15,970 | comparator identity + matching |
| `scanner/vulnerability_intel.py` | `b891bae0c9a56435` | 42,201 | OSV query + TTL cache mechanics |
| `ROOT_CAUSE_INVESTIGATION_EVIDENCE/01_target_id_records.json` | `bde81e4ee378eb24` | 11,523 | GHSA-h383 + CVE-2026-2950 records across current/pin/HEAD |
| `…/02_package_entries_log4j_lodash.json` | `3d70ceb7d4e8a5a9` | 81,699 | full log4j + lodash entry inventories |
| `…/03_expected_claim_audit.json` | `12f4350d3fcb331a` | 24,234 | 58-claim answerability audit (current vs pin) |
| `…/04_cache_delta_and_churn.json` | `444a52b8ff5311d8` | 5,583 | entry-count delta + run-window fetched census |
| `…/05_expected_counts_87_trace.json` | `3a047fa39ae5a25b` | 168 | per-family expected counts |

Also examined read-only: all 12 SCA `*.ground_truth.json` labels (58 expected claims); git HEAD export of `data/.vuln_cache.json` via `git show` (read-only); `analysis/validation/corpus.py`, `analysis/validation/normalize.py`, `analysis/validation/metrics.py`, `analysis/validation/replay.py` (offline-by-contract docstring).

**Cache pre-run state:** only the PRE hash (`7f6c2260a65d7321…`, in `04_protected_hashes.txt`) was preserved — pre-run CONTENT was not captured (the approved procedure records hashes, not snapshots). Post-run hash `ad35c9cea30e984e…`. This is the principal evidence limitation (§8).

## 2. Advisory and cache provenance findings

### 2.1 `GHSA-h383-gmxw-35v2` (failure A's FP row)

| Property | Value (evidence `01_target_id_records.json`) |
|---|---|
| Record id | `GHSA-h383-gmxw-35v2` |
| Aliases | `["CVE-2026-34479"]` → `cve` field = **CVE-2026-34479** |
| Severity | Medium; published present; **cvss absent** |
| Summary | "Apache Log4j 1 to Log4j 2 bridge: silent log event loss in Log4j1XmlLayout due to unescaped XML 1.0 forbidden characters" |
| Cache entry | `Maven|org.apache.logging.log4j:log4j-core|2.14.1` (8 records: the 7 expected log4j advisories + this one) |
| Fetched stamp | **`2026-11-19T02:12:57Z` — inside run 2a's window** (02:08:36–03:32:39) |
| Committed pin | **ABSENT (0 occurrences)** |
| git HEAD cache | **ABSENT (0 occurrences)** |

**Mechanism (verified in source):** `_scan_sca` (`run.py:166-230`) emits one finding per OSV record with `rule_id = record id`, `cve = record cve field` (first CVE-alias, `vulnerability_intel.py:694-712`). CVE-kind identity = `(package, version, cve)` (`compare.py:95-98`). The record's claim `(org.apache.logging.log4j:log4j-core, 2.14.1, CVE-2026-34479)` is not among pom.xml's 7 expected claims → **1 false positive**, severity Medium, cwe/line None — byte-matching the observed failure tuple.

### 2.2 `CVE-2026-2950` (the owner's lead)

| Property | Value |
|---|---|
| Label role | **Expected claim** in `sca/npm/vulnerable/package.json.ground_truth.json`: (lodash, 4.17.15, CVE-2026-2950, Medium) |
| Committed pin | **COMPLETE**: entry `npm|lodash|4.17.15` → record `GHSA-f23m-r3pf-42rh`, aliases `[CVE-2026-2950]`, cve=CVE-2026-2950, cvss+published+severity present |
| git HEAD cache | same complete record (fetched 2026-10-20) |
| **Current live cache** | **the record is ABSENT from `npm|lodash|4.17.15`** (entry re-fetched `2026-11-19T02:13:52Z` — inside run 2a; the fresh response returned 5 records, none carrying CVE-2026-2950) |
| Sibling entries | at `lodash|4.17.4` etc., `GHSA-f23m-r3pf-42rh` persists with **MERGED aliases** `[CVE-2025-13465, CVE-2026-2950, GHSA-XXJR-MMJV-4GPG]` and `GHSA-xxjr-mmjv-4gpg` aliasing back `[CVE-2025-13465, CVE-2026-2950, GHSA-F23M-R3PF-42RH]` — upstream alias-merge/re-scoping drift |

**Determination (owner question):** the missing complete CVE-2026-2950 record is **RELATED** to the observed SCA discrepancies — it is one of the three recall misses (FN#1), not an independent issue. Precisely: the record is complete in pin/HEAD and absent from the refreshed 4.17.15 entry; the expected claim therefore produces no finding and is counted as a miss.

### 2.3 Cache mechanics and churn (evidence `04_cache_delta_and_churn.json`)

- Schema: `{schema_version, source, entries, fetched}`; entries keyed `ecosystem|name|version` → advisory lists; `fetched` = per-key timestamp of last OSV answer.
- **TTL = 30 days** (`DEFAULT_ADVISORY_TTL_DAYS`); entries older are re-queried when live feeds are enabled; record-level `_cache_record_needs_refresh` (missing `published` or severity-without-cvss) forces re-query even when TTL-fresh.
- **TTL expiry coincidence:** `npm|lodash|4.17.15` was last fetched `2026-10-20T01:09:48Z` (HEAD stamp) + 30 days = **stale exactly on 2026-11-19** — run 2a's SCA measurements fell in the first hours after expiry, which is why TODAY's runs re-queried where earlier runs read cache.
- **Run-window churn: 33 keys re-fetched in three batches** (window 02:08:36–03:32:39 = PRE-capture → log mtime):
  - **Batch 1 (02:12:33–02:15:24)** — SCA vulnerable-fixture keys (smallvec, log4j-core, commons-text, express, lodash 4.17.15, pyyaml 5.4.1, fastapi, requests 2.31.0, symfony, actioncable/actionpack/rails) = the failure-A/failure-B SCA sweep.
  - **Batch 2 (02:32:45–02:33:08)** — safe/sbom/clean manifests (gson, commons-lang, left-pad, ms, click, colorama, idna, iniconfig, six, flask 3.0.0, lodash 4.17.21) = the all-family V0.2 sweep's non-SCA manifests.
  - **Batch 3 (03:30:27–03:32:09)** — safe fixtures plus **SCA vulnerable keys `gin|v1.6.3`, `jinja2|2.10`, `pyyaml|3.13`, `pyyaml|5.3.1`** = a later sweep after the V0.2 measurement.
- Entry counts: current 14,948 vs HEAD 14,430 vs pin 20 (pin is the curated SCA subset only).
- Current state: 0 cve-less records in SCA label keys; all record sets complete-looking.

## 3. Exact SCA findings contributing to the recall reduction

Measurement: `by_rule["SCA-VULN-DEP"]["recall"] = 55/58 = 0.9482758620689655` (58 expected = sum of the 12 SCA fixture labels; `metrics.py` aggregates per-fixture comparison rows). **"Aggregating 87 comparisons"** (`metrics.py:123`) = **87 total ground-truth fixture comparisons across ALL families** (verified: 87 `*.ground_truth.json` files; 66 carry expectations, 162 expected rows total; SCA contributes 12 comparisons / 58 claims) — it is not an SCA-only count; the SCA denominator is 58.

**Miss #1 — identified with full provenance:**

| Expected claim | Fixture | Cause | Evidence |
|---|---|---|---|
| (lodash, 4.17.15, CVE-2026-2950) | `sca/npm/vulnerable/package.json` | record `GHSA-f23m-r3pf-42rh` absent from the refreshed entry (02:13:52) | `01`/`02`/`03`; strict audit: unanswered in current, answered in pin & HEAD |

**Misses #2 and #3 — unresolved individually (narrowed candidate set):**

Static reconstruction of the current cache answers **57/58** claims (strict `cve`-field semantics identical to the comparator's identity key; labels verified untransformed through `normalize_corpus_finding`, matcher verified as one-to-one identity equality in `compare.py:128-215`). The measurement saw 55. The 2-claim gap arises from **measurement-time record state that no longer exists**: the 33-key, three-batch in-window churn shows records were being replaced before/after the V0.2 measurement. The candidate set for the residual misses is the **13 claims under the 4 keys refreshed in Batch 3** (after the V0.2 sweep read them in their prior state):

| Key (Batch-3 refresh) | Candidate claims |
|---|---|
| `Go|github.com/gin-gonic/gin|v1.6.3` | CVE-2023-29401, CVE-2023-26125, CVE-2020-28483 |
| `PyPI|jinja2|2.10` | CVE-2019-10906, CVE-2020-28493, CVE-2024-22195, CVE-2024-34064, CVE-2024-56326, CVE-2025-27516 |
| `PyPI|pyyaml|3.13` | CVE-2017-18342, CVE-2020-14343 |
| `PyPI|pyyaml|5.3.1` | CVE-2020-14343, CVE-2024-24762 |

(Exact pair not recoverable post-hoc; see §8. Timeline mapping basis: Batch 2 contains the sbom/clean manifests queried only by the all-family V0.2 sweep, fixing that sweep ≈02:32–02:33, before Batch 3.)

## 4. Hypotheses — supporting and contradicting evidence

| Hypothesis | Verdict | Evidence |
|---|---|---|
| **H1 External advisory-data drift** | **SUPPORTED** | (a) `GHSA-h383-gmxw-35v2`/CVE-2026-34479 exists in the fresh response but in NO historical snapshot (pin 0×, HEAD 0×) — a newly published/updated advisory; (b) `GHSA-f23m-r3pf-42rh` (CVE-2026-2950) present in pin/HEAD is **absent** from the fresh `lodash|4.17.15` response; (c) sibling entries show the two GHSA ids **merged as mutual aliases with shared CVE sets** (`CVE-2025-13465` now first alias) — upstream record re-scoping. No repo code changed (git state untouched). |
| **H2 Vulnerability-cache state dependency** | **SUPPORTED** | The SCA measurement reads the live mutable cache (`query_osv_batch`, `vulnerability_intel.py`); TTL 30d expired **exactly on 2026-11-19** for `lodash|4.17.15` (last fetch 2026-10-20); 33 keys re-fetched in-window in 3 batches; `replay.py` explicitly documents that "the working copy's `data/.vuln_cache.json` churns with every live scan (it is a cache, by design)". The two failing tests do NOT redirect to the pin (unlike the replay harness, which is "OFFLINE BY CONTRACT"). |
| **H3 Scanner or normalization behavior** | **CONTRADICTED** (for identity/matching) | All 58 labels pass through `normalize_corpus_finding` **unchanged** (0 transformed); comparator identity = `(package, version, cve)` equality, verified in source; `cve` derivation (first CVE-alias) documented and consistent; 57/58 claims are answerable from current records under exact identity semantics. The scanner pipeline is behaving as designed; the data changed under it. (The first-CVE-alias rule is a noted fragility when upstream merges aliases — relevant if future merges suppress a labeled CVE's own alias.) |
| **H4 Corpus fixture or expected-label inconsistency** | **CONTRADICTED** | No duplicate identity keys among the 58 labels; the pin answers 58/58; label severities match record severities; pom.xml's 7 expected CVEs all have complete records in current AND pin. |
| **H5 Measurement-time state loss (multi-phase churn)** | **SUPPORTED** (explains residual 2) | 3-batch in-window fetch census; post-run static state answers 57/58 while the measurement saw 55; the 2-claim gap is only explicable by records differing at measurement time (Batch-3 candidate set, §3). |

## 5. Root-cause classification (owner taxonomy)

| Discrepancy | Classification |
|---|---|
| A — pom.xml FP `GHSA-h383-gmxw-35v2` | **External advisory-data drift** (new CVE-2026-34479 advisory) **+ vulnerability-cache state dependency** (TTL-refreshed live cache; record absent from all committed snapshots) |
| B — recall 55/58, miss #1 (lodash CVE-2026-2950) | **External advisory-data drift** (record dropped/re-scoped upstream in the fresh response; alias-merge evidence) **+ vulnerability-cache state dependency**. The owner's "missing complete record for CVE-2026-2950" is **this miss — RELATED, not independent** |
| B — misses #2/#3 | **Unresolved** (measurement-time state not preserved; narrowed to the 13-claim candidate set of §3). Candidate mechanisms: transient minimal-record responses (`_normalize_batch_vulnerability` documents "only id/modified" responses whose canonical recovery can fail open), partial batch answers, or pre-Batch-3 record sets — **no cause assigned without supporting evidence** |
| Scanner/normalization behavior | **Ruled out** as the cause of both failures (see H3) |
| Corpus fixture/label inconsistency | **Ruled out** (see H4) |

## 6. Can the original documented baseline state be established?

- **Bit-identical historical state: NO.** The pre-run cache content was not preserved (hash only); and the measurement itself consumed/replaced the very states in question (three in-window fetch batches). The exact 55/58 measurement input cannot be reconstructed post-hoc.
- **Deterministic normalized state: YES.** The committed pin (`tests/replay/vuln_cache_pinned.json`, sha256 `9d7aa226…`) is the documented reference "subset that answers every SCA question the corpus asks": static audit shows **0 unanswered claims (58/58)** and **no `GHSA-h383-gmxw-35v2` record**. Under the pin, both failing tests pass by construction (failure A: no unexpected record → 0 FP; failure B: all 58 claims answerable → recall 1.0). The replay harness already runs in exactly this offline-by-contract mode (`replay.py` docstring: live feeds forced off, cache redirected to the pin "before any engine imports run").
- **Consequence:** the documented baseline behavior is reproducible against the pin; it is NOT reproducible against a live TTL cache under continuing upstream advisory drift.

## 7. Is a normalized baseline rerun technically justified?

**YES.** Justification:

1. **Determinism:** a pin-redirect (or equivalent frozen-cache) run removes the two demonstrated nondeterminism sources (external advisory drift, TTL churn) from the SCA measurement entirely.
2. **Precedent:** the repository already implements and documents this exact pattern for the replay harness ("OFFLINE BY CONTRACT"); the two failing tests simply do not currently use it.
3. **Scope of effect:** only the SCA family consults the advisory cache; pin-redirect changes no scanner, test, fixture, or label code — it is an execution-environment control, consistent with the existing `tests/replay/vuln_cache_pinned.json` being a committed, reviewed artifact (sha256 `9d7aa226…`).
4. **What it measures:** corpus detection capability against a fixed advisory snapshot — the property the corpus exists to measure (cf. `_scan_sast`/`_scan_secrets` docstrings: measuring DETECTION capability). Live-OSV conformance is a separate property and would need its own, explicitly non-baseline harness.

**Risks of the normalized rerun:** (a) the pin is a curated 20-entry subset — any future label addition outside its coverage requires pin maintenance (mitigation: pin-completeness check, already implied by "answers every SCA question the corpus asks"); (b) it deliberately stops observing live advisory drift — drift findings must then be tracked separately (e.g. an explicit freshness gate), not smuggled into the baseline; (c) pin-redirect is an execution-mode choice for the baseline procedure and therefore needs owner authorization as a (documented, minimal) deviation from procedure 2a/2b/3 as literally written.

## 8. Compliance, limitations, and unresolved questions

**Boundaries honored:** no pytest or procedure rerun; cache read-only (no modification/restoration); no advisory refresh or network access; no source/test/script/fixture/label/contract changes; existing baseline evidence untouched; outputs confined to `ROOT_CAUSE_INVESTIGATION_EVIDENCE/` + this report; git read-only (`git show`); V11 not accessed. Repository state re-verified unchanged (HEAD `aa4e2be`, 4 tracked mods, staged empty, stash intact, contract anchor `8feae873…`).

**Limitations:**
1. Pre-run cache content not preserved (hash only) — limits the churn analysis to post-run state + timestamps.
2. No per-test timestamps in `pytest -q` output — the test→batch timeline mapping (§3) is inferred from fixture composition, not directly logged.
3. Upstream OSV state is not inspectable offline (network forbidden) — the upstream cause of the GHSA-f23m disappearance/alias-merge is characterized by its observable effects only.

**Unresolved questions:** (1) exact identities of misses #2/#3 (candidate set of 13 claims; distinguishable only by a frozen-state rerun); (2) upstream cause of the CVE-2026-2950 record absence (withdrawn? re-scoped? merge artifact?); (3) whether future alias-merges may suppress labeled CVEs via the first-CVE-alias rule (a latent fragility worth a later, separately authorized hardening review).

## 9. Recommended next action

**Recommend OPTION: authorize a normalized (pin-redirect / frozen-cache) baseline rerun as the baseline of record**, with these accompanying decisions:

1. Classify failure A and failure-B miss #1 as **external-advisory-drift / cache-state** facts (documented here) — environment-dependent observations of the live-cache variant, not baseline identity changes.
2. Require the rerun evidence to include the pin's hash (`9d7aa226…`) and a pin-completeness assertion against the 58 labels (already statically verified here; cheap to assert in-replay style).
3. Keep the live-cache SCA behavior under a separate, explicitly non-baseline freshness concern (open question 3).
4. Misses #2/#3 remain `Unresolved` on the current evidence; the normalized rerun resolves them by construction (58/58 under the pin) and the live variant's residual variance becomes a documented non-baseline property.

**If instead the owner wants the live-cache variant as the baseline of record:** the documented identity set must be amended to the observed data-dependent set, with the drift class disclosed per run — technically possible but it makes the baseline a function of external advisory state at capture time; not recommended.
