# REAL_GRADLE_INDEPENDENT_REVIEW.md

**Independent review of A2 (real-Gradle evidence) — 2026-11-15 · read-only**
**Subject:** `audit_output/REAL_GRADLE_EVIDENCE_REPORT.md`, `audit_output/real_gradle/`, preserved raw reports, extractor/oracle outputs. Branch `evidence/real-gradle-validation` @ `3d1ec9c` (verified; zero repo modifications confirmed by `git status` — only the pre-existing dirty `data/.vuln_cache.json` and untracked evidence).
**Reviewer independence note:** all reproductions below were re-executed fresh during this review with baseline extractor/oracle code (`3563a0e` == `3d1ec9c` for these files); instruments preserved under `audit_output/fr3_review/logs/`.

---

## Verdict: **ACCEPTED_WITH_DISCLOSED_LIMITATIONS**

The evidence report is accurate, findings F-RG-1 and F-RG-2 are **CONFIRMED** (independently reproduced), O-RG-1 is **CONFIRMED** (code-level + empirical), and the real-`(n)` explanation is **CONFIRMED with a strengthened argument**. Downstream CDX/SPDX/join behaviour is **CONFIRMED** established-consistent. The limitations are the sample scope (2 projects, JVM-only, Gradle 9.x) — properly disclosed. Remediation proposals are delivered separately (`F_RG_2_REMEDIATION_PROPOSAL.md`, `F_RG_1_REMEDIATION_PROPOSAL.md`) — **this review does not authorize their implementation.**

## 1. Reproduction of the oracle comparisons (independent re-run)

| | mockito-core | micrometer-core |
|---|---|---|
| Oracle re-run result | FAIL, exit 1 — expected VERIFIED 103 (65 direct), extractor 101: **0 WRONG / 2 MISSING** | FAIL, exit 1 — expected VERIFIED 517 (295 direct) + 24 (c), extractor 0 |
| Matches overnight evidence | exactly | exactly |

Evidence: `fr3_review/logs/review_oracle_mockito.txt`, `review_oracle_micrometer.txt`.

## 2. F-RG-1 — CONFIRMED (conflict resolution + `(*)` elision)

Minimal fixture built from the verbatim mockito lines (`fr3_review/scratch/frg1_fixture/gradle-dependencies.txt`) and run through the **baseline** extractor and the independent oracle:

- Extractor: 2 edges, `child_version='33.4.0-jre (*)'` (marker **kept** in the selected version), `confidence=UNRESOLVED`, empty `resolution_status`, **no fingerprint**; tallies `unresolved: 2`.
- Oracle: the same pairs expected **VERIFIED** with the selected version.
- **Conclusion:** the extractor's conflict path does not strip the trailing `(*)` from the selected side → unclean version → UNRESOLVED/no-fingerprint emission. Confirmed exactly as reported (2/106 mockito-core edges; disclosure-only undercount; no false VERIFIED).
- Root cause shared with the oracle: **O-RG-1** (below) — remediation must pair both sides (see `F_RG_1_REMEDIATION_PROPOSAL.md`).

## 3. F-RG-2 — CONFIRMED (whole-file rejection on `group:artifact -> selectedVersion`)

- Direct extractor call on the preserved micrometer report (baseline code): `graph_status=EXTRACTION_ERROR`, `edges: 0`, limitation `unparseable gradle node: 'io.netty:netty-transport -> 4.2.20.Final'` — reproduced.
- Shape quantification: **25 no-left-version tree lines** in micrometer-core (25 after configuration-dedup view; e.g. `io.netty:netty-transport -> 4.2.20.Final`, `org.jetbrains.kotlin:kotlin-bom -> 2.4.21`, `kotlin-stdlib-jdk8 -> 2.4.21 (*)`), vs 217 standard `g:a:req -> sel` lines.
- Lost evidence quantified against the oracle: **517 VERIFIED + 24 (c) oracle-validated identities** reduced to 0 edges; plus, per §4 below, **54 skip-orphaned subtree nodes** and the 25 platform identities themselves are validated by **neither** implementation.
- One precision correction to the evidence report (does not change any conclusion): the oracle does not "read" the 25 no-left-version lines — it **silently skips** them (`parse_node` → None on the 2-part body; `rg_repro.txt` §2: skipped=25, parsed=0). The oracle's 517 comes from all other lines. The shape is unhandled by **both** implementations — catastrophically by the extractor (file-level rejection) and silently by the oracle (line-level skip with a misattribution side-effect, §4). `REAL_GRADLE_EVIDENCE_REPORT.md` §3 wording ("oracle reads 517") stands as written but this nuance is now on record.

## 4. O-RG-1 — CONFIRMED (oracle tuple artifact)

Code-level (`tools/oracle_gradle.py::parse_node`): the arrow regex captures `33.4.0-jre (*)` as `selected`; the subsequent `re.sub(r"\s*\(\*\)\s*$", "", body)` strips only the **left** body; `version = selected` keeps the marker. Empirically: `parse_node('com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)')` → `version='33.4.0-jre (*)'`.

**Effect on the reported comparison: none on counts** — the extractor emitted the same marker-carrying version (as UNRESOLVED), so the 2 MISSING arise from the confidence-class mismatch (UNRESOLVED vs expected VERIFIED) regardless of the marker; 0 WRONG either way. The artifact matters for remediation sequencing only: fixing the extractor alone would flip these into false WRONG/MISSING pairs against the stale oracle tuple — hence the paired-remediation requirement in both proposals.

## 5. Real `(n)` semantics — CONFIRMED, strengthened

The report's explanation (real Gradle 9 `(n)` = unresolvable-configuration markers at depth 0/1 and project references) is verified with exact decoration-model depths (`n_depth_check.txt`):

- mockito: 15 depth-1 `(n)` tree nodes (direct declarations), 2 project references, depth-0 configuration headers; **0 `(n)` nodes at edge positions (depth ≥ 2)**.
- micrometer: 78 depth-1, 4 project references, headers; **0 at depth ≥ 2**.
- **No-promotion check: 0** — `union of depth≥2 (n)-marked identities across both samples = 0`; `mockito VERIFIED edges touching a depth≥2 (n) identity = 0`. No direct dependency was promoted to VERIFIED by the extractor. The 11 mockito depth-1 `(n)` identities (e.g. `net.bytebuddy:byte-buddy:1.17.7`) are direct declarations counted, never edged.
- Cross-configuration coincidence noted for the record: artifacts that appear `(n)`-marked as depth-1 declarations in unresolvable configurations (e.g. `api`) legitimately appear VERIFIED as children in *resolvable* configurations on their own resolved evidence — independent evidence units, not promotion (26 identity coincidences enumerated, all of this benign class).

## 6. Downstream CycloneDX / SPDX / join — CONFIRMED

Re-verified from the preserved payloads (`rg_verify2.txt` §6):

- mockito-core: CDX components 0 (0 gradle-string), SPDX relationships 0 (0 gradle-string) — matches the **established envelope**: `gradle dependencies` text is a resolved-graph evidence tier, not an SBOM-manifest tier; the accepted R2.6.2 probe payload shows the same empty-`sbom` shape. Zero leak, zero overclaim.
- micrometer-core: trivially zero (0 edges).
- `verified_edge_join`: mockito `edges_seen=101, matched=0, parented=0` — npm-only join per binding invariant #3 ("One join … npm-only today"). Expected behaviour, not a defect.

## 7. Process compliance

- Zero repository modifications on the evidence branch (verified); preserved raw reports byte-untouched (all reproduction fixtures live in `fr3_review/scratch/`).
- Evidence-only discipline held: findings are registered, not implemented; no coverage claims beyond the 2-project JVM-only Gradle 9.x sample; HikariCP/jacoco rejection recorded.
- The driver exited 1 **because** two oracle comparisons failed — correct gate behaviour (no silent pass).

## 8. Limitations of this review

1. Same 2-project sample as the evidence (no additional projects added during review).
2. The oracle's micrometer direct-declaration count (295) includes the 54 skip-orphans misattribution — the "517 VERIFIED" expectation is therefore itself partially distorted by the unhandled shape; the F-RG-2 proposal's paired oracle fix addresses this. This does not soften F-RG-2: whether 517 or somewhat fewer is the true expected set, the extractor's answer of **0** is the defect under review.
3. Review reproduced the comparison and shape mechanics; it did not re-scan the real projects end-to-end (the overnight payload artifacts were re-inspected instead — scanner code is byte-identical between `3d1ec9c` and `3563a0e`).

**Readiness:** F-RG-2 and F-RG-1 are **ready for separate implementation authorization** (proposals delivered; F-RG-2 first). Blocked pending that authorization: extractor/oracle changes; integration of anything into `feature/r2-multiecosystem-graph`; production/push; R3.
