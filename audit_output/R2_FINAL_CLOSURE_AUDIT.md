# R-SecOpsX — R2 Final Closure Audit
## Read-Only Independent Verification and Release-Readiness Assessment · 2026-11-15

**Auditor:** independent closure audit per the approved read-only mandate.
**Audit baseline:** working tree of `D:\data\Code test\R-SecOpsX_P0_AUDIT` (nothing modified; audit artifacts only under `audit_output/r2_closure_audit/`).
**Inheritance discipline:** every section distinguishes **[VERIFIED]** (reproduced by this audit) from **[INHERITED]** (delivery claim inspected but not re-executed). Expensive scans were NOT re-run (mandate §4.4); their preserved artifacts were independently inspected, and the one expensive reproduction the mandate demands — the full regression — WAS re-executed.

**Final verdict (§6 framework): CLOSED WITH DISCLOSED EXCEPTIONS.**
Separate decisions: R2 technical closure = **CLOSED WITH DISCLOSED EXCEPTIONS** · Production/main-branch integration readiness = **NOT READY (separate approval required)** · Remote push readiness = **NOT READY (separate approval required)** · R3 planning readiness = **READY**.

---

## 1. Executive summary

1. **Repository integrity [VERIFIED]:** HEAD `cc28ddb8562563ca…` on `feature/r2-multiecosystem-graph`; tag `r1-validated-20261112` → `c350b07` (tag object verified); 23-commit linear ancestry R1→R2.6; the feature branch exists **only locally** (no `origin/` ref); `fix/r251-ruby-defects` still points at the same commit; working tree contains **zero production source/test/fixture modifications** (only the runtime cache `data/.vuln_cache.json`, pre-existing behavior, plus pre-existing untracked artifacts).
2. **The one known incorrect VERIFIED edge [VERIFIED, reproduced]:** Gradle `(n)` marker → exact-version VERIFIED edge. Root cause: `analysis/lock_graph/gradle.py:78` in `_parse_node()` strips the `(n)` suffix and treats the REQUESTED version as resolved. Reproduced on a minimal inline fixture during this audit. It **can affect real Gradle trees** (the parser applies to any real `gradle dependencies` output), but no real Gradle evidence is currently scanned (CLI absent — GAP-R2-08), so impact is latent. Registered as F-1 (R2.2 final review, D-015) with red-first remediation gated behind separate approval. Classification: **PASS_WITH_DISCLOSED_EXCEPTION**.
3. **Benchmark reconciliation [VERIFIED from preserved artifacts]:** all 23 R2.6 scan payloads exit 0; JSON = CycloneDX = SPDX component counts identical per payload; per-benchmark counts match the R2.1–R2.5.1 baselines exactly (NodeGoat 1091/3856 + join 681/277/77/14; railsgoat 246=232V/10A/4U; Rust 125/65; Maven 131/166; yarn ×4; pnpm 1365; poetry 90; uv 8; CPM 200/112; corpus 1/2/3). Aggregate-count equality is NOT treated as proof of per-relationship correctness — see §6 caveat.
4. **Regression [INDEPENDENTLY REPRODUCED]:** full suite re-run by this audit: **5,009 passed / 27 failed / 67 skipped (24:09)**; failure identities **27/27 byte-identical** to the established baseline (`f62c7e25…`); targeted/R2/R1-compat suites: **294 passed, 0 failures**; npm byte-stability re-proven (double-run identical; canonical-identical to the stored R2.3 artifact `67e638d8…`, 1928 edges).
5. **Capability [VERIFIED]:** the 10 capability checks re-executed on NodeGoat and railsgoat payloads (capability, not accuracy; RCMSP untouched).
6. **Report-accuracy finding F-A1 (this audit, Low):** the R2.6 acceptance report labels W1 "PASS" (with an in-line discordance note) and the overall result "all ten acceptance criteria PASS" — underplaying the known incorrect VERIFIED edge. Per the user's adjudication, the correct labels are **W1 = PASS_WITH_DISCLOSED_EXCEPTION** and **R2.6 = completed validation phase with a documented exception**. This audit records that correction; the R2.6 report itself was left unmodified (read-only mandate).

## 2. Audit scope and methodology

- **Scope:** R2.1–R2.6 programme closure — repository integrity, 11-ecosystem coverage, the R2.6 synthetic exception, benchmark reconciliation, cross-format consistency, vulnerability capability, regression/compatibility, outstanding-risk ownership.
- **Method:** read-only. Git/CLI inspection; targeted code reading; independent re-execution of the full regression + targeted suites + byte-stability + capability instruments; independent inspection of all 23 preserved R2.6 scan payloads; re-use of committed checkers (`tools/crossformat_check.py`) rather than re-writing equivalents.
- **Evidence index:** §11 (commands, exit codes, artifact paths, hashes).
- **Non-goals honored:** no source/test/fixture changes; no branch/commit/merge/push; no R3 start; no fixture rescan unless required (none required — preserved payloads sufficed for every workstream except the mandated regression reproduction).

## 3. Repository and ancestry verification [VERIFIED]

| Check | Command | Result |
|---|---|---|
| Branch / HEAD | `git branch --show-current; git rev-parse HEAD` | `feature/r2-multiecosystem-graph` @ `cc28ddb8562563ca6eb135bba6aca3c6e8d19aa3` == expected |
| R1 tag | `git rev-parse r1-validated-20261112^{commit}`; `git cat-file -t` | `c350b0711c277bf4a08f81c3081234d13f48cbae` (tag object `d91dce0`) — matches expected `c350b07` |
| Ancestry | `git merge-base --is-ancestor c350b07 cc28ddb` → TRUE; `git rev-list --oneline r1-validated-20261112..HEAD` | **23 commits**, linear: R2.1a `b179eb5` → R2.1c/d/e → R2.2a–f → R2.3a–d → R2.3fix a/b/c → R2.4a/b → R2.5a/b → R2.5.1 `cc28ddb`. No unexpected commits |
| Task 2–4 commits | `git log` | `8c7e036` / `d39b2aa` / `dcc5146` present below R2.1a (ancestors of R1 tag line) — intact |
| R2.5.1 branch | `git rev-parse fix/r251-ruby-defects` | `cc28ddb8…` — same commit as feature HEAD (residual pointer, disposition open) |
| Push/merge check | `git remote -v; git branch -a; git for-each-ref` | remote `origin` (github.com/ramuatnet/R-SecopsX) has **only** `origin/main`, `origin/master` — **feature branch never pushed**; no merge commits in ancestry (all single-parent, linear) |
| Working tree | `git status --porcelain; git diff --name-only HEAD` | tracked diff = `data/.vuln_cache.json` ONLY (runtime cache; pre-existing dirty behavior, now `5b49119…`); untracked = `audit_output/`, `data/.intel_feed_cache.json`, `data/.maven_pom_cache.json`, `data/outputs/`, juice-shop zip, `p0_acceptance_out/` — all pre-existing or R2.6 validation artifacts; **no source/test/fixture changes** |
| Other branches | `git for-each-ref refs/heads` | all historical branches intact (`fix/dependency-evidence-gate` @ 8c7e036, `fix/dependency-quarantine-edge-join` @ d39b2aa, `fix/f123-remediation` @ dcc5146, `fix/r1-identity-purl` @ c350b07, `integration/dependency-evidence-r1` @ c350b07, `fix/report-integrity` @ 889170a, `main` @ efec8f4) |

## 4. Eleven-ecosystem coverage matrix [VERIFIED registry + INHERITED phase evidence]

Registry at HEAD verified live: 23 dispatch entries (`analysis/lock_graph/registry.py` — read via import this audit; zero uncommitted source diffs). Edge-capable formats are marked **E**; manifest/envelope formats **M**.

| # | Ecosystem | Dispatch | Evidence tier | V/A/U semantics | Real-corpus evidence | Oracle | Full-pipeline exercised |
|---|---|---|---|---|---|---|---|
| 1 | npm | `package-lock.json` **E** (+ membership) | resolved lockfile (v2/v3 only — GAP-07 for v1) | VERIFIED = authoritative lockfile topology (child may be `UNRESOLVED_FROM_TOPOLOGY` — standing convention); join skips incomplete identities | **REAL, project-committed** (NodeGoat, juice-shop, crAPI, wrongsecrets, semkernel) | Task-6-era oracle + 681/277/77/14 join baseline [INHERITED, cross-checked] | Yes (R2.6 W2) |
| 2 | Yarn v1 | `yarn.lock` **E** | per-entry dependencies, constraint-resolvable | VERIFIED / AMBIGUOUS (candidates) / UNRESOLVED | **REAL, project-committed** (4 probes: sk1/sk2/oa/auto) | `tools/oracle_yarn.py` (fresh interval engine) [INHERITED, counts reproduced by scans] | Yes (R2.6 W2) |
| 3 | pnpm | `pnpm-lock.yaml` **E** (v5.4/6.0/6.1/9.0) | snapshot relations | VERIFIED / UNRESOLVED | **TOOL-GENERATED** (pnpm import) — project-committed **NOT_ESTABLISHED** | `tools/oracle_pnpm.py` (1365/1365) [INHERITED] | Yes (R2.6 W2, dual-evidence probe, disclosed) |
| 4 | Poetry | `poetry.lock` **E** | package.dependencies constraints | VERIFIED / AMBIGUOUS / UNRESOLVED | **REAL, project-committed** (DVAP) | `tools/oracle_poetry.py` (90/90) [INHERITED] | Yes |
| 5 | uv | `uv.lock` **E** | requires-dist | VERIFIED / UNRESOLVED | **REAL, project-committed** (flask) | `tools/oracle_uv.py` (8/8) [INHERITED] | Yes |
| 6 | Maven | `dependency-tree.txt` **E**; `pom.xml` **M** | resolved `dependency:tree` | VERIFIED (resolved tree); project-root parents standing | **REAL but TOOL-GENERATED** (committed mvn trees: BenchmarkJava 131, WebGoat 166) | `tools/oracle_maven.py` [INHERITED] | Yes |
| 7 | Gradle | `gradle-dependencies.txt` **E**; `build.gradle`/`settings.gradle` **M**; `gradle.lockfile` **M** | resolved-evidence-required | VERIFIED — **with the F-1 `(n)` defect (§5)** | **SYNTHETIC fixtures only** — CLI absent (**GAP-R2-08**); real evidence gated | `tools/oracle_gradle.py` (fixture) [INHERITED] | Fixture-level only |
| 8 | Go | `go-mod-graph.txt` **E**; `go.mod` **M** (declarations); `go.sum` **M** (membership) | resolved module graph / declarations / checksums | VERIFIED (graph tier) / tallies (never edges for M) | REAL envelopes + membership (crAPI, wrongsecrets); graph tier **NOT_GENERATABLE** (no `go` CLI — GAP-R2-08) | `tools/oracle_go.py` (11/11) [INHERITED] | Yes (envelope tier) |
| 9 | Cargo/Rust | `Cargo.lock` **E** (formats 1–4); `Cargo.toml` **M** (tallies) | resolved parent-child | VERIFIED / AMBIGUOUS (bare-name ×2 instances) | **REAL, project-committed** (project 125, corpus, argip) | `tools/oracle_cargo.py` (6/6; project 125/125) [INHERITED] | Yes |
| 10 | Ruby/Bundler | `Gemfile.lock` **E** (GEM/GIT/PATH/PLUGIN provenance); `Gemfile` **M** | constraint-resolvable over resolved specs (verbatim platform matching post-R2.5.1) | VERIFIED / AMBIGUOUS / UNRESOLVED | **REAL, project-committed** (railsgoat 246=232V/10A/4U; corpus ×2) | `tools/oracle_rubygems.py` (independent interval engine; railsgoat 4/4) [INHERITED] | Yes |
| 11 | NuGet/.NET | `packages.lock.json` **E**; `project.assets.json` **E**; `packages.config` **M**; `Directory.Packages.props` **M** (CPM) | resolved restore targets / CPM tallies | VERIFIED (targets tier); props/config = declarations, never edges | REAL props (semkernel 200, autogen 112); **lock tiers fixture-only** (0 real lockfiles in corpus) | `tools/oracle_nuget.py` (3/3) [INHERITED] | Yes (props tier; lock tiers via fixtures/W1) |

**Classification honored:** no fixture validation is described anywhere as real-world benchmark validation; Gradle remains fixture-only; pnpm remains tool-generated; Go/Rust metadata artifacts remain not-generatable.

## 5. R2.6 synthetic exception investigation (Gradle `(n)`) — classification: **PASS_WITH_DISCLOSED_EXCEPTION**

| Item | Finding [all VERIFIED this audit] |
|---|---|
| Fixture / expected relationship | `audit_output/r26/synthetic_tree/services/java/gradle-dependencies.txt`: line `\--- org.gradle.test:gd-c:3.0.0 (n)` with child `org.gradle.test:gd-d:4.0.0`. Expected (independent graph): the `(n)` marker means the requested version was **NOT resolved** — correct answer is any non-VERIFIED state (no exact-version VERIFIED edge at parent_version 3.0.0) |
| Actual extracted relationship | `gd-c@3.0.0 → gd-d@4.0.0, confidence=VERIFIED` (preserved W1 payload + fresh minimal reproduction this audit: `r2_closure_audit/logs/audit_w3_gradle_repro.txt`) |
| Root cause (file, function, line) | **`analysis/lock_graph/gradle.py:78`**, in `_parse_node()`: `body = re.sub(r"\s*\([nc]\)\s*$", "", body)` strips BOTH `(c)` (constraint) and `(n)` (not-resolved) and returns a normal resolved identity node — the `(n)` state is not retained anywhere in the node dict, so downstream edge construction marks it VERIFIED (edges built in `extract()`, lines ~135–235) |
| Can it produce an incorrect VERIFIED relationship? | **Yes** — reproduced deterministically this audit on a minimal inline fixture |
| Synthetic-only or real-tree risk? | **Real-tree capable**: real `gradle dependencies` output prints `(n)` whenever a requested version was conflicted out; the parser would mint VERIFIED relationships at unresolved versions for such lines. **Currently latent**: no real Gradle evidence is scanned (CLI absent — GAP-R2-08), so no real corpus is affected today |
| Registered? | **Yes** — F-1 (R2.2 final review, D-015, Medium latent), carried through R2.3–R2.6 ledgers; GAP-R2-08 closure prerequisite |
| Assigned remediation phase? | Red-first remediation registered as a follow-up requiring **separate explicit approval** (D-015 conditions; R2.6 proposal §5 open items; R2.6 report §15(a)) |
| Does the acceptance report describe it accurately? | **Partially — finding F-A1 (Low):** `R2_6_FINAL_INTEGRATION_REPORT.md` discloses the discordance prominently (W1 table row, §4 verdict note, §12) but labels W1 "PASS" and the overall result "all ten acceptance criteria PASS". Per the user adjudication, the correct classification is **PASS_WITH_DISCLOSED_EXCEPTION** and the acceptance wording should distinguish successful integration validation from complete correctness. This closure audit carries the corrected labels; the R2.6 report is left unmodified (read-only mandate) |
| Aggregate-invisibility guard | The incorrect edge is NOT absorbed into an aggregate PASS anywhere in this audit: it is reported as a standalone classification above and as a row in the risk register (§10, F-1) |

## 6. Real benchmark reconciliation [VERIFIED from preserved payloads]

Independently re-tabulated from all 23 preserved payloads (`audit_output/r26/results/w2_*_summary.json` + payload files; full table with commands/SHA-256s/exit codes in `r2_closure_audit/logs/audit_w4_reconcile.txt`):

- **Every scan exit code = 0.** JSON = CycloneDX = SPDX component counts identical for every payload (1091, 166, 1091, 370, 321, 1183, 1643, 75, 99, 6, 0, 197, 689, 112, 65, 1, 3, 3, 0, 1675, 747, 57, 0).
- **Baseline matches (exact):** NodeGoat sbom 1091 + edges 3856 + join matched 1063 / parented 681 / ambiguity 277 / versions 77 / root 14 / unmatched 28; juice-shop 166/0 (corpus has no committed lockfile — disclosed); pnpm probe npm 3856 + pnpm 1365 (1360V/5U); yarn sk1 1114 (1084V/2A/28U), sk2 1045 (1018V/2A/25U), oa 2309 (2207V/67A/35U), auto 3794 (3696V/86A/12U); DVAP poetry 90 (75 sbom); flask uv 8; Maven BenchmarkJava 131 / WebGoat 166 (all VERIFIED); railsgoat 246 = 232V/10A/4U with sbom 197 == Task 6; semantic-kernel nuget 200 (+ new npm/yarn measurements 2181/2159 — no prior baseline, recorded); autogen nuget 112; rust 125V/65 sbom; corpus 1 / 2V+3 / 3; argip manifest envelopes (collector 22 declarations, 17 inherited).
- **Every delta explained** (pnpm dual-evidence join shift 678 vs 681; wrongsecrets per-unique-identity membership 76 = 36 go.mod + 40 go.sum; maven_wg sbom 0 = no pom in prepared input; corpus_crates declared envelope; props = tallies never edges). Two R2.6 instrument-error scans (wrong DVAP target; project-specific evidence filenames) preserved and corrected — disclosed, not hidden.
- **Caveat honored:** matching aggregate counts are NOT proof of individual-relationship correctness. Per-relationship correctness rests on the independent oracles (R2.1–R2.5.1 delivery evidence) plus the W1 independent expected graph; this audit verified counts, disclosure structure, and the ONE known incorrect relationship (§5). A full per-edge oracle re-validation across all 21 benchmarks was not re-run (mandate §4.4 — existing oracle evidence sufficient).

## 7. Cross-format consistency [VERIFIED spot-checks + INHERITED sweep]

- This audit re-ran the committed checker independently on NodeGoat and railsgoat output dirs: **exit 0, 18/18 PASS assertions each** (`r2_closure_audit/logs/audit_w5_cdx_*.txt`) — component identity, PURL consistency, dependency refs, zero dangling, zero invented, no duplicates, provenance, direct/transitive consistency, summaries.
- Full 24-payload sweep [INHERITED from R2.6, logs preserved]: zero non-PDF failures; JSON=CDX=SPDX parity per payload (recomputed independently in §6).
- **PDF coverage disclosure (explicit, per mandate):** PDF validation was demonstrated on **three** full-format scans only (W1 synthetic, NodeGoat, railsgoat — the largest real corpus included). **20 scans ran `--no-pdf`.** This is NOT universal PDF validation; it is a documented, bounded demonstration of the PDF tier on representative payloads.
- SPDX: relationships section limited to the disclosed payload-only parentage subset (Task 6 check pins this; GAP-05 partially addressed — see §10).

## 8. Vulnerability capability validation [VERIFIED]

Re-executed this audit on NodeGoat and railsgoat payloads (`r2_closure_audit/logs/audit_w6_*.txt`) — 10/10 capabilities present in both, plus the synthetic payload (inherited): direct-vs-transitive vuln classes (NodeGoat 9 Direct / 122 Transitive vuln-bearing), dependency depth (100% populated), multiple introduction paths (727 / 125 records), multi-parent identities (1063 / 41), multi-version identities (198 / 4), ambiguous relationships with candidate disclosure (39 join + 10/10 edges on railsgoat), unresolved disclosures, evidence-source traceability (provenance on every record; evidence_source per edge), identity consistency (PURLs across formats), reachability fields (capability only), vuln→record association (131 pkgs/312 vulns; 38/226). **This demonstrates payload capability, not detection accuracy, prioritization accuracy, or production readiness. RCMSP untouched.**

## 9. Full regression and failure-identity comparison [INDEPENDENTLY REPRODUCED]

| Check | Expected (delivery claim) | This audit's independent run |
|---|---|---|
| Full suite | 5,009 / 27 / 67 | **5,009 passed / 27 failed / 67 skipped** (24:09) — `r2_closure_audit/logs/audit_full_regression.log` |
| Failure identities | 27/27 identical | **27/27 byte-identical** to `task6_failure_ids.txt` (normalized hash `f62c7e25…`); diff EMPTY — 0 new, 0 disappeared, 0 changed |
| Targeted/R2/R1-compat | suites green | **294 passed, 0 failures** (18 modules incl. lock-graph ×11, join, CDX-ref, FND-03 span, quarantine-join, Gemfile classification, Task-4 F-1/2/3 remediation, dependency-intelligence evidence) |
| npm byte-stability | preserved | **re-proven**: double-run byte-identical; canonical-identical to stored R2.3 artifact (`67e638d8`, 1928 edges) — `r2_closure_audit/logs/audit_w7_byte_stability.txt` |
| Determinism | stable fingerprints | W1 run2 vs run3 edge sets + fingerprint multisets identical [INHERITED, artifacts preserved]; all VERIFIED fingerprints unique, non-VERIFIED mint none |
| CycloneDX / contract / FND-03 | green | included in the 294 (CDX ref resolution 12, contract 13, FND-03 15) |

The 27 failures are all **pre-existing pre-R2 identities** (corpus replay, privacy, supply-chain trust, fuzz targets, self-SBOM, dead-code CI/Guard, span layer, G035 register, AIBOM conformance) — unchanged across R2.1–R2.6 and unrelated to dependency-graph code. Per the mandate, the unchanged aggregate is NOT treated as the sole evidence: the byte-identical identity set is, and no R2-touched test appears among them.

## 10. Outstanding risk and limitation register

| ID | Description | Severity | Evidence | Impact | Owner/phase | Status | Recommendation (no implementation) |
|---|---|---|---|---|---|---|---|
| F-1 / GAP-R2-08 | Gradle `(n)` marker → exact-version VERIFIED edge (`gradle.py:78`) | **Medium (latent)** | §5 of this audit; W1 payload; repro log | Incorrect verified parent identity possible on real trees once Gradle evidence is scanned; blocks real-Gradle evidence tier | Registered follow-up, separate approval required | **Open** (reconfirmed) | Red-first remediation + real-Gradle evidence generation as ONE pre-approved task before production Gradle claims |
| GAP-R2-08 (CLI) | No `gradle`/`go`/`cargo` CLIs in environment | Medium (evidence) | R2.2/R2.4 reports | Gradle/Go-graph/Cargo-metadata tiers cannot be regenerated or cross-checked offline | Evidence establishment phase | **Open, accepted** | Generate real artifacts in an environment with the toolchains; then re-oracle |
| pnpm-real-world | Project-committed pnpm lockfile evidence NOT_ESTABLISHED | Medium (evidence) | R2.3 remediation report (disclosure) | pnpm tier validated on tool-generated import only | Evidence establishment | **Open, accepted** | Acquire a project-committed pnpm lockfile corpus |
| go-metadata / cargo-metadata | `go mod graph` / `cargo metadata` artifacts not generatable | Medium (evidence) | R2.4 report | Depest tiers rely on committed graph files; fixtures only | Evidence establishment | **Open, accepted** | Same as GAP-R2-08 |
| .NET-lock-tiers | 0 real packages.lock.json/project.assets.json in corpus | Medium (evidence) | R2.5 report | Lock-tier extraction fixture-validated only | Evidence establishment | **Open, accepted** | Acquire real .NET lockfiles |
| csproj | csproj not registry-dispatchable | Low | R2.5 report | .NET project refs unseen as envelopes | Registered follow-up | **Open** | Add dispatch entry with disclosed envelope in a hygiene batch |
| GAP-07 | npm lockfile v1 unsupported (v2/v3 only) | Low | TASK5_GAP_REGISTER | Legacy npm estates produce no lockfile rows | Roadmap Phase 2 (low) | **Open** | Disclose + optionally support v1 |
| Pipenv | `Pipfile.lock` membership-only (disclosed envelope) | Low | R2.1 delivery | No pipfile edges; membership only | Not scheduled | **Open, accepted** | Keep disclosed; revisit if demand exists |
| D-005 | Gemfile GIT/PATH/PLUGIN specs excluded from membership parser | Low | R2.5/R2.5.1; W1 PATH provenance | PATH/GIT gems edge-validated but absent from SBOM membership | Registered follow-up | **Open** | Extend `scanner/manifests/gemfile_lock.py` membership (separate approval) |
| GAP-05 | SPDX relationships limited to payload-only parentage subset | Low | Task 6 check; §7 | SPDX consumers see partial parentage | Roadmap Phase 3 | **Partially addressed, open** | Complete relationship parity or disclose per consumer |
| GAP-08 | Ambiguity disclosures not rendered in Excel/PDF | Low | TASK5_GAP_REGISTER | Readers can't distinguish unknown vs ambiguous parents | Roadmap Phase 3 | **Open** | Render `parent_resolution` markers |
| GAP-03 | Reachability = static-table name-only matching | **P1 (P0-adjacent)** | TASK5_GAP_REGISTER; W4 (capability only) | Reachable-vulnerable conclusions can mis-attribute | Roadmap Phase 4 | **Open, accepted as disclosed** | Import-graph work in a later phase; do not claim accuracy |
| F-R4-A | non-graph `go-mod-graph.txt` answers NO_VERIFIED_EDGES not UNSUPPORTED_FORMAT | Low | R2.4 final review | Cosmetic envelope vocabulary | Hygiene batch | **Open** | Fold into hygiene batch |
| F-R4-B | child-side source provenance not emitted (parent-side only) | Low | R2.4 final review | Reduced provenance fidelity on child endpoints | Hygiene batch | **Open** | Hygiene batch |
| F-R4-C | AMBIGUOUS candidate lists may repeat name@version strings | Low | R2.4 final review | Disclosure noise; decision correct | Hygiene batch | **Open** | Dedupe in hygiene batch |
| F-R5-1R | R2.5.1 report overclaims "seven failed" (actually 6 failed + 1 preservation pass) | Low (reporting) | R2.5.1 final review | Documentation accuracy only | Recorded | **Open** | Correct wording when reports are next revised |
| F-A1 (**NEW, this audit**) | R2.6 acceptance report verdict wording too strong (W1 "PASS", overall "all ten criteria PASS") | Low (reporting) | §5 of this audit; user adjudication | Acceptance nuance understated | This audit records corrected labels | **Open (wording recorded)** | Apply PASS_WITH_DISCLOSED_EXCEPTION / documented-exception wording in any successor report revision |
| GAP-01/02 | (were) npm-only extraction / non-npm join absent | P1 → | R2.1 delivery + join tallies | — | Roadmap Phase 2 | **Closed** by R2.1–R2.5 extractors + ecosystem-scoped join (all 11 ecosystems edge-capable; by_ecosystem tallies verified) |
| GAP-04 | CycloneDX scoped-ref mismatch | P2 → | R1 delivery; test_cyclonedx_ref_resolution 12/12 in this audit's 294 | — | R1 | **Closed** (R1 `c350b07`) |
| GAP-09 | Gemfile direct-stamp indentation heuristic | P2 → | R1 delivery; Gemfile suite 8/8 in this audit | — | R1 | **Closed** (R1) |
| F-6 | audit_output staging/tests duplicate pruning (process hygiene) | Info | R2.2 review | Clutter only | Registered | **Open** | Housekeeping task |
| GAP-13 | ztask5.md hash documentation error | Info | TASK5_GAP_REGISTER | Documentation only | Registered | **Open** | Doc fix |

No previously disclosed limitation was marked resolved except GAP-01/02/04/09, each with concrete closure evidence (R2 extractors / R1 commits + passing suites re-verified this audit).

## 11. Evidence references and reproduction commands

| Evidence | Path / command |
|---|---|
| Repo integrity | commands in §3 (read-only git inspections); audit log `r2_closure_audit/logs/` |
| Gradle `(n)` repro | `r2_closure_audit/logs/audit_w3_gradle_repro.txt` (minimal inline fixture through `gradle.extract`) |
| Benchmark reconciliation | `r2_closure_audit/logs/audit_w4_reconcile.txt` + `audit_output/r26/results/w2_*_summary.json` (each embeds command, exit code, input SHA-256s, counts, join, artifacts) |
| Cross-format spot re-checks | `python -I tools/crossformat_check.py <outdir>` → `audit_w5_cdx_{nodegoat,railsgoat}.txt` (exit 0, 18 PASS each) |
| Capability reproduction | `python -I audit_output/r26/w4_payload_capability.py <clean_report.json>` → `audit_w6_*.txt` |
| Full regression | `python -m pytest tests/ -q --tb=no -rf` → `audit_full_regression.log` (5,009/27/67, 24:09) |
| Failure-identity diff | `grep '^FAILED ' … | sed -E 's/^FAILED //; s/ - .*//' | sort` vs `audit_output/logs/task6_failure_ids.txt` → EMPTY diff, hash `f62c7e25d16a9839` |
| Targeted suites | 18-module pytest run → 294 passed (§9) |
| npm byte-stability | `r2_closure_audit/logs/audit_w7_byte_stability.txt` (double-run identical; vs stored artifact `67e638d8`) |
| Preserved R2.6 evidence | `audit_output/r26/` (instruments, synthetic tree, expected graph, 24 payloads, 40+ logs) |
| Payload hashes (spot) | W1 run2 `4ffe3d07…`, nodegoat `1a54e042…`, railsgoat `1102e007…` |

## 12. Findings with severity and recommendations

1. **F-1 / GAP-R2-08 (Medium, latent, reconfirmed + root-caused):** Gradle `(n)` → VERIFIED; `analysis/lock_graph/gradle.py:78` `_parse_node()`. Recommendation: red-first remediation bundled with real-Gradle evidence generation (separate approval); keep real-Gradle evidence gated until fixed.
2. **F-A1 (Low, reporting accuracy — new):** R2.6 acceptance wording too strong; corrected labels recorded here (W1 = PASS_WITH_DISCLOSED_EXCEPTION; R2.6 = completed validation phase with documented exception). Recommendation: carry these labels into any successor documents.
3. **Evidence-tier gaps (Medium, accepted):** pnpm real-world, Go graph artifacts, cargo metadata, .NET lock tiers — all disclosed; recommend an evidence-establishment activity before making production claims for those tiers.
4. **Low hygiene set:** F-R4-A/B/C, F-R5-1R, GAP-05 completion, GAP-07/08, csproj, D-005, F-6, GAP-13 — batch under one approval.
5. **No new correctness defects** were found in any independently executed check.

## 13. Final R2 closure decision

- **R2 technical closure: CLOSED WITH DISCLOSED EXCEPTIONS.** R2 objectives (11-ecosystem verified-graph architecture, one walk, one contract, ecosystem-scoped join, SBOM bridge, cross-format consistency) are achieved and independently verified; the known incorrect VERIFIED edge (F-1) has an approved disposition (registered, disclosed, remediation gated) and does not disappear inside any aggregate PASS in this audit. Every other open item is documented in §10 with owner and recommendation.
- **Production/main-branch integration readiness: NOT READY.** Requires explicit approval plus, in this auditor's assessment, prior disposal of the F-1 remediation (for any Gradle-bearing production use) and the evidence-tier establishment items where production claims would depend on them.
- **Remote push readiness: NOT READY.** The feature branch has never been pushed; pushing is an outward-facing action requiring its own explicit approval.
- **R3 planning readiness: READY.** Closure evidence is complete and reproducible; the §10 register is the planning input.

## 14. Recommended next-phase prerequisites

1. Explicit approval for: (a) F-1 red-first remediation (+ real Gradle artifact generation), (b) Low-hygiene batch (F-R4-A/B/C, F-R5-1R, GAP-05/07/08, csproj, D-005, F-6, GAP-13), (c) evidence-establishment activity (pnpm real-world, Go/cargo metadata, .NET lockfiles).
2. Only then: production-integration decision for `feature/r2-multiecosystem-graph` @ `cc28ddb`, followed by a push decision.
3. R3 planning may proceed in parallel (read-only) using this register.

---

### Completion confirmation

- Final verdict summarized (§13): **CLOSED WITH DISCLOSED EXCEPTIONS** for R2 technical closure; production/push NOT READY; R3 planning READY.
- Material findings: F-1 (reconfirmed, root-caused), F-A1 (report wording), evidence-tier gaps, Low hygiene set — §12.
- Unresolved approval decisions: F-1 remediation; hygiene batch; evidence establishment; production integration; push; R3 start; `fix/r251-ruby-defects` branch disposition.
- Repository state preserved: verified in §3 (working tree unchanged except pre-existing runtime-cache behavior; no new tracked modifications).
- **No source changes, test changes, fixture changes, commits, branches, merges, or pushes occurred during this audit.** Audit artifacts exist only under `audit_output/r2_closure_audit/`.

**Audit stops here. R3 and production integration await explicit approval.**
