# R2_1_FINAL_REVIEW.md
## Consolidated Final Review of R2.1 — Python Verified Dependency Graphs · 2026-11-12

**Mode:** read-only review — no source, test, fixture, branch, or commit changes; no merge/push.
**Scope under review:** `feature/r2-multiecosystem-graph` @ `1bcd061` (R2.1a–e: `b179eb5`, `1170ad8`, `1394837`, `09db252`, `1bcd061`), parent `c350b07` (validated R1 integration).
**Review areas (6):** (1) commit/branch integrity · (2) contract compliance & confidence semantics · (3) constraint-matcher correctness · (4) join ecosystem-scoping & identity · (5) npm compatibility & regression discipline · (6) evidence/oracle validity & disclosure honesty.

---

## 1. Executive verdict

**R2.1 is accepted-quality and R2.2-ready.** All five commits verified against
the base; the architecture honors every approved invariant (single gate,
single PURL authority, single join, no AMBIGUOUS→VERIFIED conversion, npm
untouched, quarantine intact); both extractors are independently
oracle-validated on real corpora; the full-regression failure set is
byte-identical to the standing baseline. Three findings — one latent
semantic inconsistency, one normalization duplication, one process
inconsistency — all Low severity, none blocking, each with a recommended
one-point remediation.

## 2. Area findings

### Area 1 — Commit/branch integrity ✅

Linear chain verified: `c350b07 → b179eb5 → 1170ad8 → 1394837 → 09db252 → 1bcd061`,
one parent each; HEAD on `feature/r2-multiecosystem-graph`; tag
`r1-validated-20261112` and branch `integration/dependency-evidence-r1`
preserved untouched; source tree clean vs HEAD (only pre-existing cache
dirty-file + untracked `audit_output/`). File inventories match the delivery
report §2 exactly.

### Area 2 — Contract compliance & confidence semantics ✅

`analysis/lock_graph/contract.py`: VERIFIED requires a scanner.purl-resolvable
identity on BOTH sides (unit-pinned); AMBIGUOUS passes through with candidates
and never carries a fingerprint; envelope counts verified-only with casefolded
tally keys (the two contract bugs found red-first in R2.1a are fixed and
regression-pinned). The five-way evidence distinction is structurally
enforced: contract edges cannot become parent stamps unless `confidence ==
"VERIFIED"` (join filter, `scanner/dependency_intelligence.py:507`).

### Area 3 — Constraint-matcher correctness ✅ with one Low finding

`analysis/lock_graph/versions.py` (self-contained; `packaging` unavailable —
disclosed): exact/caret/tilde/wildcard/range/exclusion/union semantics
unit-tested and oracle-cross-validated on 90 real DVAP declarations + 8
flask declarations, 0 mismatches. Slice bounds comply with the FND-03 span
table (`WINDOW_M1/M2/1` from `analysis.spans`).

- **Finding F-1 (Low, latent):** the exact-`!=` branch returns **True** for an
  unparseable version (`satisfies("unknown-version-x", "!=1.2.3") → True`,
  verified empirically), inconsistent with `==` (False) and wildcard-`!=`
  (False) which both return False for `ver is None`. Currently harmless: any
  VERIFIED edge built on an unresolvable version is downgraded to UNRESOLVED
  by `contract.build_edge`'s purl guard, so no incorrect edge can ship.
  **Recommended remediation (one line, R2.2's first commit):** add
  `if ver is None: return False` to the exact-`!=` branch
  (`versions.py`, `_eval_branch`), plus a unit test.

### Area 4 — Join ecosystem-scoping & identity ✅ with one Low finding

The join gate opens to the approved ecosystem set with canonical aliases
(`_canonical_join_ecosystem`, `scanner/dependency_intelligence.py:366+`);
identity keys are ecosystem-scoped `(eco, norm_name, version)` — an npm edge
cannot stamp a PyPI record (structural; test-pinned). PyPI identity uses PEP
503 normalization; DVAP scan shows honest per-ecosystem behavior (55 matched /
38 parented / 13 `ambiguous_multiple_parents` / 20 unmatched; by_ecosystem
tallies additive; existing summary keys unchanged).

- **Finding F-2 (Low, consolidation):** PEP 503 normalization exists in
  three identical copies — `poetry.py:_norm_pypi`, `uv.py:_norm_pypi`,
  `scanner/dependency_intelligence.py:_norm_identity_name`. Equivalence is
  fixture-tested today but drift-prone as ecosystems grow. **Recommended
  remediation (R2.2 first commit):** export one helper from
  `analysis/lock_graph/contract.py`, keep the join's inlined copy with an
  explicit equivalence test, or have all three import one source.

### Area 5 — npm compatibility & regression discipline ✅

The npm engine is untouched (adapter wraps it; original edge fields preserved
— verified on the real NodeGoat lock: 1,928 edges / 1,928 verified, root
edges keep fallback shape). NodeGoat `dependencies[]` byte-identical to the
Task 6 baseline artifact with the final exporter; join tallies 681/277/77/28/0
exact; parity render green; full regression 4,839/27/67 with failure
identities 27/27 identical to baseline (`logs/r21_failure_ids.txt` diff
empty). The R2.1d exporter bridge is the one behavior change to CycloneDX and
it is additive (purl-fallback endpoints), covered by 2 red-first tests.

### Area 6 — Evidence/oracle validity & disclosure honesty ✅ with one Low process finding

Oracles are genuinely independent (own parsers, interval expansion, strict
version tokens, no shared code) and were run end-to-end against scan
payloads, not just extractor output — PASS 90/90 (DVAP) and 8/8 (flask).
Honesty boundaries hold: Pipenv ships UNSUPPORTED-with-disclosure (edges
always empty, GAP-R2-01); project-package edges (8 flask, 3 DVAP)
drop-and-count with disclosed tally (registered follow-up, not silently
fixed); pre-release comparison approximation disclosed in the module
docstring (D-011).

- **Finding F-3 (Low, process):** validation instruments now live in git
  (`audit_output/staging/oracle_poetry.py`, `oracle_uv.py` committed in
  `1170ad8`/`1394837`; `crossformat_check.py` in `09db252`) while the rest of
  `audit_output/` remains untracked — a mixed evidence-location policy.
  **Recommended remediation (decision at R2.2 start):** either promote the
  instruments to `tools/` as first-class utilities (with a smoke test) or
  untrack them; both are defensible, the current mix is not.

## 3. Severity summary

| ID | Finding | Severity | Blocking? |
|---|---|---|---|
| F-1 | `versions.py` exact-`!=` branch: unparseable version satisfies the constraint (latent; purl guard prevents incorrect edges) | Low | No |
| F-2 | PEP 503 normalization duplicated ×3 | Low (drift risk) | No |
| F-3 | Validation instruments half-tracked in git | Low (process) | No |

No Medium/High/Critical findings. No defect requiring immediate
implementation; F-1/F-2 fold naturally into R2.2's first commit, F-3 into an
R2.2 scoping decision.

## 4. Outstanding limitations (unchanged, registered)

Pipenv membership-only (GAP-R2-01) · project-package CycloneDX mapping
registered (R2.6/R3 consideration) · pre-release numeric-prefix approximation
(D-011) · Maven/Gradle/Go/Cargo/Yarn/pnpm/NuGet pending their phases
(R2.2–R2.5) · 27 pre-existing regression failures (GAP-10, R5).

## 5. R2.2 readiness recommendation

**READY FOR APPROVAL.** The R2.1 foundation (contract, registry, join
scoping, oracle pattern, FND-03 discipline) is proven on two real corpora;
R2.2 (Maven/Gradle) can proceed on it, folding F-1/F-2 remediation into its
first commit and taking an explicit F-3 instrument-location decision at
scope confirmation. Maven/Gradle verified edges remain conditional on
resolved-evidence artifacts (GAP-R2-02/08) — the acceptance criteria for
R2.2 must tier accordingly, exactly as the R2.0 roadmap already specifies.

## 6. Evidence index

- Commits/parents: `git log` verified 2026-11-12 (§2 Area 1).
- F-1 probe: `satisfies()` outputs quoted in §2 Area 3.
- Oracle logs: `logs/r21_poetry_dvap_edges.json` + oracle runs PASS ×2;
  scan payloads `data/outputs/r21_bench_{dvap,flask,nodegoat}/`.
- Regression: `logs/r21_full_regression.txt` (4,839/27/67, 20:25),
  `logs/r21_failure_ids.txt` (diff empty).
- Cross-format: PASS ×3 (`logs/r21_crossformat_*.txt`).
- Delivery report: `R2_1_DELIVERY_REPORT.md` (counts consistent with this
  review and the validation ledger V-007/V-008).
