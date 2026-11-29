# DEPENDENCY_AND_RISK_REGISTER.md — SAST Next-Phase Readiness

**Baseline:** `feature/r2-multiecosystem-graph` @ `993f6b8` · **Date:** 2026-11-18
**Scope:** Dependencies, blockers, and regression/security risks for the prioritized SAST work.
**Evidence classes:** DIRECTLY_VERIFIED / HISTORICAL / INFERENCE / RECOMMENDATION / UNVERIFIED (labelled throughout).

---

## 1. Dependency chains (verified ordering)

| Chain | Order | Basis | Class |
|---|---|---|---|
| Rule-YAML path | C1 (PHP YAML, DONE `6e18771`) → C2 (Windows) → C4 (lifecycle) / C5 (ATT&CK mapping) | C1 proves the declarative YAML migration path; C2/C4/C5 extend it | DIRECTLY_VERIFIED (C1 committed) |
| Flag registry | C5-FLAG → A1 (API Security Matrix) | cltask G2.3 orders flag registry before the API matrix feature | HISTORICAL (spec) + DIRECTLY_VERIFIED (C5-FLAG absent) |
| Incremental cache | E3 (cache) → E6 (cache ratio) | E6 cache-hit ratio is meaningless without E3 | HISTORICAL (gap matrix) + DIRECTLY_VERIFIED (E3 absent) |
| Diff-scan safety | E2 equality-gate test → E2 `--diff-scan` flag | The full-vs-diff flag-set equality gate is the test-first prerequisite (full scan = oracle) | HISTORICAL (roadmap) |
| Taint deepening | D2 (interproc, DONE) → D3 (property prop) / D5 (path sensitivity) → D1 (audit doc) | D1 assembles evidence from D2/D3/D5 disclosures | HISTORICAL (gap matrix) + DIRECTLY_VERIFIED (D2 committed) |
| Audit-gate parity | B8 (audit gate, DONE `5476f3b`) → E1 codeFlows parity assertions | Audit gate lands before its codeFlows parity extension | HISTORICAL (roadmap) + DIRECTLY_VERIFIED (B8/E1 committed) |

**Soft blockers (no hard blockers):** C2 needs only the C4-compatible rule schema (no schema change required if reusing existing fields). E3 needs a cold/warm parity corpus that does not yet exist. A1 needs C5-FLAG first.

---

## 2. Regression risk register

| Task | Regression risk | Mitigation | Class |
|---|---|---|---|
| **C2-WIN (recommended first)** | MEDIUM — adds new scannable surface; risk of new FPs on benign Windows scripts; must never execute scripts | Red-first fixtures; positive+negative per rule; family kill switch; assert no-script-execution; full regression + identity-diff | RECOMMENDATION |
| **E3-CACHE** | **HIGH** — correctness-critical; a stale/incorrect cache silently drops findings (FN) | Mandatory cold/warm byte-parity gate; invalidation on rule/config/engine change; fuzz invalidation; never ship without parity | RECOMMENDATION |
| **B3-ID** | MEDIUM — identity changes ripple into baseline, dedupe, diff | Repeated-scan determinism test; material-change identity test; no identity format change without migration | RECOMMENDATION |
| **E2-DIFF** | MEDIUM — diff-scan could omit a changed-line finding (FN) | Equality gate (diff subset == full oracle) tested FIRST; determinism | RECOMMENDATION |
| **E4-SUP** | LOW — additive report-only audit; never auto-delete; precedence unchanged | Stale-suppression is reported not removed; precedence regression test | RECOMMENDATION |
| **C4-LIFE** | LOW — additive schema field | Schema back-compat test; existing rules unaffected | RECOMMENDATION |
| **C5-ATTACK** | LOW — additive mapping field | Every rule resolves to a technique or explicit NONE; report snapshot | RECOMMENDATION |
| **D3/D5 (semantic)** | MEDIUM — unverified behavior; a change could shift FP/FN | Probe-first (fixture audit) to establish real behavior BEFORE any change; no claim without evidence | RECOMMENDATION |

---

## 3. Security / false-positive / false-negative implications

| Area | Implication | Direction | Class |
|---|---|---|---|
| C2 Windows scripts | PS/BAT/VBS currently unscanned | **FN** (miss malicious Windows scripts) — C2 reduces this | DIRECTLY_VERIFIED |
| E3 cache | Wrong invalidation | **FN** (stale cache hides findings) — highest FN risk in the backlog | INFERENCE (from design) |
| E2 diff-scan | Diff omits changed-line finding | **FN** — mitigated by equality gate | INFERENCE |
| E4 suppression | Stale suppression | **FN-by-suppression** (real finding masked) — E4 surfaces it | DIRECTLY_VERIFIED |
| C2 rule patterns | Over-broad PS patterns | **FP** (benign scripts flagged) — mitigated by negative fixtures + word-boundary/context | RECOMMENDATION |
| D5 path-sensitivity | Missing branch-conditional handling | **FP and/or FN** — probe first | UNVERIFIED |
| B3 identity | Wrong/duplicate IDs | **FP** (dup findings) or **FN** (missed regression) | INFERENCE |

---

## 4. Blockers

| Blocker | Blocks | Severity | Class |
|---|---|---|---|
| No cold/warm parity corpus | E3 | SOFT — build corpus first | DIRECTLY_VERIFIED |
| `config/flags_registry.py` absent | A1 (API matrix) | SOFT — C5-FLAG first (cltask G2.3) | DIRECTLY_VERIFIED |
| Rust core not built | span-layer grammar + fuzz (A2) | PARKED by design (cltask Appendix A) — do NOT build Rust to un-skip | DIRECTLY_VERIFIED |
| Official SARIF schema not vendored | E1 authoritative schema validation | SOFT — structural validation only today (disclosed) | DIRECTLY_VERIFIED |
| SCA/advisory workstream | G0-A2-005 corpus drift | OUT_OF_SCOPE (boundary) | HISTORICAL |

No hard blocker prevents the recommended first task (C2-WIN).

---

## 5. Explicitly deferred (with reasons)

- **E3 incremental cache (full):** design-first (key + invalidation matrix) + missing parity corpus; HIGH regression risk. Revisit after C2.
- **A1 API Security Matrix:** multi-PR feature; needs C5-FLAG first (cltask G2.3); exceeds single-phase scope. High value, large scope.
- **D3/D5 semantic deepening:** unverified behavior; **probe-first** (fixture audit) before any implementation claim.
- **C4 lifecycle / C5 ATT&CK-CAPEC:** additive governance/mapping; do after C1/C2 prove the YAML path. Low detection value.
- **E6 telemetry percentiles:** low value without E3/E2; revisit alongside E3.
- **Rust-dependent (A2):** parked by design — not a SAST gap to close now.
- **SCA/advisory:** out of SAST scope.

---

## 6. Residual limitations / unverified items (disclosed)

- D3 (property propagation) and D5 (path sensitivity) **behavior is UNVERIFIED** — this review did not execute fixture probes; it recorded that the behavior is unverified. No claim is made about whether a real gap exists.
- The full test suite was **not executed** in this read-only review; test counts (275 test files) and skip markers were inspected, and the gap-matrix/regression results are **historical** (from the prior overnight record), not re-run here.
- Gap-matrix statuses were **cross-checked against source code** for the candidate areas (C2/E3/E2/E4/C4/C5/E6/D3/D5/B3/G0-R5/E1/FLAG/Rust) but the ~46-row matrix as a whole was read, not every row independently re-verified.
- `R-SecOpsX_V11` was **not accessed**; protected root `reports/`, `quarantine/`, `backup/` contents were **not read**.
