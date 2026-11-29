# cyclonedx16/REVIEW_PACKAGE.md — independent review entry point

**Subject:** CycloneDX 1.6 offline schema remediation — commit
`34b07ed8dd15f4b66296636fc8943f773b96735d` on `fix/cyclonedx16-offline-schema`
(parent `f100e3e493719a79d0901117cf089732475badf8` = current `feature/r2-multiecosystem-graph`
HEAD; NOT integrated).

**Read in order:**
1. `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_IMPLEMENTATION_REPORT.md` — delivery report
   (provenance, red-first, offline proof, semantic comparison, erratum §14).
2. `audit_output/B1_SKIP_PROMOTION_INVESTIGATION.md` — the triggering investigation
   (note its mechanism claim is corrected by the implementation report §14).
3. The task authorization (CycloneDX 1.6 offline schema remediation) for scope.

**Diff review:**
- `git show --stat 34b07ed` — exactly 6 files: 1 production
  (`analysis/validation/sbom_conformance.py`, 95 lines) + 4 vendored schema files under
  `schemas/cyclonedx/1.6/` + 1 new test file. No other change.
- Review focus: (a) the 1.6 branch performs zero network I/O and the non-1.6 path is
  byte-unchanged; (b) hash verification + `$id` identity + explicit failure semantics (no
  silent skip / no fallback); (c) manifest hashes match the vendored bytes (recompute
  `sha256sum`); (d) the two external `$ref` resources resolve via the referencing Registry
  offline; (e) public signature/behavior preserved (semantic battery 4/4 identical).

**Provenance (re-verify independently):**
- Official URL(s) in `schemas/cyclonedx/1.6/MANIFEST.json`; retrieved 2026-11-17 from
  `github.com/CycloneDX/specification` (Apache-2.0 LICENSE fetched same day).
- sha256: schema.json `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` ·
  spdx.schema.json `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` ·
  jsf-0.82.schema.json `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae`.
- Raw fetches preserved under `audit_output/cyclonedx16/raw/` for byte-comparison against
  the vendored copies.

**Red-first reproduction (from the committed state alone):**
- Materialize pre-fix `analysis/validation/sbom_conformance.py` from
  `git show f100e3e:…` into a temp workspace (or a temp worktree at `f100e3e` with the new
  test file copied in) and run `tests/test_cyclonedx16_offline_schema.py` → expect
  **7 failed / 1 passed** (the run's evidence: implementation report §7; the sequencing
  deviation and the 6/2-vs-7/1 accounting note are disclosed there).

**Primary evidence (`audit_output/cyclonedx16/logs/`):**
- `preflight.txt` · `offline_driver.py` + `offline_run.txt` (52 passed / 0 HTTP attempts,
  network hard-blocked) · `full_regression.log` (27/5,085/66) + `failure_ids_norm.txt`
  (`f62c7e25` byte-identical) · semantic comparison outputs (implementation report §10).

**Review boundaries:** read-only; the verdict does NOT authorize integration, push,
production, or R3. Ledger updates follow the review, not this package.
