# TASK6_OUTSTANDING_RISKS.md
## Outstanding Limitations, Risks and Registered Follow-ups · 2026-11-12

None of the items below is a new regression; each is a known, disclosed
boundary of the combined implementation. Severity uses the Task 5 register key.

## Limitations (inherited, disclosed)

1. **npm-only graph extraction (GAP-01/02, P1).** Verified parentage exists
   only for npm `package-lock.json` v2/v3; 13 ecosystems remain
   membership-only. Measured honestly on RailsGoat: `skipped_non_npm: 197`.
   Roadmap Phase R2.
2. **dev/optional/peer edges not edged (GAP-06, P2)**; npm lockfile v1
   unsupported (GAP-07, P2).
3. **GIT/PATH/PLUGIN Gemfile sources uncollected (D-005, P2).** Pre-existing
   parser boundary, deliberately NOT expanded in R1; declared-but-unresolved
   gems surface in the parser's log disclosure. Natural home: R2.
4. **SPDX carries no relationships (GAP-05/P3-3, P2).** Parentage is
   payload-visible and CycloneDX-visible; SPDX consumers see inventory only.
5. **Ambiguity not surfaced in rendered reports (GAP-08, P2).** Excel/PDF show
   `--`/introduced_by; the ambiguity instance lists stay payload-only.
6. **Reachability remains static-table + name-only (GAP-03, P0-adjacent P1).**
   Disclosed in legends; unchanged by R1. Roadmap Phase R4.
7. **27 pre-existing regression failures (GAP-10, P2).** Identical identities
   across three runs; they predate Tasks 2–4 and R1. Roadmap Phase R5 triage.
8. **No CycloneDX JSON-schema validator in-repo.** Validation rests on the
   suite's member-legality tests (CycloneDX 1.5 enum/keys) and Task 6's
   structural consistency checks. A bundled-schema CI gate is a candidate
   R5 item.

## Risks (assessed, none blocking)

9. **Workspace/file endpoint classes have no real benchmark.** Their
   no-dangling behavior is covered by red-first tests only (NodeGoat and
   juice-shop contain no workspace trees). A Yarn/pnpm workspaces benchmark
   would strengthen evidence — R2 territory.
10. **Platform-variant direct stamps.** One DEPENDENCIES name can stamp
    multiple version rows direct (38 names → 52 direct rows on RailsGoat).
    Bundler-consistent; disclosed; no misclassification observed.
11. **Provenance visibility.** `field_provenance` is payload-only; no renderer
    consumes it today (renderers resolve version/fixed_versions/severity
    only — code-verified). Future consumers will see the documented
    ABSENT→UNKNOWN-with-reason ladder behavior for labeled absences.
12. **Excel renderer semantics are pre-existing** (full-word Type,
    introduced_by Parent cells 727 = 681+46, Legend/EPSS note rows) — verified
    identical on the `dcc5146` baseline artifact; recorded as D-007 so they
    are not mistaken for R1 regressions.

## Registered follow-ups awaiting separate approval

- GAP-13: ztask5.md commit-hash correction (no-code doc fix).
- D-005: GIT/PATH/PLUGIN Gemfile sources (ride with R2).
- R2–R5 roadmap phases: extractor expansion, SPDX relationships + ambiguity
  surfacing, computed reachability, corpus/CI matrix.
- Merge/push of `fix/r1-identity-purl`: **not authorized**; branch is 3 commits
  ahead of `fix/f123-remediation`.
