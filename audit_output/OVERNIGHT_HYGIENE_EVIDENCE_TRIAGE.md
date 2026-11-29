# OVERNIGHT_HYGIENE_EVIDENCE_TRIAGE.md

**Task:** nov16task.md §3 — hygiene and remediation triage, 2026-11-16
**Mode:** inventory + classification + proposal only. No code changed by
this triage except where explicitly noted (none qualified as an
unambiguous documentation-only correction this run — see §9).

Method per item: (1) exact code/report/decision/valencode evidence
located and verified at `3fbc317dfbef917ca7205059f81bbbe33936a744`;
(2) classified; (3) approved-proposal check; (4) documentation-only
correction applied only if unambiguous and safe; (5) otherwise a proposal
is queued in `OVERNIGHT_REMEDIATION_BACKLOG.md` — never implemented
without separate authorization.

---

## Item 1 — F-RG2-R1 (Low): oracle diagnostic display truncation

- **Code evidence:** `tools/oracle_gradle.py:253-256, 261-262` — six
  diagnostic print statements slice the detail lists `sorted(...)[:5]`.
- **Report evidence:** FRG_2_INDEPENDENT_REVIEW.md §1/§5 — counts and
  underlying sets are complete (printed count 23 == module-API set 23);
  display truncated only.
- **Classification: bounded code remediation (tools/-only, display).**
  Not documentation-only (changes tool output format).
- **Approved proposal:** none. → Backlog B-1 (full-set print or raised
  slice; red-first = fixture with >5 missing identities asserting the
  full tuple list appears).

## Item 2 — F-RG2-R2 (Low, latent): empty-string `parent_requested_version`

- **Code evidence:** `analysis/lock_graph/gradle.py:337-338` —
  `qualifiers["parent_requested_version"] = parent.get("requested_version",
  "")`; platform/`(n)`-class parents carry `"requested_version": ""`
  (gradle.py:148, 172), so their children would receive an empty-string
  qualifier value.
- **Report evidence:** FRG_2_INDEPENDENT_REVIEW.md §1 F-RG2-R2 — 0
  occurrences on both real corpora; no fabrication (value honestly empty).
- **Classification: bounded code remediation (or explicit payload-contract
  disclosure).** Latent only.
- **Approved proposal:** none. → Backlog B-2 (omit the qualifier when the
  parent has no requested version, OR document the empty-string form as
  contract + consumer-tolerance test; red-first fixture = synthetic
  platform+`(n)` parent with a child).

## Item 3 — F-RG2-R3 (Info): commit-subject "§5" mangling

- **Evidence:** commit `3fbc317` subject reads "(5)-hardening" where
  "§5 hardening" was intended (character mangling at commit time);
  F_RG_2_IMPLEMENTATION_REPORT.md uses §5 correctly.
- **Classification: documentation/history cosmetic — RECORD-ONLY.** The
  subject is immutable history (rewriting = rebase, prohibited §0.4).
  The correction already exists on the record (review finding +
  decision log D-032/D-033 context). No action.

## Item 4 — R-FR3-2 (Low): S3/S5 contended budget headroom ~1.15×

- **Code evidence:** `tests/test_redos_budget.py:563`
  (`test_fr3_s3_eight_spinner_isolation`), `:616`
  (`test_fr3_s5_below_budget_under_concurrent_load`).
- **Report evidence:** FR3_INDEPENDENT_REVIEW.md (R-FR3-2 Low) — under
  heavy contention the S3/S5 margins are ~1.15×; measured distributions
  documented in the F-R3/S2 calibration studies. The current S2 v4
  envelope + floor redesign addressed S2; S3/S5 were explicitly inspected
  in the S2 v4 correction report §3 ("NO CHANGE required") and have been
  green in every full run since.
- **Classification: test-only (robustness margin study).** No production
  impact; the concern is potential environment-sensitivity of two
  concurrency tests.
- **Approved proposal:** none. → Backlog B-3 (bounded margin-measurement
  study 12+12 under calibrated contention; adjust margins only with
  distribution evidence, mirroring the S2 v3→v4 discipline).

## Items 5a/5b/5c — F-R4-A / F-R4-B / F-R4-C (Low, Go/Rust disclosure hygiene)

- **Report evidence:** R2_4_FINAL_REVIEW.md §3/§4 (lines 75-78, 112-125)
  and summary table (lines 172-174): all three are "bounded
  disclosure-hygiene items… none affects correctness".
- **Code evidence:** `analysis/lock_graph/gomod.py` (envelope vocabulary,
  :162 region — non-graph content in a `go-mod-graph.txt`-named file
  answers `NO_VERIFIED_EDGES` instead of `UNSUPPORTED_FORMAT`); child-side
  source provenance not emitted on edges (parent-side only);
  `analysis/lock_graph/cargo.py` (AMBIGUOUS candidate lists can repeat
  the same name@version string for multi-source instances; probed
  `['d@1.0.0', 'd@1.0.0']`).
- **Classification: all three bounded code remediation** (extractor-level,
  disclosure quality; zero identity-correctness impact).
- **Approved proposal:** none. → Backlog B-4 (F-R4-A envelope vocabulary),
  B-5 (F-R4-B child provenance), B-6 (F-R4-C candidate dedupe per the
  R2.3 yarn convention). Each: red-first fixture + oracle pairing per the
  R2.4 oracle structure; batch candidate for a single authorized hygiene
  implementation.

## Item 6 — F-R5-1R (Low, reporting accuracy): R2.5.1 report "seven failed" wording

- **Report evidence:** R2_5_1_FINAL_REVIEW.md:78 and :161 — the remediation
  report §2 says "7 red-first tests failed" but the empirical
  reconciliation is 6 failed + 1 preservation test passed by design.
- **Classification: documentation-only — CLOSED via record convention.**
  The project's established convention (closure-audit finding F-A1:
  historical reports are left unmodified; corrected labels are recorded
  in the later review document) already produced the authoritative
  correction in R2_5_1_FINAL_REVIEW.md. Editing a historical delivery
  report post-review would violate that convention. No action beyond
  this triage record.

## Item 7 — D-005: Gemfile GIT/PATH/PLUGIN sources not collected

- **Code evidence:** `scanner/manifests/gemfile_lock.py` — the parser
  tracks top-level section headers including PATH/GIT/PLUGIN
  (`:46-51`), but spec collection only covers the GEM section's specs
  blocks; GIT/PATH/PLUGIN declared gems surface only via the parser's
  log disclosure. R1/W3 closed the DEPENDENCIES classification gap
  (GAP-09); the GIT/PATH/PLUGIN source-collection gap was registered as
  D-005 (2026-11-11) and carried through R2.5 (railsgoat provenance work
  did not extend collection).
- **Classification: evidence task + bounded feature work** (new evidence
  sources; requires real GIT/PATH/PLUGIN-bearing Gemfile.lock fixtures —
  railsgoat-main has none? to be established in the task itself).
- **Approved proposal:** none (registered follow-up only). → Backlog B-7
  (scoping proposal first: corpus survey for real GIT/PATH/PLUGIN locks,
  then red-first extractor+oracle work).

## Item 8 — GAP-13 (P3): task-package documentation drift

- **Report evidence:** TASK5_GAP_REGISTER.md:28 — ztask5.md cites Task 4
  as `f3b2e8c` (nonexistent; actual `dcc5146`); no PROGRESS.md exists.
- **Location fact:** `ztask5.md` is an untracked file in the PROTECTED
  repository `R-SecOpsX_V11` (verified: no `ztask5.md` exists in the
  P0_AUDIT worktree).
- **Classification: documentation-only — BLOCKED in this worktree.** The
  fix target is inside the protected repository, which nov16task.md §0.1
  forbids modifying. Recorded as a blocker; actionable only under a
  separate V11-maintenance authorization. The decision ledger and gap
  register already carry the correct hash on the record.

---

## §9 Documentation-only corrections applied this run

**None.** Rationale: the only documentation-only item (GAP-13) targets the
protected repository (blocked), and F-R5-1R is closed by the existing
record convention (historical reports unmodified). No unambiguous,
safe, in-worktree documentation correction presented itself. This
satisfies §3.4 conservatively: "make only unambiguous documentation-only
corrections supported by evidence" — zero qualified.

## §10 Cross-checks performed

- All code evidence verified at the current integrated HEAD (no stale
  line numbers).
- No proposal exists for any backlog item (checked the audit_output
  register: the only standing approved proposals are F_RG_2 (delivered)
  and F_RG_1 (awaiting authorization)).
- No code, test, or fixture modified by this triage (read-only greps and
  report reads only).
