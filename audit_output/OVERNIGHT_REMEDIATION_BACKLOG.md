# OVERNIGHT_REMEDIATION_BACKLOG.md

**Task:** nov16task.md §3 — remediation backlog produced from the overnight
triage, 2026-11-16. **This backlog authorizes nothing.** Every item
requires a separate explicit authorization before implementation.
Ordering is a recommendation by value/risk, not a schedule.

| ID | Item | Class | Files (bounded) | Proposed first step | Priority |
|---|---|---|---|---|---|
| — | **F-RG-1** conflict+elision remediation | bounded code remediation (approved proposal `F_RG_1_REMEDIATION_PROPOSAL.md`; readiness `F_RG_1_OVERNIGHT_READINESS_REPORT.md` = READY_FOR_AUTHORIZATION) | gradle.py + oracle_gradle.py + test_lock_graph_gradle.py | authorize → implement per the proposal matrix (8 scenarios incl. F-RG-2 compatibility pin); mockito 103/103 + micrometer exact-agreement gates | **1** (already proposal-approved, awaiting authorization) |
| B-1 | F-RG2-R1 oracle diagnostic truncation | bounded code remediation (tools-only) | tools/oracle_gradle.py:253-262 | proposal: print full sets (or raise slice) + fixture test asserting full tuple lists; no accounting change | 2 |
| B-2 | F-RG2-R2 latent empty-string `parent_requested_version` | bounded code remediation or contract disclosure | analysis/lock_graph/gradle.py:337-338 | proposal: decide omit-vs-document; synthetic platform+`(n)`-parent fixture; consumer-tolerance test | 3 |
| B-3 | R-FR3-2 S3/S5 contended headroom | test-only margin study | tests/test_redos_budget.py:563,616 | proposal: 12+12 contention-margin distribution study (S2 v3→v4 discipline); adjust only on evidence | 4 |
| B-4 | F-R4-A go-mod-graph envelope vocabulary | bounded code remediation | analysis/lock_graph/gomod.py (:162 region) | proposal: UNSUPPORTED_FORMAT for non-graph content + oracle pairing + red-first fixture | 5 |
| B-5 | F-R4-B child-side source provenance | bounded code remediation | analysis/lock_graph/gomod.py | proposal: attach child source/source_kind to edges (universe already holds it) + oracle pairing | 5 |
| B-6 | F-R4-C AMBIGUOUS candidate dedupe | bounded code remediation | analysis/lock_graph/cargo.py | proposal: dedupe candidate strings per the R2.3 yarn convention + red-first probe fixture (`d@1.0.0` ×2) | 5 |
| B-7 | D-005 Gemfile GIT/PATH/PLUGIN sources | evidence task + bounded feature work | scanner/manifests/gemfile_lock.py (+ tests/oracle) | scoping proposal: real-corpus survey for GIT/PATH/PLUGIN locks → then red-first implementation | 6 |
| B-8 | GAP-13 task-package documentation drift | documentation-only — **BLOCKED** (target = protected R-SecOpsX_V11/ztask5.md) | none in this worktree | requires separate V11-maintenance authorization; correct hash already on record in ledgers | 7 (blocked) |
| — | F-RG2-R3 commit-subject "§5" | record-only (immutable history) | — | no action; correction on record | closed |

**Standing rule honored:** no item above has an approved implementation
authorization except F-RG-1's *proposal* (which itself states it does not
authorize implementation). Nothing in this backlog may start without an
explicit per-item or per-batch authorization.
