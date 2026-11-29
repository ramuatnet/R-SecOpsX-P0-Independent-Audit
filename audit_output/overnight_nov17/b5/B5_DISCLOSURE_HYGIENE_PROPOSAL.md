# B-5 (a/b/c) · Go/Cargo Disclosure-Hygiene Remediation Proposal (tasks.md §8)

**Date:** 2026-11-17 · **Type:** evidence-led assessment + separate proposal — **NO implementation performed** (the recorded disposition requires separate per-batch authorization: `B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md` §8 "This report authorizes nothing"; tasks.md §8 step 9 implemented only-if-authorized)
**Findings:** F-R4-A / F-R4-B / F-R4-C (Low) from `R2_4_FINAL_REVIEW.md` (§:75-78, 112-118, 120-125); assessment §B-5a/b/c (classification C functional, cosmetic severity).
**Probe evidence:** `b5_probe.py` + `b5_probe_result.json` + `b5_probe_run.log` in this directory (all reds reproduced this run at HEAD `40c0b4b`).

## 1. Reproduced findings (this run)

| ID | Site | Observed (red) | Expected (post-fix) | Preservation probes (correct today) |
|---|---|---|---|---|
| B-5a | `analysis/lock_graph/gomod.py:160-162` envelope selection | Non-graph content in a `go-mod-graph.txt`-named file → `graph_status=NO_VERIFIED_EDGES`, `invalid_records=2` (cause not disclosed in the envelope) | `UNSUPPORTED_FORMAT` for non-graph content | Genuine empty file → `NO_VERIFIED_EDGES` (correct); valid graph with edges → `VERIFIED_EDGES_AVAILABLE` 2/2 (correct) |
| B-5b | `analysis/lock_graph/cargo.py:170-175` qualifier construction | Git-sourced child: edge qualifiers carry parent-side `source_kind="registry"` + `source` only; **no `child_source_kind`/`child_source`** although the child's resolved source exists in the universe | child-side source disclosure (`child_source_kind`/`child_source`; `child_revision` if present) per the R2.5.1 Ruby precedent | parent-side disclosure unchanged; identity/confidence untouched |
| B-5c | `analysis/lock_graph/cargo.py:75-83` `_resolve_entry` candidates | AMBIGUOUS candidates `['d@1.0.0', 'd@1.0.0']` (two instances, same name+version, different sources → duplicate strings) | deduped candidate list (R2.3 yarn convention); AMBIGUOUS decision/semantics unchanged (never picked, no fingerprint) | AMBIGUOUS decision itself correct |

## 2. Oracle scope (assessment uncertainties resolved)

- **`tools/oracle_go.py` contains zero `graph_status`/envelope references** (grep verified) — B-5a's envelope vocabulary change needs **no oracle pairing** (identity-set comparison only).
- **`tools/oracle_cargo.py` DOES compare AMBIGUOUS candidate lists exactly** (`amb_bad` compares extractor candidates against `expected_lock()`'s independent TOML walk, `tools/oracle_cargo.py:179-183`) — **B-5c's dedupe must be a PAIRED extractor+oracle change** (both sides dedupe the same way), per the F-RG-1/F-RG-2 paired-change discipline.
- `oracle_cargo.py` reads **no qualifier fields** — B-5b needs no oracle change (assessment's identity-only claim verified).

## 3. Proposed implementation profile (one branch, one commit per finding)

**Branch:** `fix/b5-disclosure-hygiene` off the then-current feature tip. **Batch:** B-5a → B-5b → B-5c ordered commits (red-first each). All three are disclosure-content changes; no schema/pin/manifest change; no identity change.

### Commit 1 — B-5a (gomod envelope vocabulary)
- Red-first tests: non-graph content fixture → expect `UNSUPPORTED_FORMAT` (currently red); preservation: genuine empty file stays `NO_VERIFIED_EDGES`; valid-graph case stays `VERIFIED_EDGES_AVAILABLE`.
- Implementation: in `extract_graph`, classify "no parseable graph records at all" (`edges==[]` AND `invalid_records==len(lines)>0`-style cause evidence) as `UNSUPPORTED_FORMAT` with a limitation line; keep `NO_VERIFIED_EDGES` for genuinely-parsed-but-unverified graphs (incl. the empty file).
- Gates: go suite, full regression identities `f62c7e25` unchanged; report wording for such inputs changes (disclosure-only, sanctioned).

### Commit 2 — B-5b (cargo child-source provenance)
- Red-first tests: git-sourced child → `child_source_kind="git"` + `child_source` disclosed (currently red); path/registry children disclosed likewise; preservation: identity/confidence sets byte-identical pre/post (probe fixtures + real rust lock oracle 125/125 unchanged — oracle reads no qualifiers).
- Implementation: attach child-side `child_source_kind`/`child_source` (and `child_revision` when the universe block carries one) to the edge qualifiers where the resolved child exists in the universe; UNRESOLVED/AMBIGUOUS children carry none (nothing fabricated).
- Downstream: exporters are VERIFIED-identity consumers; qualifiers travel in payload only — CDX/SPDX delta verified zero at implementation (R2.6.1 established envelope).

### Commit 3 — B-5c (candidate dedupe, PAIRED with oracle)
- Red-first tests: multi-source same-version probe → deduped candidates (currently red); AMBIGUOUS semantics pinned (decision + no fingerprint unchanged).
- Implementation: dedupe the candidate string list in BOTH `cargo.py::_resolve_entry` and `tools/oracle_cargo.py::expected_lock` (identical rule: preserve first-occurrence order under the existing `sorted` normalization — decide exact ordering rule once, apply both sides).
- Gates: cargo suite + real rust lock oracle (125/125) unchanged; fixtures with genuine multi-instance ambiguity reconcile.

**Common gates (per finding):** `git diff --check`; full regression 27/5,085/66 with failure identities 27/27 `f62c7e25`; npm byte-stability `67e638d8`; no schema/pin/manifest paths; explicit-path staging; review-then-integrate; single-commit rollback each.

## 4. Acceptance (tasks.md §8)

- *"each supported behavior is fixture-backed; unsupported cases are explicitly disclosed"*: **demonstrated at probe level** (all three reds + preservations reproduced; fixtures preserved in this directory). Implementation remains **BLOCKED pending separate per-batch authorization** — recorded as PARTIAL (proposal delivered).

## 5. References

- Findings: `audit_output/R2_4_FINAL_REVIEW.md` (F-R4-A/B/C)
- Assessment: `audit_output/B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md` §B-5a/b/c, §8 (authorization boundary), §9 (uncertainties — both resolved by this proposal §2)
- Precedents: R2.5.1 child-provenance disclosure (D-020); R2.3 yarn candidate-dedupe; F-RG-1/F-RG-2 paired oracle discipline
