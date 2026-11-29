# B-2 · Latent Metadata Hygiene (F-RG2-R2) — Evidence + Remediation Proposal (tasks.md §5)

**Date:** 2026-11-17 · **Type:** evidence-led assessment + separate proposal (NO implementation — the recorded disposition makes the contract design choice at authorization time)
**Finding:** F-RG2-R2 (Low, latent, cosmetic) — `FRG_2_INDEPENDENT_REVIEW.md` §1 R2; assessment `B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md` §B-2.

## 1. Defect (re-verified and reproduced this run)

`analysis/lock_graph/gradle.py:368-369`:

```python
if not parent_is_project and parent.get("not_resolved"):
    qualifiers["parent_requested_version"] = \
        parent.get("requested_version", "")
    resolution_status = "GRADLE_VERSION_NOT_RESOLVED"
```

A child beneath a **2-part platform+`(n)`-parent** (`com.example:platform -> (n)`) receives the qualifier `parent_requested_version: ""` — an empty string that discloses nothing. Reachability is **synthetic-only**:

- **Red probe reproduced** (this run, `b2_probe.py` + `fixture_platform_n_parent_with_child.txt`, extractor run in isolation): the platform+`(n)`-parent-with-child shape emits `qualifiers {"configuration": …, "parent_requested_version": ""}`, `resolution_status=GRADLE_VERSION_NOT_RESOLVED`, `kind=""` (UNRESOLVED class, no fingerprint).
- Contrast shapes behave correctly (no qualifier): platform-selected-to-real-version parent, ordinary 3-part conflict parent.
- **Real corpora: 0 occurrences** (re-verified this run: mockito 106 edges + micrometer 547 edges, both preserved copies — `parent_requested_version` absent in any form, empty or non-empty).
- The F-RG-1 `-> (*)` corner sets a nonempty requested version (M10 pin), so the empty case remains strictly the platform+`(n)`-parent shape.

## 2. Impact analysis (unchanged from the recorded finding)

- **Metadata-only**: `resolution_status` is driven by the `not_resolved` flag, never by the qualifier value; classification, provenance identity and fingerprints are unaffected (UNRESOLVED edges mint none).
- **Zero CDX/SPDX surface**: the affected edge class is UNRESOLVED; the established VERIFIED-only exporter envelope means downstream artifacts see nothing (R2.6.1 verified-veronly).
- No fabrication occurs (nothing is invented); the issue is disclosure *noise*/contract cleanliness only.

## 3. Disposition status — implementation NOT authorized here

The recorded disposition (`B1_B7_HYGIENE_BACKLOG_ASSESSMENT.md` §B-2 item 13) is *"REMEDIATE (option a) or DOCUMENT (option b) — a design choice **at authorization time**"*. tasks.md §5 step 6 forbids production changes in this documentation/evidence task. **Therefore no code/test change was made; this proposal is the deliverable.**

## 4. Remediation proposal (separate authorization required)

### Option (a) — omit-when-empty (recommended)

One-line change at `gradle.py:368`: emit `parent_requested_version` only when the parent actually has a printed requested version:

```python
if not parent_is_project and parent.get("not_resolved"):
    if parent.get("requested_version"):
        qualifiers["parent_requested_version"] = parent["requested_version"]
    resolution_status = "GRADLE_VERSION_NOT_RESOLVED"
```

- **Consistency argument:** the node's own `requested_version` qualifier is already emitted only-when-present (`gradle.py:352`); the parent-side qualifier should follow the same rule. Empty-string emission is the inconsistency.
- **Required tests (red-first):** the synthetic platform+`(n)`-parent pin asserting the qualifier is **absent** (currently red); preservation pins that the non-empty parent-requested-version case still discloses the value; ordinary-conflict and platform-selected shapes unchanged.
- **Gates:** gradle suite (60/60 + new pins); real-corpus extractions byte-identical pre/post (0 occurrences ⇒ no payload change on real inputs); oracle unaffected (identity-only, no qualifiers); full regression 27/5,085/66 identities `f62c7e25`; npm byte-stability `67e638d8`.
- **Risk:** negligible (0 real occurrences; payload qualifier of an UNRESOLVED edge class).

### Option (b) — document the empty-string form

Keep emission; add a synthetic consumer-tolerance pin asserting the empty-string form is tolerated, and document the shape as valid payload contract (module docstring + handover limitation note). No extractor change.

### Recommendation

**Option (a)** — one line + two small pins, strictly more consistent with the existing emit-only-when-present rule, and it removes the only payload shape that discloses an empty string. Option (b) is acceptable if payload-shape stability is preferred over cleanliness. Either way: isolated branch off the feature tip, red-first, review-then-integrate, single-commit rollback.

## 5. Acceptance per tasks.md §5

- *"behavior is demonstrably correct or item is blocked with reproducible reason"*: **demonstrated** — the trait is reproduced synthetically (probe preserved) and shown absent on all real inputs; implementation is gated on the authorized design choice, recorded as **PARTIAL (proposal delivered; implementation BLOCKED pending per-item authorization)**.
