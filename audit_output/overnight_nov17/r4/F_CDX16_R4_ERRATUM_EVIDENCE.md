# F-CDX16-R4 Erratum — Task Evidence (tasks.md §2)

**Task:** F-CDX16-R4 documentation-only clarification of the unsupported cache-hash claim · 2026-11-17 · executed per tasks.md §2
**Deliverable:** dated ADDENDUM appended to `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_IMPLEMENTATION_REPORT.md` (historical record preserved unmodified above the addendum marker)

## 1. Steps executed

1. **Disposition inspected:** `CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md` §5-R4 (`DOCUMENTATION_ONLY`; "erratum note referencing the two fingerprints") and §10 (the claim "can be neither verified nor precisely refuted as to *when* the content changed; only the before/after fingerprints are known").
2. **Claim verified against preserved evidence:** original §16 sentence quoted verbatim in the addendum (`:158-161` region of the pre-edit report); implementation-era preflight fingerprint `e67879a57573c228` confirmed at `cyclonedx16/logs/preflight.txt:14`; disposition-time `dab348e44c8484c1` confirmed in the disposition review; post-R2/R3 `c494b680ecd32280` confirmed in V-035 and re-measured unchanged at the overnight snapshot.
3. **Historical report preserved:** pre-edit copy + sha256 recorded (`report_BEFORE_addendum.md`, sha256[:16] `c514d9c75691e213`); post-edit diff proves the original 174 lines are byte-identical (nothing above the addendum marker changed).
4. **Dated addendum appended** with all required elements: original claim (A1), why unsupported (A2), evidence actually available (A3, fingerprint table), later independently established facts (A4), what remains artifact-verified only (A5), cross-references (A6).
5. **Link/path and consistency checks:** all 8 referenced paths exist; all three fingerprints verified in their cited sources; claim quoted verbatim — ALL PASS (script output preserved in this directory's session log).
6. **No claim overstated:** the addendum explicitly states the refresh moment is artifact-verified only and does not assert when the change occurred; no new performance/coverage/production-readiness claims introduced.

## 2. Evidence files in this directory

- `report_BEFORE_addendum.md` — byte-exact pre-edit copy of the historical report (sha256[:16] `c514d9c75691e213`, 174 lines).
- `addendum_content.md` — the exact appended content (also embedded in the report).

## 3. Acceptance criteria (tasks.md §2)

| Criterion | Result |
|---|---|
| Historical record remains intact | **PASS** — first 174 lines byte-identical (diff empty) |
| Correction explicit, traceable | **PASS** — dated ADDENDUM header naming F-CDX16-R4 + D-040/V-033; all fingerprints cited to sources |
| Does not overstate cache-refresh evidence | **PASS** — refresh moment declared artifact-verified only; withdrawn-claim reading stated |

## 4. Gates

- Path/consistency checks: ALL PASS (§1 step 5).
- `git diff --check` on the staged documentation path: run at commit time (result recorded in the commit evidence log).
- No executable code, schema, pin, manifest, test, or scanner behavior touched: **PASS** (documentation file only; the file was previously untracked — committing it is the authorized status-shape change).

## 5. Commit

- Authorized path committed: `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_IMPLEMENTATION_REPORT.md` only (explicit staging, no `git add .`).
- Commit recorded in `OVERNIGHT_EXECUTION_REPORT.md` §status table (hash captured at commit time).
