
---

## ADDENDUM · 2026-11-17 — F-CDX16-R4 erratum: clarification of the §16 cache-hash claim

**Status:** dated addendum appended under the `DOCUMENTATION_ONLY` disposition of
finding **F-CDX16-R4** (`audit_output/CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md`
§5-R4; decisions D-040/V-033). **Everything above this line is the historical
2026-11-17 delivery record and is intentionally preserved unmodified** (same
discipline as the B-1 census erratum: historical reports are never rewritten in
place; corrections are recorded in dated later documents or addenda).

### A1. The original claim

§16 ("Dirty-state preservation"), sentences:

> "cache excluded from the commit; **content hash unchanged during this task** —
> all runs used `-B -p no:cacheprovider` and the offline driver"

### A2. Why the claim is unsupported

No end-of-task cache-hash measurement was preserved from the implementation
session, so "content hash unchanged during this task" was never measurable at
the time it was written. The preserved record demonstrates that the cache
content **differs** between this report's own implementation-era preflight
fingerprint and every later observation — the claim has no supporting evidence
and is contradicted by the preserved before/after fingerprints.

### A3. Evidence actually available (fingerprints only)

| Fingerprint (sha256[:16] of `data/.vuln_cache.json`) | Recorded at | Source |
|---|---|---|
| `e67879a57573c228` | implementation-era preflight (before the implementation runs) | `audit_output/cyclonedx16/logs/preflight.txt:14` |
| `dab348e44c8484c1` | independent-review / disposition time (D-040/V-033) | `CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md` §2 |
| `c494b680ecd32280` | after the F-CDX16-R2/R3 remediation-era mandated gate runs (D-042/V-035) | `PROJECT_VALIDATION_LEDGER.md` V-035 cache-refresh row |
| `c494b680ecd32280` | 2026-11-17 overnight pre-work snapshot (unchanged since V-035) | `audit_output/overnight_nov17/snapshot/pre_work_snapshot.txt` |

The content change(s) occurred at unrecorded moment(s) between the
implementation-era preflight and the D-040 review observation.

### A4. Later independently established facts (not available when §16 was written)

1. Scan-driven cache refresh is expressly rule-permitted dirty-state movement;
   the dirty-state *shape* (the single `M data/.vuln_cache.json` entry) was
   preserved byte-identically throughout the workstream, and the cache was
   never committed or normalized.
2. The independent review (`CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md`,
   D-040/V-033) and the F-CDX16-R2/R3 review (D-042/V-035) each found the
   then-current cache state consistent with the disclosure; **no
   implementation-correctness conclusion is affected** — §16's other
   assertions (cache excluded from the commit; dirty-state shape preserved)
   remain accurate.
3. The refresh mechanism was disclosed and accepted in D-042/V-035:
   "cache content was refreshed `dab348e44c8484c1…` → `c494b680ecd32280…` by
   the remediation-era mandated gate runs (scan-driven, rule-permitted)".

### A5. What remains artifact-verified only

The exact refresh moment(s) — and whether the content changed once or several
times between `e67879a57573c228` and `dab348e44c8484c1` — are **artifact-verified
only** (V-035 evidence class): neither verifiable nor precisely refutable after
the fact. Reading guidance: §16's "content hash unchanged during this task"
should be read as **unsupported (withdrawn)**. The accurate statement is: "no
end-of-task measurement was preserved; the cache content demonstrably changed
at some unrecorded moment via the rule-permitted scan-driven refresh mechanism;
all preserved fingerprints are recorded in A3."

### A6. Cross-references

- Disposition: `audit_output/CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md` §5-R4
  (`DOCUMENTATION_ONLY`), §10 (unresolved evidence gap), §9 (accepted limitations).
- Decisions/validations: D-040, V-033 (`audit_output/D040_V033_LEDGER_SYNC_VALIDATION.md`),
  D-042, V-035 (cache-refresh row, evidence-class `ARTIFACT-VERIFIED`).
- Independent review: `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md`.
- Implementation-era preflight: `audit_output/cyclonedx16/logs/preflight.txt`.
- Erratum task evidence: `audit_output/overnight_nov17/r4/` (pre-edit copy,
  fingerprint verification, path checks).
