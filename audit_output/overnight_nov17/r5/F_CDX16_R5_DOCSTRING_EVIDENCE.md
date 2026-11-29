# F-CDX16-R5 Docstring/Header Hygiene — Task Evidence (tasks.md §3)

**Task:** F-CDX16-R5 documentation/comment-only correction · 2026-11-17 · executed per tasks.md §3
**Disposition source:** `CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md` §5-R5 (`DOCUMENTATION_ONLY`; "separates harmless historical wording (test headers) from operationally misleading wording (the docstring)")

## 1. Findings inspected (exact current locations re-verified at HEAD `0929dbd`)

1. **`analysis/validation/sbom_conformance.py`** — `_attach_official_schema` docstring (lines 311–321): claimed the official schema check "fetches bom-<version>.schema.json, so its outcome depends on the network" — **false for 1.6** since `34b07ed` (vendored, hash-pinned, offline) — and implied loader errors might fall in the fetch-failure tolerance. Code truth re-verified this run: `_load_vendored_schema_16` (sha256 + `$id`, explicit `RuntimeError`, no network/fallback); `_cyclonedx_schema_check` 1.6 branch validates offline via `referencing.Registry`; loader integrity/identity failures return `{"valid": False}` (folded into the result — NOT tolerated); the tolerance is scoped to first-error prefix `"schema fetch failed"` (line 326) — exactly as the disposition stated.
2. **`tests/test_phase4_cbom_conformance.py:350`** — section header "(network; skipped when unavailable)": the network-skip path no longer exists (tests execute with 0 skips; V-035).
3. **`tests/test_phase4_cbom_purpose.py:325`** — same stale header wording.

## 2. Changes made (minimum, wording-only)

| File | Change |
|---|---|
| `analysis/validation/sbom_conformance.py` | docstring rewritten: 1.6 = vendored offline (sha256 + `$id`, no network, no fallback; loader failures → validation errors, never tolerated); other versions = network fetch unchanged; fetch-failure tolerance explicitly scoped to the `"schema fetch failed"` prefix |
| `tests/test_phase4_cbom_conformance.py:350` | header → `# Official-schema validation (CycloneDX 1.6 schema vendored offline; no network)` |
| `tests/test_phase4_cbom_purpose.py:325` | header → `# Official schema validation (CycloneDX 1.6 schema vendored offline; no network)` |

No executable line, assertion, fixture, or test semantics touched. No brittle prose tests created. Diff: +12/−6 across the three files, **comment/docstring lines only** (full diff preserved in `diff_AFTER.txt`).

## 3. Validation

| Gate | Result |
|---|---|
| `python -I -m py_compile` (3 files) | exit 0 |
| Pre-edit test baseline | **56 passed** / 0 failed / 0 skipped (`tests_BEFORE.txt`) |
| Post-edit same suite | **56 passed** / 0 failed / 0 skipped (`tests_AFTER.txt`) — identical outcome |
| `git diff --check` | exit 0 (WHITESPACE_OK) |

## 4. Acceptance (tasks.md §3)

- Comments accurately describe actual behavior: **PASS** (docstring now matches the committed loader/check semantics verified in §1).
- No executable lines or test semantics change: **PASS** (comment-only diff; 56/56 identical pre/post; compile clean).

## 5. Evidence files in this directory

- `tests_BEFORE.txt`, `tests_AFTER.txt` — pre/post suite runs (56 passed both).
- `diff_AFTER.txt` — full working-tree diff of the three files (captured at commit staging).
