# DEV1_INDEPENDENT_VERIFICATION_REPORT.md

**Task:** independent verification of the DEV-1 fresh-checkout line-ending remediation + conditional D-041/V-034 ledger synchronization · 2026-11-17
**Verification verdict: `VERIFIED`** — the remediation fully closes the DEV-1 failure mode; all workstreams independently reproduced in a new fresh checkout. D-041/V-034 appended per the conditional rule.
**Evidence:** `audit_output/dev1_independent_verification/`

---

## 1. Preflight snapshot — PASS

All expected values matched: branch `feature/r2-multiecosystem-graph` @
`d695aa2732cb3ccc28991c335635a22e88ab6316`; parent `34b07ed8dd15f4b66296636fc8943f773b96735d`
exact; source branch `fix/cyclonedx16-offline-schema` @ `34b07ed…`; commit = exactly 2 paths;
no merge commit; D-041/V-034 absent (D-040/V-033 exactly once); status hash `98fadb83a053b2d8`
(7 entries) and cache `dab348e44c8484c1` == the historical reference values; ledger hashes
`3678caec…` / `d944dfe8…`; DEV-1 report present (`0bdacc4f…`); evidence dir present; stash 1
(count only); remotes 24; V11 `889170a`. Deliverable target paths free.

## 2–3. Commit and parent; changed paths — PASS

`d695aa2` (message `fix: preserve CycloneDX schema bytes across checkout`) has exactly two
changed paths: `.gitattributes` (+7) and `tests/test_cyclonedx16_offline_schema.py` (+35).
Single parent `34b07ed`; `rev-list 34b07ed..d695aa2` = 1 (no merge, no extra commits, no
history rewrite).

## 4. Attribute-resolution evidence — PASS

`.gitattributes` diff is append-only: the pre-existing `tests/replay/** text eol=lf` and
`tests/fixtures/baseline/** -text` rules are preserved verbatim; the new block adds exactly
`schemas/** -text` with an explanatory comment. `git check-attr -a`: `text: unset` for
schema.json / spdx.schema.json / jsf-0.82.schema.json (and MANIFEST.json); unrelated paths
(`tests/…`, `analysis/…`, `README.md`) remain `text: unspecified`. Host `core.autocrlf=true`
(system gitconfig) untouched; `core.eol`/`core.safecrlf` unset; no nested attribute files in
tracked content; the only configured filters are stock git-lfs (no `filter=lfs` attribute on
the fixture) — nothing overrides the rule.

## 5. Fresh-checkout methodology

A **new** isolated worktree (`git worktree add --detach`) at exact commit `d695aa2`, under the
host's unmodified `core.autocrlf=true`: no `-c` overrides, no manual line-ending conversion, no
files copied from any prior worktree, no reused checkout, no checkout-filter bypass. The
implementation agent's outputs were not used as the byte source; this verification recomputed
everything with its own script (`verify_bytes.py`).

## 6–7. Three-file byte comparison and SHA-256 — PASS (3/3)

| File | blob==file | sizes | CR/CRLF | SHA-256 (blob = file = pin = manifest) |
|---|---|---|---|---|
| `schema.json` | True | 262,666 = 262,666 | 0 / 0 | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | True | 63,418 = 63,418 | 0 / 0 | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | True | 8,058 = 8,058 | 0 / 0 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

Contrast (pre-remediation, preserved in `cyclonedx16_integration/`): fresh checkout then had
+5,699 CR bytes in schema.json and hashes `4b07c124…`/`3147b879…`/`75430715…`.

## 8. Functional test outputs — ALL PASS (independently executed)

- **D1** `pytest -q tests/test_cyclonedx16_offline_schema.py` → **9 passed / 0 failed / 0 skipped** (8 pre-existing + 1 new DEV-1 guard).
- **D2** the two named affected nodeids → **2 passed / 0 failed / 0 skipped** (no skip).
- **D4** `pytest -q tests/test_phase4_cbom_conformance.py tests/test_phase4_cbom_purpose.py tests/test_v4_validation_modules.py tests/test_v4_real_tool_conformance.py` → **59 passed / 0 failed / 0 skipped** (94 s) — the recorded 59-test selection was established from the remediation report and independently re-executed (REPRODUCED, not merely preserved).

## 9. Offline network proof — PASS

Hard-block harness (source-inspected: patches `requests.get` / `Session.request` /
`Session.send` — the complete `requests` I/O surface — and counts attempts; the schema loader's
module imports contain no network library, so the block covers every actual network path):
**53 passed / 0 failed / 0 skipped, NETWORK_ATTEMPTS_DURING_RUN: 0**. Integrity probes: correct
hashes accepted (D1/D3 green); tampered hash → `schema integrity failure`; missing schema →
`vendored schema missing`; wrong `$id`/manifest version → `schema identity failure` — all
explicit, no silent fallback, no silent skip. External references resolve locally (spdx enum
accepted; jsf signer branches fully dereferenced under block); battery verdicts T/F/F/F
identical to the established semantics.

## 10. Independent assessment of the DEV-1 guard and remediation

1. Original problem genuinely checkout-time CRLF conversion? **YES** (blob LF vs smudged CRLF
   under `autocrlf=true`; two independent pre-fix observations).
2. All three files affected? **YES** (pre-fix: all three differed from pins).
3. Rule prevents conversion on normal checkout? **YES** (two post-fix fresh checkouts, CR=0).
4. Guard catches rule removal/ineffectiveness? **YES** — `check-attr` half goes red if the rule
   is removed; byte-hash half goes red on any drift.
5. Test verifies actual bytes, not just config text? **YES** (sha256 of file bytes vs manifest
   pins + attribute check).
6. Can the failure recur on a fresh clone/worktree with `core.autocrlf=true`? **Not with the
   rule present** (empirically verified); only rule removal regresses it — which the guard then
   flags wherever tests run.
7. Unrelated paths affected? **NO** (scoped `schemas/**`; unrelated attributes unchanged).
8. Loader integrity behavior unchanged? **YES** (commit touches no loader file; failure probes
   identical).

## 11. Final verification verdict

**`VERIFIED`** (all eight questions affirmative with empirical evidence; no limitations beyond:
guard's attribute half skips if git is unavailable; full-suite regression not rerun per
mandate; exotic global smudge filters would be flagged by the guard, not prevented).

## 12. D-041 / V-034 synchronization

Appended (documentation-only) per the conditional rule after VERIFIED:
`PROJECT_DECISION_LOG.md` **D-041** (finding + root cause + commit/parent + two-file scope +
rule + verification result + three hashes + functional outcome + limitations + verdict + no-
publication statement) and `PROJECT_VALIDATION_LEDGER.md` **V-034** (per-check table with
[REPRODUCED]/[PRESERVED] classes). Previous entries preserved; no IDs invented.

## 13–16. Preservation

Dirty state `98fadb83a053b2d8` (same 7 entries) · cache `dab348e44c8484c1` · `stash@{0}` (1,
untouched, contents never inspected) · V11 `889170a` untouched · remote refs 24 unchanged ·
no source/test/schema/.gitattributes modification during this verification · no commit created
by this verification · F-CDX16-R1..R9 dispositions unchanged (DEV-1 closes none of them) ·
B-1 flipper **UNRESOLVED** preserved (fetch failure = FAIL not skip; skip needs ImportError).

## 17. Authorization boundary

Read-only verification + the two authorized ledger appends only. **No push, no deployment.**
Await separate authorization for publication, the R2/R3 hygiene batch, R4/R5/R9 documentation,
or subsequent work.
