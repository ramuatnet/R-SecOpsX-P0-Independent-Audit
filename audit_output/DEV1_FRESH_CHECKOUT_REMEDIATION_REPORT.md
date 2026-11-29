# DEV1_FRESH_CHECKOUT_REMEDIATION_REPORT.md

**Task:** DEV-1 fresh-checkout schema line-ending remediation · 2026-11-17
**Status: REMEDIATED AND VALIDATED — all gates green; local commit created on `feature/r2-multiecosystem-graph`; NOT pushed.**

---

## 1. Original defect description

DEV-1 (discovered during the authorized strict fast-forward integration): the committed Git
blobs of the three vendored CycloneDX schema files match their pinned SHA-256 values, but a
fresh worktree on this host checked them out with CRLF line endings (5,699 extra CR bytes in
`schema.json`; all three files affected) because `core.autocrlf=true` and no applicable
`.gitattributes` rule protected the fixture. The loader correctly rejected the changed bytes
(`schema integrity failure: … != pinned …`) — fail-safe, no silent acceptance — so focused
tests failed (4/8 + 0/2) on any fresh checkout while the original worktree stayed green.

## 2. Preflight state — PASS

- Branch/HEAD at start: `fix/cyclonedx16-offline-schema` @ `34b07ed8dd15f4b66296636fc8943f773b96735d`
  (the FF task had left the label on the source branch); `feature/r2-multiecosystem-graph` also
  exactly `34b07ed…`; trees identical (0-line diff). Disclosed: a **label-only** non-forced
  `git checkout feature/r2-multiecosystem-graph` was performed to align with the task's expected
  state — provably zero file changes (identical trees; status hash stayed `98fadb83a053b2d8`
  across the move). No reset/clean/stash/rebase/force-checkout.
- Parent `f100e3e493719a79d0901117cf089732475badf8` intact; previous FF intact (34b07ed = 1
  commit on top of f100e3e, single parent).
- Integration report present; D-040/V-033 unchanged (`3678caec…` / `d944dfe8…`, one header
  each); nine R-dispositions unchanged; dirty state 7 entries (`M data/.vuln_cache.json` +
  6 untracked); cache `dab348e44c8484c1`; `stash@{0}` (1 entry) preserved; remotes unchanged
  (24 tracking refs: 3 `origin` + 21 `audit`).

## 3. Git configuration and attribute analysis

- `core.autocrlf` = **`true`** (origin: `file:D:/Program Files/Git/etc/gitconfig` — the Git for
  Windows **system** config; `core.eol` and `core.safecrlf` unset). Not modified (mandate).
- Existing `.gitattributes` (531 B) already codifies two on-point conventions:
  `tests/replay/** text eol=lf` and — directly analogous — `tests/fixtures/baseline/** -text`
  ("the baseline fixtures are byte-compared against a SHA manifest … CRLF normalization …
  would make every fresh clone fail the hash" = the exact DEV-1 failure mode).
- `git check-attr -a` before the fix: no attribute resolved for the three schema files
  (`text: unspecified`) — no rule, no nested `schemas/.gitattributes`, no filters.
  Precedence verified after the fix: `text: unset` for all four fixture files; unrelated paths
  (`tests/…`, `analysis/…`) remain `text: unspecified` — nothing else affected.

## 4. Root cause — CONFIRMED

Checkout-time EOL smudge: with `core.autocrlf=true` and no `-text`/`eol` rule, Git converts the
stored LF blobs to CRLF in the working tree on checkout. The hash-pinned loader (correctly)
rejects the converted bytes. Committed blobs were never corrupt (`git cat-file` = pins exactly).

## 5. Exact remediation

`.gitattributes` — appended one rule block, mirroring the FND-08 convention (existing rules
preserved verbatim):

```
schemas/** -text
```

Plus one narrow regression guard appended to `tests/test_cyclonedx16_offline_schema.py`
(`test_schema_fixture_checkout_bytes_and_attributes`, +35 lines): asserts on-disk bytes ==
manifest pins AND `git check-attr text` reports `unset` for every fixture file (skips only if
git is unavailable). No schema content, pin, loader, `$id`, or non-1.6 behavior change; no
network fallback; integrity checks untouched.

## 6. Fresh-checkout methodology

`git worktree add --detach <scratch> d695aa2…` — a true Git checkout of the remediation commit
under the host's unmodified `core.autocrlf=true`; no `-c` overrides, no post-checkout
conversion, no file copying from other worktrees, no filter bypass. Worktree removed after use.

## 7–8. Three-file byte comparison and SHA-256 results — PASS (3/3)

| File | blob==file | size | CR | SHA-256 | ==pin | ==manifest |
|---|---|---:|---:|---|---|---|
| `schema.json` | True | 262,666 | 0 | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` | True | True |
| `spdx.schema.json` | True | 63,418 | 0 | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` | True | True |
| `jsf-0.82.schema.json` | True | 8,058 | 0 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` | True | True |

No CRLF conversion occurs anymore; manifest values unchanged and correct.

## 9. Test commands and actual results (all in the fresh worktree)

| Gate | Command | Result |
|---|---|---|
| A | `pytest -q tests/test_cyclonedx16_offline_schema.py` | **9 passed / 0 failed / 0 skipped** (8 pre-existing + 1 new DEV-1 guard; the task's "8" refers to the pre-existing suite) |
| B | `pytest -q …cbom_conformance::test_documents_validate… …cbom_purpose::test_new_fields_validate…` | **2 passed / 0 failed / 0 skipped** — both formerly network-dependent tests execute, no skip |

## 10. Offline network proof

Established hard-block harness (`audit_output/cyclonedx16_review/scripts/offline_driver_review.py`,
requests.get/Session.request/Session.send blocked and counted): **53 passed / 0 failed / 0
skipped, NETWORK_ATTEMPTS_DURING_RUN: 0** (53 = 9 + both CBOM suites). Integrity probes
(`identity_failure_probe.py`): wrong `$id` → `schema identity failure`; wrong manifest version →
`schema identity failure`; hash-lie → `schema integrity failure` — all explicit, no silent
fallback/skip. External-ref probes under block (`semantic_battery.py post`): spdx enum resolved
(True), jsf signer branches fully evaluated offline (bad-algorithm doc True = dereference;
standard-algorithm quirk False = preserved semantics), battery verdicts identical to the
established T/F/F/F, network_attempts 0. Local external references resolve; no DNS/HTTP needed.

## 11. Focused regression results

`pytest -q tests/test_phase4_cbom_conformance.py tests/test_phase4_cbom_purpose.py
tests/test_v4_validation_modules.py tests/test_v4_real_tool_conformance.py` (conformance,
parsing and serialization suites relevant to this integration) → **59 passed / 0 failed /
0 skipped** (92.9 s). Focused results show no indication a wider regression is necessary; the
full 25–35-minute suite was not run (not authorized/required).

## 12. Commit hash

**`d695aa2732cb3ccc28991c335635a22e88ab6316`** on `feature/r2-multiecosystem-graph`
(parent `34b07ed8dd15f4b66296636fc8943f773b96735d`), message `fix: preserve CycloneDX schema
bytes across checkout`. Created only after the attribute rule was verified (`check-attr`) and
the staged diff inspected; the mandated fresh-checkout and functional gates were then executed
against this exact commit and all passed.

## 13. Changed-path list

- `.gitattributes` (+7)
- `tests/test_cyclonedx16_offline_schema.py` (+35)

Nothing else. Vendored schema files untouched (blobs unchanged).

## 14–17. Preservation checks — all PASS

- Original dirty/untracked state preserved: status hash `98fadb83a053b2d8` byte-identical
  before/after (the same 7 entries).
- Cache preserved: `dab348e44c8484c1` unchanged.
- Stash preserved: `stash@{0}` present (1 entry, untouched, contents never inspected).
- D-040/V-033 unchanged (`3678caec…` / `d944dfe8…`); independent review + integration +
  disposition reports untouched.
- V11 untouched: `889170ad9dcd89253664699e68453f071fa68646`.
- Remote refs unchanged: 24; no push, no fetch, no remote configuration change.

## 18. Remaining limitations

1. The fix is repository-level (attributes); machines with non-standard smudge filters or
   global `text=auto`-style rules could still differ — the in-suite DEV-1 guard now detects
   drift wherever tests run.
2. The new test invokes `git` (skips if unavailable), consistent with existing git-dependent
   tests' conventions.
3. Full-suite regression was not freshly executed (focused set only, per mandate).
4. F-CDX16-R1..R9 dispositions are unchanged and untouched (R2/R3 still await their hygiene
   batch; R4/R5/R9 documentation work; R1/R6/R7/R8 accepted).

## 19. Explicit statement

**No push and no deployment occurred.** The commit exists locally on
`feature/r2-multiecosystem-graph` only. B-1 separation preserved: schema fetch failure produces
`valid=False` (assertion failure, not skip); skip path requires `ImportError`; the historical
B-1 skip→pass flipper remains **UNRESOLVED** and is not claimed resolved by this remediation.
