# B-1 Diagnostic-Site Census (Phase B) — 2026-11-17
Base: `20542e319e4c102163ecb04cc30ca258cf33bc82` on `fix/b1-diagnostic-truncation`.
Method: exhaustive textual census of every numeric slice `[:<digit>]` in `tools/oracle_*.py`
(census greps: `grep -n "\[:[0-9]" tools/oracle_*.py` = complete inventory), plus variable-bound
slice sweep, plus collection-cap sweep (`if len(...samples...) < 5`), plus consumer sweep
(`tests/*.py` assertion greps). Each site individually qualified against the Phase B five checks:
(1) display-only, (2) full evidence retained internally, (3) full display possible without
changing the underlying representation, (4) consumers compatible, (5) no accounting/classification
dependency on the truncated form.

## SUMMARY

- Qualifying display-truncation sites (FIX): **33 across 10 oracles**
  — the assessment's registered 24 (`sorted(x)[:5]`) + 9 census-discovered same-defect instances
  (plain-list `[:5]` at nodegoat:165 and `[:3]` display samples at nodegoat:126, pnpm:383-384,
  go:174, cargo:200/202, yarn:440/488). The assessment's grep `sorted(...)[:5]` undercounted; the
  authorization's scope sentence covers "All proven instances of the same diagnostic presentation
  defect" and each of the 9 passes the identical five checks (below). Count delta disclosed.
- Excluded (DO NOT MODIFY): **32 sites in 4 classes** — E1 semantic tuple-slices (4),
  E2/E3 parsing slices (8 variable/char-bound), E4 collection-time sample caps (19), plus the
  nodegoat outer-sample-cap structure documented under E4.

## QUALIFIED SITES (33) — all display-only; correction = drop the slice suffix, display the full sorted/ordered list

Per-site fields: file:line · expression · current behavior · consumers · defect-class match ·
correction · covering test.

### tools/oracle_gradle.py — `main()` (6 sites; registered class)
| Site | Expression | Behavior | Consumers | Defect | Correction | Test |
|---|---|---|---|---|---|---|
| :270 | `sorted(wrong)[:5]` | WRONG (VERIFIED) line shows ≤5 of N tuples beside count N | tests assert `WRONG (VERIFIED):   0` prefix; gate scripts regex the tuple tail | YES (sets full in memory; `ok` uses full sets) | `sorted(wrong)` | structural pin + gradle behavioral |
| :271 | `sorted(missing)[:5]` | same for MISSING (VERIFIED) | tests assert `MISSING (VERIFIED)` / `MISSING (VERIFIED): 0`; F-RG-1 m7 asserts exact counts | YES | `sorted(missing)` | same |
| :272 | `sorted(wrong_u)[:5]` | same for WRONG ((n) UNRESOLVED) | same consumer class | YES | `sorted(wrong_u)` | structural |
| :273 | `sorted(missing_u)[:5]` | same for MISSING ((n) UNRESOLVED) | same | YES | `sorted(missing_u)` | structural |
| :278 | `sorted(wrong_c)[:5]` | same for WRONG ((c) UNRESOLVED) | same | YES | `sorted(wrong_c)` | structural |
| :279 | `sorted(missing_c)[:5]` | same for MISSING ((c) UNRESOLVED) | same | YES | `sorted(missing_c)` | structural |

Check-5 note: the `ok` formula and exit codes read the full sets (`not wrong and not missing ...`) —
zero dependency on the truncated display.

### tools/oracle_maven.py — `main()` (2 sites; registered class)
:137 `sorted(wrong)[:5]` / :138 `sorted(missing)[:5]` — labels `WRONG:` / `MISSING:` with counts;
consumers: none assert these labels (consumer sweep clean); `ok` uses full sets. Defect: YES.
Correction: drop `[:5]`. Test: maven behavioral + structural.

### tools/oracle_pnpm.py (4 sites: 2 registered + 2 discovered)
:278 `sorted(missing)[:5]` / :279 `sorted(invented)[:5]` (registered) — `MISSING:` / `INVENTED:`
with counts; `ok` uses full sets. YES.
:383 `invented_in_cross[:3]` / :384 `missed_in_cross[:3]` (discovered) — cross-format gate print
`invented {len(invented_in_cross)} {invented_in_cross[:3]}; missed {len(...)} {...[:3]}`; full
lists retained; `if invented_in_cross or missed_in_cross: ok = False` reads the full lists
(truthiness — unaffected). YES (same defect: count N, display ≤3). Correction: drop `[:3]`.
Test: structural (shared).

### tools/oracle_go.py (3 sites: 2 registered + 1 discovered)
:171 `sorted(missing)[:5]` / :172 `sorted(invented)[:5]` (`WRONG/MISSING:` / `INVENTED:`);
:174 `sorted(miss_malformed)[:3]` (discovered) — `malformed not preserved: {len(...)} [≤3]`;
full set retained; `ok = not missing and not invented and not miss_malformed` uses full sets.
YES ×3. Correction: drop slices. Test: go behavioral + structural.

### tools/oracle_cargo.py (4 sites: 2 registered + 2 discovered)
:197 `sorted(missing)[:5]` / :198 `sorted(invented)[:5]`; :200 `list(amb_bad.items())[:3]`
(discovered; AMBIG mismatches line, dict items sample); :202 `sorted(unres_bad)[:3]` (discovered;
UNRESOLVED-not-preserved line). Full sets/dict retained; `ok = (not missing and not invented and
not amb_bad and not unres_bad)` uses full objects. YES ×4. Correction: drop slices. Test: cargo
behavioral + structural.

### tools/oracle_yarn.py (4 sites: 2 registered + 2 discovered)
:386 `sorted(missing)[:5]` / :387 `sorted(invented)[:5]`; :440 `unexplained_universe[:3]`
(discovered; CLI cross-check line with `len(unexplained_universe)` beside it); :488
`cli_missing[:3]` (discovered; CLI declarations line with `len(cli_missing)` beside it). Full
lists retained (append-built); `if unexplained_universe or cli_missing: ok = False` reads full
lists. YES ×4. Correction: drop slices. Test: structural.

### tools/oracle_uv.py — `main()` (2 sites; registered)
:262 `sorted(missing)[:5]` / :263 `sorted(invented)[:5]`. Full sets; `ok` on full sets. YES.
Correction: drop `[:5]`. Test: structural.

### tools/oracle_rubygems.py — `main()` (2 sites; registered)
:260 `sorted(missing)[:5]` / :261 `sorted(invented)[:5]`. YES. Correction: drop `[:5]`.
Test: structural. (The `line[:1]` char slice at :134 is EXCLUDED — E2 below.)

### tools/oracle_poetry.py — `main()` (2 sites; registered)
:302 `sorted(missing)[:5]` / :303 `sorted(invented)[:5]`. YES. Correction: drop `[:5]`.
Test: structural.

### tools/oracle_nuget.py — `main()` (2 sites; registered)
:146 `sorted(missing)[:5]` / :147 `sorted(invented)[:5]` (`WRONG/MISSING:` / `INVENTED:`). YES.
Correction: drop `[:5]`. Test: structural.

### tools/oracle_nodegoat.py — module-level script (2 sites: 1 discovered plain-list + 1 discovered inner sample)
:165 `unstamped[:5]` — `JOIN stamps unbacked: {len(unstamped)} {unstamped[:5]}`; full list
retained; `ok = ... == len(unstamped) == 0` reads the full list's length. YES (identical
defect/idiom to the registered class; the assessment grep `sorted(...)[:5]` missed it because the
sliced value is a plain list). Correction: `unstamped`. Test: structural.
:126 `sorted(got)[:3]` inside `invented_samples.append((pid, sorted(got)[:3]))` — the samples
list feeds ONLY the final display (`INVENTED edges: {invented} {invented_samples}`); `invented`
count comes from the full `got` (`invented += len(got)`). The inner slice truncates each sampled
pid's identities for display while `got` is fully retained. YES at the slice level. Correction:
`sorted(got)`. Test: structural. (Sibling outer sample-cap at :125/:132 excluded — E4.)

## EXCLUDED SITES (32) — with reasons (not modified)

**E1 · Semantic tuple-slices in classification computation — 4 sites · tools/oracle_pnpm.py:373,
374, 376, 377** (`r[:3] in set(x[:3] for x in pnpm_recs)]` / `r[:3] not in ...`). These slice
record TUPLES for set-membership comparison in the cls_b/cls_c cross-format classification —
check 5 FAILS (this IS the accounting/classification logic). Removing the slices would change
classification semantics — outside B-1 (§8 "Do not change classification"). PINNED UNCHANGED by
the structural test's allowlist.

**E2 · Parsing char slice — 1 site · tools/oracle_rubygems.py:134** (`if not line[:1].isspace()`)
— indentation parsing, not diagnostic display. Not the defect class. PINNED UNCHANGED.

**E3 · Variable-bound parsing/string slices — 7 sites** · cargo:44 (`text[:idx]`), pnpm:58/71/300
(`text[:open_at]`, `(text[:at], ...)`, `text[:at].replace(...)`), yarn:226/255 (`branch[:hyphen.start()]`,
`pad(...)[:len(core)]`), rubygems:63 (`nums[:len(nums) - 1]`), gradle:94 (`body[:arrow.start()]`)
— string/number manipulation in parsers, never diagnostic display. Not the defect class.

**E4 · Collection-time sample caps — 19 sites + nodegoat sibling caps** ·
`if len(<x>_samples) < 5: append(...)` at nodegoat:111/119/125/132, pnpm:248/253/259,
uv:241/248/253, yarn:359/368/373, rubygems:237/245/250, poetry:279/288/293. These caps limit how
many SAMPLES ARE COLLECTED, not how many are displayed from a retained set: the full identity
sets are NOT retained internally (only counters + ≤5 samples), so Phase B checks 2 AND 3 FAIL —
full display would require collecting previously-discarded identities = an evidence-collection /
representation change, forbidden by §8 ("Do not change evidence collection"). Reported for a
future design decision (e.g. structured sampling disclosure); NOT modified.

## DOWNSTREAM CONSUMER SWEEP (check 4)

- `tests/*.py`: only `tests/test_lock_graph_gradle.py` asserts oracle stdout, via safe substring
  prefixes (`"MISSING (VERIFIED)"`, `"WRONG (VERIFIED):   0"`, `"MISSING (VERIFIED): 0"`,
  `"ORACLE RESULT: PASS"`) — all preserved by full-list display (the count prefix is unchanged;
  the list follows it). No test parses the truncated tail or asserts a ≤5 tuple count.
- Review/verification scripts (`frg1*/logs/*validation.py`, `frg2*`, overnight drivers) parse
  tuples by regex from these lines — fuller display strictly improves them (they were the
  documented mis-readers); none asserts the truncated shape; none is a gate artifact.
- Exit-code/`ok` semantics read full sets at every qualified site — zero accounting dependency
  on display (check 5 verified per site above).

## PHASE B VERDICT

33 sites qualify (each individually verified against checks 1-5); 32 sites excluded in 4 classes
with reasons; no site required a semantic change; the nodegoat:165 discovery corrects the
assessment's "nodegoat: 0 sites" statement (its grep pattern missed plain-list slices).
