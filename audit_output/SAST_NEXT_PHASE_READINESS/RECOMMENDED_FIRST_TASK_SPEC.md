# RECOMMENDED_FIRST_TASK_SPEC.md — C2 Windows/PowerShell Dangerous-Execution Rule Family (Bounded First Slice)

**Task ID:** `C2-WIN` · **Gap:** `GAP-C2` (C2-WIN-001 / roadmap P2-1)
**Recommendation:** **RECOMMENDED FIRST TASK** (see `PRIORITIZED_TASK_BACKLOG.csv` rank 1)
**Status:** Specification only — **NOT implemented**. Awaits explicit owner authorization.
**Baseline:** `feature/r2-multiecosystem-graph` @ `993f6b8`

---

## 1. Problem statement

The SAST scanner does not scan Windows script files at all. `.ps1`, `.psm1`, `.bat`, `.cmd`, and `.vbs` files are excluded from scanning because:
- `SCANNABLE_EXT` (`scanner/sast.py:85-92`) contains no PowerShell/Batch/VBScript extensions (it has `.sh`, and `.vb` which is VB.NET, not VBScript — but no `.ps1`/`.bat`/`.cmd`/`.vbs`).
- `LANG_BY_EXT` (`core/file_index.py:151+`) has no PowerShell/Batch/VBScript language mapping.
- There are **zero** PowerShell/Batch/VBScript rules in `scanner/rules/*.yaml`.

**Consequence:** PowerShell and Batch are among the most-abused living-off-the-land (LOLBin) and malware-delivery vectors in real intrusions (encoded command execution, `IEX` download cradles, `Invoke-Expression`, `cmd /c` chaining, WMI/`regsvr32`/`mshta` abuse). Today R-SecOpsX reports **nothing** on these files — a wholesale false-negative surface on a high-attacker-value language class. This is a genuine detection blind spot (verified in code), not a nice-to-have.

## 1b. Scope clarification — three distinct layers (A / B / C)

This task must **not** be read as "complete Windows-script detection." It is decomposed into three separately-scoped layers:

| Layer | What it covers | In first slice? | Detection claim in first slice? |
|---|---|---|---|
| **A — Windows script file discovery + language mapping** | Add `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs` to `SCANNABLE_EXT` and map them in `LANG_BY_EXT` (`powershell`/`batch`/`vbscript`) so the files enter the walk and rule loop. | **YES** (all five extensions) | N/A (discovery only; makes files scannable, does not by itself detect anything) |
| **B — PowerShell dangerous-execution detection** | A declarative-YAML rule family detecting high-confidence malicious PowerShell patterns (`IEX`/`Invoke-Expression` cradles, `-EncodedCommand`, defense-evasion, etc.). | **YES** | **YES** — PowerShell detection is the slice's detection deliverable |
| **C — Batch and VBScript detection rules** | Rule families for `.bat`/`.cmd`/`.vbs` dangerous constructs. | Discovery (A) only | **NO** — Batch/VBScript detection rules are a **later slice** |

**Explicit non-claim:** This slice does **NOT** provide complete Batch/VBScript detection coverage. It makes `.bat`/`.cmd`/`.vbs` files **discoverable and language-mapped** (Layer A) but ships **no** detection rules for them (Layer C deferred). Only PowerShell detection (Layer B) is delivered. Any statement of "Windows-script detection" in this slice means **PowerShell detection + all-five-extension discovery**.

**Invariant preserved across all layers:** scanning must **never execute scripts** (static pattern matching only) — a hard requirement regardless of slice.

## 2. Current-state evidence (directly verified at HEAD `993f6b8`)

| Evidence | Location | Finding |
|---|---|---|
| `SCANNABLE_EXT` | `scanner/sast.py:85-92` | No `.ps1/.psm1/.bat/.cmd/.vbs`. Has `.sh`, `.vb` (VB.NET). |
| `LANG_BY_EXT` | `core/file_index.py:151+` | No `powershell`/`batch`/`vbscript` mapping. |
| YAML rules | `scanner/rules/*.yaml` | Zero PS/BAT/VBS rules. The one `powershell` string hit (`enterprise_v1.yaml:536`) is a *detection pattern* for powershell-in-args, not a PS language scanner. |
| Rule loader | `scanner/rules/loader.py` | Declarative YAML rules with `langs:` gate — a new language just needs the ext+lang mapping and YAML rules. |
| Kill-switch precedent | `scanner/php_webshell_rules.py` (RSECOPSX_PHP_WEBSHELL_RULES=0) | Established pattern for rule-family kill switch. |

## 3. Expected behavior

1. Windows script files with extensions `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs` become **scannable** (enter the walk and rule loop).
2. A first **PowerShell dangerous-execution** rule family detects high-confidence malicious/abusive PowerShell patterns (e.g. `IEX`/`Invoke-Expression` download cradles, `-enc`/`-EncodedCommand` with payload, `Invoke-Mimikatz`-style credential tooling markers, `Add-MpPreference -ExclusionPath` defense-evasion, `Start-Process`-with-download cradle).
3. Scripts are **never executed** during scanning (static pattern matching only).
4. Findings carry the same stable identity / SARIF / report plumbing as existing rules.
5. **Baseline-aware regression acceptance** (see §8). The current historical baseline is **54 passed / 1 failed (t118, pre-existing) / 1 skipped**. Acceptance means **no new failures relative to this baseline**; the existing `t118` failure remains explicitly disclosed and is **not** counted as a new regression. No previously-passing test regresses. Full-suite results are recorded at implementation time. The `t118` failure is pre-existing and baseline-reproduced (CRLF/LF checkout artifact). Historical regression results must never be represented as current execution results.

## 4. In-scope modules

- `scanner/sast.py` — add the five Windows-script extensions `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs` to `SCANNABLE_EXT`.
- `core/file_index.py` — add `LANG_BY_EXT` mappings (`.ps1/.psm1` → `powershell`, `.bat/.cmd` → `batch`, `.vbs` → `vbscript`).
- `scanner/rules/enterprise_v1.yaml` (or a new `windows_v1.yaml`) — **PowerShell** dangerous-execution rule family only (declarative YAML; reuse existing schema).
- `scanner/rules/loader.py` / schema — only if the YAML schema needs a compatible extension (prefer no schema change).
- New fixtures under `tests/fixtures/` — PowerShell detection fixtures (positive + negative) + independent discovery/mapping fixtures for **all five extensions** (`.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`), each proving collector recognition, file-index inclusion, and correct language mapping.

## 5. Out-of-scope modules

- No execution/emulation of scripts (static only) — **invariant**.
- **No Batch/VBScript detection rule families** in this slice (Layer C deferred). Extension **discovery/mapping** for `.bat/.cmd/.vbs` is in-scope (Layer A), but **no detection claim** for them.
- No `analysis/` engine changes, no report-schema changes, no Rust line.
- No `.ps1` LLM-engine changes (the LLM engine may already see `.ps1`; this slice is the deterministic rule path).
- Do not duplicate existing patterns that other rules already catch.

## 6. Test-first strategy (red-first)

1. **Red first:** author a positive PowerShell fixture with a dangerous-execution pattern; assert the scanner produces **no** finding today (proves the blind spot). Author a negative (benign) PowerShell fixture; assert no finding.
2. **Green:** add ext mapping + language mapping + the rule family.
3. Positive fixture now fires exactly the expected rule; negative fixture stays clean.
4. Full regression + identity-diff baseline.

## 7. Positive and negative test cases

**Positive (must fire):**
- `IEX (New-Object Net.WebClient).DownloadString('http://…')` (download cradle).
- `powershell -enc <base64>` with an encoded payload marker.
- `Add-MpPreference -ExclusionPath C:\` (defense evasion).
- `Invoke-Expression` over a concatenated/obfuscated command string.

**Negative (must NOT fire):**
- `Write-Host "hello"` / benign script with no dangerous constructs.
- `Get-Process | Sort-Object` (normal administration).
- A comment or string that merely *mentions* `powershell`/`IEX` without invoking it (no word-boundary/context false positive).

**Language-coverage tests (all five extensions, each tested independently):**
Each of the five extensions must be independently tested for: (a) recognized by the file collector (enters `SCANNABLE_EXT` walk), (b) appears in the file index (`FileEntry`), (c) receives the correct `LANG_BY_EXT` language mapping. A test proving discovery for one extension does **not** cover the others.

| Extension | Expected `LANG_BY_EXT` language | Independent test required |
|---|---|---|
| `.ps1` | `powershell` | YES — file collected, indexed, `lang=powershell` |
| `.psm1` | `powershell` | YES — file collected, indexed, `lang=powershell` |
| `.bat` | `batch` | YES — file collected, indexed, `lang=batch` |
| `.cmd` | `batch` | YES — file collected, indexed, `lang=batch` |
| `.vbs` | `vbscript` | YES — file collected, indexed, `lang=vbscript` |

- No script execution occurs (assert no subprocess to `powershell`/`cmd`/`wscript` during scan).
- **Scope note:** these are discovery/mapping tests (Layer A). They do NOT constitute Batch/VBScript detection claims (Layer C is deferred).

## 8. Regression test requirements (baseline-aware)

The current historical baseline is **54 passed / 1 failed (`t118`, pre-existing CRLF/LF checkout artifact) / 1 skipped**. Acceptance requirements:

1. **No new failures** relative to the established baseline (54/1/1).
2. The existing `t118` failure remains **explicitly disclosed**; it is pre-existing and baseline-reproduced.
3. **No previously passing test regresses.** Compare baseline and post-change results **by test identity**, not by aggregate count alone. Every test that passed in the established baseline must continue to pass; every newly introduced test must pass. New tests are reported separately from baseline tests. An increased aggregate pass count caused by new tests is **not** a failure. The known historical `t118` failure is reported separately and is **not** a new regression. Any change in skipped-test status is explained. Aggregate totals are recorded but are not the sole comparison metric.
4. **Full-suite results are recorded** when implementation is authorized and performed.
5. Any newly introduced failure must be **investigated and resolved or explicitly escalated** before acceptance.
6. Historical regression results must **never** be represented as current execution results.

Additional regression gates:
- Report-count parity (JSON/PDF/XLSX/triage) unchanged except for the intended new findings.
- SARIF export of a new Windows finding is schema-plausible and identity-stable.
- The PHP webshell kill-switch and existing rule families unaffected.

## 9. Performance / compatibility considerations

- Negligible perf impact (a handful of new extensions + a bounded YAML rule family).
- **Never execute scripts** — static only (security requirement).
- Windows-script fixtures must be portable (no abs paths), consistent with G0-R5.
- Consider a family kill switch (e.g. `RSECOPSX_WINDOWS_SCRIPT_RULES=0`) following the PHP precedent.

## 10. Acceptance criteria

1. `.ps1/.psm1/.bat/.cmd/.vbs` in `SCANNABLE_EXT`; `LANG_BY_EXT` maps them to `powershell`/`batch`/`vbscript`.
2. ≥1 PowerShell dangerous-execution rule family in YAML, with ≥4 positive and ≥3 negative fixtures.
3. Positive fixtures each fire their intended rule; negative fixtures produce zero findings.
4. No script is executed during the scan (verified by test).
5. **Baseline-aware regression acceptance** (§8): no new failures relative to the 54/1/1 historical baseline; `t118` remains disclosed as pre-existing; no previously-passing test regresses; any new failure investigated/resolved/escalated; full-suite results recorded at implementation time. Identity-diff baseline documented; report parity holds.
6. All five extensions (`.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`) are independently tested for: (a) recognized by the file collector, (b) present in the file index, (c) correct language mapping (`powershell`/`powershell`/`batch`/`batch`/`vbscript`). Each tested independently — a test proving discovery for one extension does not cover the others.
7. New findings flow through identity/SARIF/report plumbing like existing rules.

## 11. Evidence required for completion

- Red-first fixture output (before) + green output (after) showing the detection flip.
- Positive/negative fixture results (per-rule).
- Full regression + identity-diff baseline (27-baseline style, if applicable).
- Report-parity confirmation.
- `git diff` showing test-body preservation (assertions not weakened) and no production changes outside the in-scope modules.

## 12. Rollback considerations

- The change is additive (extension map + YAML rules + fixtures); rolling back is `git revert` of the single commit.
- The family kill switch (if added) provides a runtime off-switch without code rollback.
- No schema/report format migration to unwind; fixtures are self-contained under `tests/fixtures/`.

---

**Boundary reminder:** This is a specification only. Implementation requires separate explicit owner authorization. Recommended execution order: this bounded PowerShell slice first; then Batch/VBScript rule families; then revisit E3 cache (with its parity gate) and B3 identity.
