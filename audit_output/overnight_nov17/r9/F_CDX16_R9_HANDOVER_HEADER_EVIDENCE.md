# F-CDX16-R9 Handover Header Correction — Task Evidence (tasks.md §4)

**Task:** F-CDX16-R9 documentation-only correction of the stale handover header · 2026-11-17 · executed per tasks.md §4
**Disposition source:** `CYCLONEDX16_FINDINGS_DISPOSITION_REVIEW.md` §5-R9 (`DOCUMENTATION_ONLY`; "correct line 9 in the next separately authorized handover update")

## 1. Stale reference verified

- `PROJECT_SESSION_HANDOVER.md:9` cited `feature/r2-multiecosystem-graph` @ `1bcd061`.
- `1bcd061` **exists** in local history but is the **2026-11-12 "R2.1e" tip** (`git log -1 1bcd061`: "R2.1e: FND-03 span-table compliance in versions.py…") — a stale R2.1-era reference, exactly as the disposition recorded (written when the feature tip was `f100e3e`; the tip has since advanced through `34b07ed`/`d695aa2`/`74c4515`/`0929dbd`).
- Body currency check: the body's last milestone section documents through the CycloneDX milestone; the D-040..D-042 progression that followed is NOT in the body (demonstrated gap bridged by the dated note below — body sections themselves untouched).

## 2. Changes made (header/metadata only)

| Location | Change |
|---|---|
| Line 3 (**Last updated**) | stale metadata ("independent review PENDING; ledgers held at D-039/V-032") replaced with the F-CDX16-R9 correction description |
| After line 4 | **dated note** (convention requirement): records D-040/V-033 disposition, DEV-1 `d695aa2` VERIFIED (D-041/V-034), F-CDX16-R2/R3 `74c4515` ACCEPTED (D-042/V-035), ledger sync `0929dbd` (ledgers now tracked), overnight `77f21f4`/`dbe1f3c`; clarifies that "— most recent state" labels are per-milestone dates, not the current tip |
| Line 9 (HEAD branch) | `@ 1bcd061` (R2.1 parenthetical) → `@ dbe1f3c` (tip at this correction; notes the superseded hash and its identity) |

Diff vs pre-edit copy: **exactly 6 changed/inserted lines, all in the header block**; every body section byte-identical (`handover_BEFORE.md` preserved).

## 3. Reference validation (tasks.md §4 step 6)

| Reference | Verified |
|---|---|
| `1bcd061` | exists = 2026-11-12 R2.1e tip (stale, preserved in history) |
| `dbe1f3c` (new line 9 tip) | HEAD at correction time |
| `34b07ed`, `d695aa2`, `74c4515`, `0929dbd`, `77f21f4` (dated note) | all resolve with expected subjects |
| `integration/dependency-evidence-r1` = `c350b07` | ✓ (line 10 remains accurate) |
| `fix/r1-identity-purl` = `c350b07`; tag `r1-validated-20261112` → `c350b07` | ✓ (line 11 remains accurate) |

## 4. Acceptance (tasks.md §4)

- Header accurate: **PASS** (tip = actual HEAD; all cited commits verified).
- Body intact except proven factual corrections: **PASS** (zero body changes; only header/metadata + dated note).
- Unrelated sections/status claims untouched: **PASS**.

## 5. Evidence files in this directory

- `handover_BEFORE.md` — byte-exact pre-edit copy (sha256[:16] `5fafa8fd6d1fbb18`).

## 6. Commit / status-shape disclosure

- Authorized path committed: `audit_output/PROJECT_SESSION_HANDOVER.md` only. The file was previously **untracked** — committing it is the authorized status-shape change (it becomes git-tracked, like the two ledgers since `0929dbd`); disclosed in the final overnight report.
