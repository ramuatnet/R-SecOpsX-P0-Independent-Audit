# cyclonedx16_review/EVIDENCE_SUMMARY.md — independent review evidence index

**Review:** independent read-only review of `34b07ed8dd15f4b66296636fc8943f773b96735d`
(CycloneDX 1.6 offline-schema remediation) · 2026-11-17
**Report:** `audit_output/CYCLONEDX16_OFFLINE_SCHEMA_INDEPENDENT_REVIEW.md`
**Isolation:** all state-mutating runs executed in scratch copies outside the
repository (`git worktree` at `f100e3e` for red reconstruction; full worktree
mirror `copyX` for post-fix runs — B-1 `copyA` precedent). Both removed after
use. The original worktree was not executed against for anything that could
write state.

## Artifacts in `logs/`

| File | What it proves |
|---|---|
| `red_variantA_testfile_only.txt` | Red-first reconstruction A: exact pre-fix `f100e3e` source + committed new tests → **7 failed / 1 passed** (review-package-specified configuration) |
| `red_variantB_with_schemas.txt` | Red-first reconstruction B: same + vendored schemas present → **7 failed / 1 passed** (failures via `fetch failed` / `AttributeError: ... no attribute '_load_vendored_schema_16'` / `['requests.get'] == []`) |
| `green_run_8tests.txt` | Post-fix: **8 passed**, 0 skipped |
| `offline_52_run.txt` | Fresh independent network-disabled harness (requests.get/Session.request/Session.send blocked): **52 passed / 0 failed / 0 skipped / NETWORK_ATTEMPTS_DURING_RUN: 0** |
| `semantic_pre.json` | Semantic battery on pre-fix code (live network path): T/F/F/F + probes spdx=T, jsf_valid=F, jsf_bad=T |
| `semantic_post.json` | Same battery post-fix, network hard-blocked: **identical verdicts** T/F/F/F + probes spdx=T, jsf_valid=F, jsf_bad=T; 0 network attempts |
| `nodeid27_rerun.txt` | The 27 baseline failure nodeids re-executed at the post-fix state: **27 failed**, names byte-identical to `failure_ids_norm.txt` |
| `ref_scan_output.txt` | Independent $ref traversal: schema.json 303 refs / 2 external (`spdx.schema.json`, `jsf-0.82.schema.json#/definitions/signature`), both resolve locally, 0 transitive, 0 URL-form; manifest hash/bytes/id cross-checks all True |
| `provenance_probe_output.txt` | Live fetch of the 3 official CycloneDX URLs: SHA-256 **MATCH=True ×3** (byte-identical to vendored); upstream LICENSE = Apache License Version 2.0 |
| `state_and_identity.txt` | Git/state/identity capture: HEAD/parent/feature/remote-refs/stash/vendored-hashes/failure-id hash/V11/worktrees |

## Key reproduced values

- Vendored SHA-256: `18f57f74…b37d` / `4b345e23…b359` / `8bae002c…0aae` — exact match to pins, raw evidence, and **live upstream** (provenance independently established).
- Failure identity file `audit_output/cyclonedx16/logs/failure_ids_norm.txt` = `f62c7e25d16a9839…` byte-identical to 30+ stored baseline artifacts.
- Collection: **5,178** tests collected (fresh `--collect-only` in copyX).
- Skip inventory (preserved `full_regression.log`): 11 t14 + 8 rust + 1 t1401 + 2 attack + 4 conf_baseline + 1 report_val + 1 root_cause + 36 spdx + 2 ssdf = **66**, zero schema skips.
- Fingerprint convention = `sha256[:16]` of raw bytes (confirmed: `git status --porcelain` → `98fadb83a053b2d8` equals the recorded status hash).
- Review before/after: status hash `98fadb83a053b2d8` identical; cache `dab348e44c8484c1` unchanged by the review (its delta vs the implementation's preflight `e67879a57573c228` is finding F-CDX16-R4).

## Reproduction commands (scripts dir = `../scripts/`)

```
python -I scripts/ref_scan.py schemas/cyclonedx/1.6 schemas/cyclonedx/1.6/MANIFEST.json
python -I scripts/provenance_probe.py
python -I scripts/offline_driver_review.py <copyX-root>
python -I scripts/semantic_battery.py <root> <pre|post>
python -I scripts/identity_failure_probe.py <root>
python -I scripts/cwd_probe.py <root>
# red reconstruction (in a git worktree at f100e3e with the new test file):
python -B -m pytest tests/test_cyclonedx16_offline_schema.py -p no:cacheprovider -q --tb=short -rfs
```

Scratch environments: `D:/Data/Code test/cdx16_review_scratch/` (red worktree +
copyX mirror) — **removed after use**; `git worktree list` verified back to the
original two worktrees.
