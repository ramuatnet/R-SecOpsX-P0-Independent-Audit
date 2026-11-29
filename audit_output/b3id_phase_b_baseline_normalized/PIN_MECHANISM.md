# PIN CONSUMPTION MECHANISM — how the test process consumes the committed pin

**Date:** 2026-11-19 · **Mode:** documentation (owner §1 requirement: "Establish exactly how the test process will consume the pin. Do not assume that the pin is active merely because the file exists.")

## 1. The existing reviewed mechanism (inspected, not assumed)

`analysis/validation/replay.py::_pin_advisory_state(pin_path)` (lines 87–118) is the repository's existing, reviewed offline mechanism. It performs exactly four operations:

1. `os.environ["RSECOPSX_LIVE_FEEDS"] = "0"` — the product's own air-gap switch (`analysis/live_intel_feeds.py`: "RSECOPSX_LIVE_FEEDS=0 disables all network fetches").
2. `vulnerability_intel.CACHE_FILE = Path(pin_path)` — repoints the advisory cache module global at the pin.
3. Clears `vulnerability_intel._CACHE_FETCHED` (cache memo) so no prior state leaks in.
4. Resets `_CACHE_LOAD_FAILED`, returning the prior state for `_restore_advisory_state`.

Its own docstring documents the hazard this prevents: a live-capable run inheriting pin state once "quer[ied] through the pin … and writ[t]e live refreshes back into the committed `tests/replay/vuln_cache_pinned.json` (a 4100-line diff against HEAD)".

## 2. Activation vehicle for the full-suite baseline run

The reviewed function is scoped to the replay flow. For the whole-suite normalized baseline, the SAME function is invoked at **pytest process start** (before any engine imports) by a plugin living OUTSIDE the repository:

- Plugin: `%TEMP%\b3id_pin_plugin.py` (no repository file created or modified).
- Load: `PYTHONPATH=%TEMP% python -m pytest -p b3id_pin_plugin …` with `RSECOPSX_LIVE_FEEDS=0` also set on the command environment.
- Plugin body: delegates verbatim to `replay._pin_advisory_state(replay.DEFAULT_PIN)` — **no new redirect logic is implemented**; it is a process-scope loader for the existing mechanism.
- Each suite run writes `pin_activation_proof_<tag>.json` into this directory: effective `CACHE_FILE`, pin path/sha256/size, env value, memo-clear confirmation, prior state, timestamp, pid.

## 3. Condition guarantees (owner §2) with source evidence

| Condition | Guarantee | Evidence |
|---|---|---|
| Consume pin through existing reviewed mechanism | plugin calls `replay._pin_advisory_state(replay.DEFAULT_PIN)` verbatim | plugin source; activation proofs |
| Prevent live OSV/GHSA refreshes | `RSECOPSX_LIVE_FEEDS=0` gates at the **transport layer**: `_post_json`/`_get_json` raise `AdvisoryServiceDisabled` ("Every network egress from this module passes through one of these two functions"); `scanner/sbom.py:829-830` gated identically | `scanner/vulnerability_intel.py:314,334`; `analysis/live_intel_feeds.py` |
| No fallback to live `data/.vuln_cache.json` | `CACHE_FILE` is the sole read path (`_load_cache`); the legacy `reports/` fallback applies only when `CACHE_FILE` does not exist — the pin exists | `scanner/vulnerability_intel.py:_load_cache` |
| Pin preserved byte-for-byte | offline branch of `query_osv_batch` **early-returns before the sole `_save_cache` call** (:903, live-path-only): "No cache write happens here: the live path is the only thing that populates it" | `scanner/vulnerability_intel.py:816-831,903`; verified additionally by pre/post hash |
| `data/.vuln_cache.json` unchanged | `CACHE_FILE` never points at it during the run; no write path reaches it | pre/post hash verification |
| Effective cache source recorded before/after | `04_integrity_PRE.txt` / `04_integrity_POST.txt` + per-run activation proofs | this directory |

## 4. Pin integrity baseline (owner §1)

| Property | Value |
|---|---|
| Path | `tests/replay/vuln_cache_pinned.json` |
| Size | 122,555 bytes |
| SHA-256 | `9d7aa22614ce1162ba402841e9d7d0f834dbfcf9cdbd72291991172c51682759` |
| Git status | tracked; worktree contents **byte-identical to HEAD** (verified `git show` comparison) |

## 5. Deviation statement

This frozen-cache execution mode is the owner-approved documented deviation from live-cache procedures 2a/2b/3. Everything else about the baseline procedures (commands, artifacts, serialization, reconciliation) is unchanged.
