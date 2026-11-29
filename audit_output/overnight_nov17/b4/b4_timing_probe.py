"""B-4 (R-FR3-2) timing/headroom measurement probe.

Replicates the S3 (5 MB) / S5 (1 MB) methodology from tests/test_redos_budget.py
but RECORDS raw per-rule thread_time rows instead of asserting, to characterize
the margin distributions between the 250 ms budget / 2.5x+floor isolation bands
and the observed worst rows under 8-spinner load.  Read-only w.r.t. the repo;
no runtime defaults or production behavior are changed.

Usage: python -I b4_timing_probe.py <reps>
"""
import importlib.util
import json
import platform
import statistics
import sys
import time
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))

_spec = importlib.util.spec_from_file_location(
    "test_redos_budget", REPO / "tests" / "test_redos_budget.py")
t = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t)

regex_budget = t.regex_budget

REPS = int(sys.argv[1]) if len(sys.argv) > 1 else 12


def one_rep(bundle_bytes: int, floor_ms: float, label: str):
    src = t._fr3_bundle(bundle_bytes)
    regex_budget.begin_scan()
    quiet = {r["rule_id"]: r["cpu_ms"] for r in t._run_js_rules(src)}
    with t._spinners(8):
        regex_budget.begin_scan()
        rows = t._run_js_rules(src)
    per = []
    for r in rows:
        limit = t._FR3_BAND_MULT * quiet.get(r["rule_id"], 0.0) + floor_ms
        per.append({
            "rule_id": r["rule_id"],
            "quiet_ms": round(quiet.get(r["rule_id"], 0.0), 1),
            "loaded_ms": round(r["cpu_ms"], 1),
            "band_limit_ms": round(limit, 1),
            "band_margin_ms": round(limit - r["cpu_ms"], 1),
            "budget_margin_ms": round(regex_budget.DEFAULT_BUDGET_MS - r["cpu_ms"], 1),
        })
    over_budget = [p for p in per if p["budget_margin_ms"] < 0]
    out_of_band = [p for p in per if p["band_margin_ms"] < 0]
    worst = max(per, key=lambda p: p["loaded_ms"])
    return {
        "label": label,
        "n_rows": len(per),
        "worst_row": worst,
        "budget_headroom_ratio": round(regex_budget.DEFAULT_BUDGET_MS / max(worst["loaded_ms"], 0.001), 3),
        "min_budget_margin_ms": min(p["budget_margin_ms"] for p in per),
        "min_band_margin_ms": min(p["band_margin_ms"] for p in per),
        "over_budget_rows": len(over_budget),
        "out_of_band_rows": len(out_of_band),
        "rows": per,
    }


def main():
    env = {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": platform.os.cpu_count(),
        "reps": REPS,
        "date": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    print("ENV:", json.dumps(env))
    s3_reps, s5_reps = [], []
    for i in range(REPS):
        t0 = time.perf_counter()
        rep3 = one_rep(5 * 1024 * 1024, t._FR3_BAND_FLOOR, f"S3_rep{i+1}")
        rep5 = one_rep(1024 * 1024, t._FR3_S5_FLOOR, f"S5_rep{i+1}")
        s3_reps.append(rep3)
        s5_reps.append(rep5)
        print(f"rep {i+1}/{REPS}: S3 worst {rep3['worst_row']['loaded_ms']} ms "
              f"(min budget margin {rep3['min_budget_margin_ms']} ms, min band margin {rep3['min_band_margin_ms']} ms) | "
              f"S5 worst {rep5['worst_row']['loaded_ms']} ms "
              f"(min budget margin {rep5['min_budget_margin_ms']} ms, min band margin {rep5['min_band_margin_ms']} ms) | "
              f"{time.perf_counter() - t0:.1f}s", flush=True)

    def summary(reps, label):
        worst_loadeds = [r["worst_row"]["loaded_ms"] for r in reps]
        return {
            "label": label,
            "reps": len(reps),
            "worst_row_values_ms": worst_loadeds,
            "worst_row_mean_ms": round(statistics.mean(worst_loadeds), 1),
            "worst_row_stdev_ms": round(statistics.stdev(worst_loadeds), 1) if len(worst_loadeds) > 1 else 0.0,
            "worst_row_max_ms": max(worst_loadeds),
            "min_budget_headroom_ratio": round(min(r["budget_headroom_ratio"] for r in reps), 3),
            "min_budget_margin_over_reps_ms": min(r["min_budget_margin_ms"] for r in reps),
            "min_band_margin_over_reps_ms": min(r["min_band_margin_ms"] for r in reps),
            "total_over_budget_rows": sum(r["over_budget_rows"] for r in reps),
            "total_out_of_band_rows": sum(r["out_of_band_rows"] for r in reps),
            "worst_rules": sorted({r["worst_row"]["rule_id"] for r in reps}),
        }

    result = {
        "environment": env,
        "S3_5MB": summary(s3_reps, "S3 5MB 8-spinner"),
        "S5_1MB": summary(s5_reps, "S5 1MB 8-spinner"),
        "S3_all_reps": s3_reps,
        "S5_all_reps": s5_reps,
    }
    out = Path(__file__).resolve().parent / "b4_timing_results.json"
    out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    print("WROTE", out)
    print("S3 summary:", json.dumps(result["S3_5MB"], indent=1))
    print("S5 summary:", json.dumps(result["S5_1MB"], indent=1))


if __name__ == "__main__":
    main()
