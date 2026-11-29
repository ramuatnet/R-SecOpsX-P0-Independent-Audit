# R-FR3-1 review investigation: replicate the S2 v3 test body with prints
# to capture the measured values behind the anomalous pre-fix passes.
# Usage: python s2_anomaly_probe.py <worktree-or-repo-root>
# Imports core/regex_budget from the GIVEN root (so pre-fix worktree vs
# post-fix checkout are both measurable) and the test helpers from the
# test file at that root. Read-only.
import importlib.util
import pathlib
import sys
import time

ROOT = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT))

# core module from the given root
spec = importlib.util.spec_from_file_location(
    "regex_budget_under_test", ROOT / "core" / "regex_budget.py")
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)

# test helpers from the test file at the given root
tspec = importlib.util.spec_from_file_location(
    "trb_under_test", ROOT / "tests" / "test_redos_budget.py")
trb = importlib.util.module_from_spec(tspec)
tspec.loader.exec_module(trb)

_runs_on_javascript = trb._runs_on_javascript
make_minified_js = trb.make_minified_js
_SpinnerCpu = trb._SpinnerCpu

from scanner import sast  # noqa: E402


def run_js_rules(src):
    rb.begin_scan()
    for rule in sast.REGEX_RULES:
        if not _runs_on_javascript(rule, compiled=False):
            continue
        list(rb.timed_finditer(rule["pattern"], src,
                               rule_id=rule.get("id") or "?",
                               file_path="bundle.min.js"))
    for rule in sast.COMPILED_ENTERPRISE_RULES:
        if not _runs_on_javascript(rule, compiled=True):
            continue
        list(rb.timed_finditer(rule["pattern"], src,
                               rule_id=rule.get("id") or "?",
                               file_path="bundle.min.js"))
    return rb.current().checks()


metric = "process_time" if "time.process_time()" in (
    ROOT / "core" / "regex_budget.py").read_text(encoding="utf-8") \
    else "thread_time"
print(f"root={ROOT} metric={metric} "
      f"envelope={trb._FR3_S2_ENVELOPE_MS} floor={trb._FR3_S2_SPINNER_FLOOR_MS}")

src = make_minified_js(5 * 1024 * 1024)
for i in range(1, 6):
    t_wall0 = time.perf_counter()
    tt0 = time.thread_time()
    with _SpinnerCpu() as spinner:
        rows = run_js_rules(src)
    external = (time.thread_time() - tt0) * 1000
    wall = (time.perf_counter() - t_wall0) * 1000
    recorded = sum(r["cpu_ms"] for r in rows)
    excess = recorded - external
    worst = max(rows, key=lambda r: r["cpu_ms"])
    budget_ok = all(r["cpu_ms"] <= 250 for r in rows)
    floor_ok = spinner.cpu >= trb._FR3_S2_SPINNER_FLOOR_MS
    env_ok = recorded <= external + trb._FR3_S2_ENVELOPE_MS
    print(f"run{i}: wall={wall:6.0f}ms external={external:7.1f} "
          f"recorded={recorded:7.1f} excess={excess:+7.1f} "
          f"spinner={spinner.cpu:7.1f} worst={worst['cpu_ms']:6.1f}"
          f"({worst['rule_id'][:24]}) rows={len(rows)} "
          f"budget={'OK' if budget_ok else 'OVER'} "
          f"floor={'OK' if floor_ok else 'LOW'} "
          f"envelope={'OK' if env_ok else 'EXCEED'} "
          f"-> S2 {'PASS' if (budget_ok and floor_ok and env_ok) else 'FAIL'}")
