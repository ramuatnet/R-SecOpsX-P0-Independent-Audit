# Root-cause confirmation probe: SAME measurement, two variants.
#   variant A ("test-shaped"): `from scanner import sast` INSIDE the
#     spinner window (as the S2 test's _run_js_rules does on a cold
#     process) -- predicted: spinner burns CPU during the import, rows
#     stay clean, excess ~0 -> S2 falsely PASSES pre-fix.
#   variant B ("probe-shaped"): sast imported BEFORE the spinner window
#     -- predicted: spinner CPU lands in the rows, excess ~ spinner ->
#     S2 correctly FAILS pre-fix.
# Runs against the PRE-FIX worktree passed as argv[1].
import importlib.util
import pathlib
import sys
import time

ROOT = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location(
    "rb", ROOT / "core" / "regex_budget.py")
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)

tspec = importlib.util.spec_from_file_location(
    "trb", ROOT / "tests" / "test_redos_budget.py")
trb = importlib.util.module_from_spec(tspec)
tspec.loader.exec_module(trb)

# probe-shaped: import sast NOW (outside every window)
import scanner.sast  # noqa: F401  (variant B pre-import)
from scanner import sast as sast_pre

_runs_on_javascript = trb._runs_on_javascript
make_minified_js = trb.make_minified_js
_SpinnerCpu = trb._SpinnerCpu


def scan(src, sast):
    rb.begin_scan()
    for rule in sast.REGEX_RULES:
        if not _runs_on_javascript(rule, compiled=False):
            continue
        list(rb.timed_finditer(rule["pattern"], src,
                               rule_id=rule.get("id") or "?",
                               file_path="b.js"))
    for rule in sast.COMPILED_ENTERPRISE_RULES:
        if not _runs_on_javascript(rule, compiled=True):
            continue
        list(rb.timed_finditer(rule["pattern"], src,
                               rule_id=rule.get("id") or "?",
                               file_path="b.js"))
    return rb.current().checks()


src = make_minified_js(5 * 1024 * 1024)
print(f"root={ROOT} metric=process_time")

for variant in ("A-test-shaped", "B-probe-shaped"):
    for i in (1, 2):
        tt0 = time.thread_time()
        w0 = time.perf_counter()
        with _SpinnerCpu() as spinner:
            if variant.startswith("A"):
                # simulate the test: sast resolved fresh INSIDE the window
                # (module already in sys.modules in THIS process, so we
                # emulate the cold-import CPU by re-executing the sast
                # module body once inside the window)
                import importlib
                importlib.reload(sast_pre)
                rows = scan(src, sast_pre)
            else:
                rows = scan(src, sast_pre)
        external = (time.thread_time() - tt0) * 1000
        wall = (time.perf_counter() - w0) * 1000
        recorded = sum(r["cpu_ms"] for r in rows)
        excess = recorded - external
        worst = max(rows, key=lambda r: r["cpu_ms"])
        ok = (recorded <= external + 300.0 and spinner.cpu >= 250.0
              and all(r["cpu_ms"] <= 250 for r in rows))
        print(f"{variant} run{i}: wall={wall:5.0f} external={external:7.1f} "
              f"recorded={recorded:7.1f} excess={excess:+7.1f} "
              f"spinner={spinner.cpu:7.1f} worst={worst['cpu_ms']:6.1f} "
              f"-> S2 {'PASS' if ok else 'FAIL'}")
