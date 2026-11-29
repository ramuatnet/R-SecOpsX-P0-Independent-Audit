# S2 calibration distribution study (pre-change evidence, cgptask2 §4).
# Measures, for BOTH implementations, N passes of the exact S2 scenario:
#   quiet phase -> contended phase (1 spinner) with
#     recorded_total  = sum of the collector's recorded cpu_ms
#     external_thread = calling-thread time.thread_time delta around the
#                       contended phase (the load-adaptive envelope)
#     spinner_cpu     = CPU the spinner actually consumed (contamination
#                       source activity proof)
#     excess          = recorded_total - external_thread
# Distributions decide: (a) whether 2.5*quiet+150 separates the
# implementations, (b) the envelope allowance constant, (c) the spinner
# activity floor.  Writes s2_distribution_study.txt next to this script.
import importlib.util
import pathlib
import subprocess
import sys
import threading
import time

REPO = pathlib.Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
HERE = pathlib.Path(__file__).resolve().parent
SCRATCH = HERE.parent / "scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO))

N_PASSES = 12

# --- load the POST-FIX module (the checked-out 3563a0e state) -------------
from core import regex_budget as post_mod  # noqa: E402

# --- materialize the PRE-FIX module (3d1ec9c) without touching the tree ---
pre_src = subprocess.run(
    ["git", "show", "3d1ec9c:core/regex_budget.py"],
    capture_output=True, text=True, cwd=str(REPO), check=True).stdout
pre_file = SCRATCH / "regex_budget_prefix_3d1ec9c.py"
pre_file.write_text(pre_src, encoding="utf-8")
pspec = importlib.util.spec_from_file_location("regex_budget_prefix", pre_file)
pre_mod = importlib.util.module_from_spec(pspec)
pspec.loader.exec_module(pre_mod)

# --- shared test-module helpers (bundle + JS rule iteration) --------------
tspec = importlib.util.spec_from_file_location(
    "trb", REPO / "tests" / "test_redos_budget.py")
trb = importlib.util.module_from_spec(tspec)
tspec.loader.exec_module(trb)
_runs_on_javascript = trb._runs_on_javascript
make_minified_js = trb.make_minified_js

from scanner import sast  # noqa: E402


def js_rules_scan(mod, src):
    mod.begin_scan()
    for rule in sast.REGEX_RULES:
        if not _runs_on_javascript(rule, compiled=False):
            continue
        list(mod.timed_finditer(rule["pattern"], src,
                                rule_id=rule.get("id") or "?",
                                file_path="bundle.min.js"))
    for rule in sast.COMPILED_ENTERPRISE_RULES:
        if not _runs_on_javascript(rule, compiled=True):
            continue
        list(mod.timed_finditer(rule["pattern"], src,
                                rule_id=rule.get("id") or "?",
                                file_path="bundle.min.js"))
    return mod.current().checks()


class SpinnerCpu:
    """1-thread contamination source with CPU accounting (test-side)."""
    def __init__(self):
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.cpu = 0.0

    def _run(self):
        c0 = time.thread_time()
        x = 1.0
        while not self._stop.is_set():
            for _ in range(5000):
                x = x * 1.0000001 + 0.1
        self.cpu = (time.thread_time() - c0) * 1000

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=10)
        if self._thread.is_alive():
            raise RuntimeError("spinner did not stop")


src = make_minified_js(5 * 1024 * 1024)

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

log(f"=== S2 distribution study === {time.strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}; N={N_PASSES} passes per implementation "
    f"(alternating)")
log("columns: pass impl quiet_total recorded_total external_thread "
    "spinner_cpu excess ratio worst_row worst_row_name "
    "band_1.4q+100 band_2.5q+150")

results = {"pre": [], "post": []}
for i in range(1, N_PASSES + 1):
    for tag, mod in (("pre", pre_mod), ("post", post_mod)):
        regex_budget_ref = mod
        # quiet phase
        qrows = js_rules_scan(mod, src)
        quiet_total = sum(r["cpu_ms"] for r in qrows)
        # contended phase with envelope measurement
        tt0 = time.thread_time()
        with SpinnerCpu() as sp:
            rows = js_rules_scan(mod, src)
        external = (time.thread_time() - tt0) * 1000
        recorded = sum(r["cpu_ms"] for r in rows)
        excess = recorded - external
        worst = max(rows, key=lambda r: r["cpu_ms"])
        ratio = recorded / max(quiet_total, 0.001)
        b1 = 1.4 * quiet_total + 100.0
        b2 = 2.5 * quiet_total + 150.0
        results[tag].append(dict(
            quiet=quiet_total, recorded=recorded, external=external,
            spinner=sp.cpu, excess=excess, ratio=ratio, worst=worst["cpu_ms"]))
        log(f"  {i:>2} {tag:<4} {quiet_total:8.1f} {recorded:8.1f} "
            f"{external:8.1f} {sp.cpu:7.1f} {excess:+8.1f} {ratio:.2f}x "
            f"{worst['cpu_ms']:6.1f} {worst['rule_id'][:28]:<28} "
            f"{'PASS' if recorded <= b1 else 'FAIL':>4} "
            f"{'PASS' if recorded <= b2 else 'FAIL':>4}")

log("")
for tag, label in (("pre", "PRE-FIX (process_time, 3d1ec9c)"),
                   ("post", "POST-FIX (thread_time, 3563a0e)")):
    rs = results[tag]
    exc = sorted(r["excess"] for r in rs)
    rat = sorted(r["ratio"] for r in rs)
    log(f"--- {label} ---")
    log(f"  excess  (recorded-external) ms: min={exc[0]:+.1f} "
        f"median={exc[len(exc)//2]:+.1f} max={exc[-1]:+.1f}  all={exc}")
    log(f"  ratio   (recorded/quiet):      min={rat[0]:.2f} "
        f"median={rat[len(rat)//2]:.2f} max={rat[-1]:.2f}  all={rat}")
    log(f"  spinner cpu ms: "
        f"{sorted(round(r['spinner'], 1) for r in rs)}")
    n1 = sum(1 for r in rs if r["recorded"] <= 1.4 * r["quiet"] + 100)
    n2 = sum(1 for r in rs if r["recorded"] <= 2.5 * r["quiet"] + 150)
    ne = sum(1 for r in rs if r["excess"] <= 300.0)
    log(f"  band 1.4q+100: {n1}/{N_PASSES} pass | "
        f"band 2.5q+150: {n2}/{N_PASSES} pass | "
        f"envelope excess<=300ms: {ne}/{N_PASSES} pass")

(HERE / "s2_distribution_study.txt").write_text("\n".join(OUT),
                                                encoding="utf-8")
