# S2 v4 calibration (cgptask2-v4 §2B): measure, under v4-style boundaries
# (scanner.sast imported OUTSIDE all windows; spinner CPU checkpointed
# INSIDE the rule-scan window; envelope tight around the pure scan loop),
# the distributions that set the spinner floor and confirm the allowance:
#   spinner_in_window  -- spinner CPU accrued during the rule windows only
#   excess             -- recorded_total - external (caller CPU of the scan)
# against BOTH implementations (pre-fix module materialized from 3d1ec9c;
# post-fix = the checked-out core = 3563a0e content).
# Also measures the envelope-start -> first-row-window gap (tt0 to first
# timed_finditer entry) to prove no material CPU hides between boundaries.
# Usage: python v4_calibration.py   (writes v4_calibration.txt alongside)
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

N = 12

# --- both implementations -------------------------------------------------
from core import regex_budget as post_mod  # noqa: E402  (checkout core)
pre_src = subprocess.run(
    ["git", "show", "3d1ec9c:core/regex_budget.py"],
    capture_output=True, text=True, cwd=str(REPO), check=True).stdout
pre_file = SCRATCH / "regex_budget_pre_3d1ec9c.py"
pre_file.write_text(pre_src, encoding="utf-8")
pspec = importlib.util.spec_from_file_location("rb_pre", pre_file)
pre_mod = importlib.util.module_from_spec(pspec)
pspec.loader.exec_module(pre_mod)

# --- test helpers (bundle + JS rule iteration), imported OUTSIDE windows --
tspec = importlib.util.spec_from_file_location(
    "trb", REPO / "tests" / "test_redos_budget.py")
trb = importlib.util.module_from_spec(tspec)
tspec.loader.exec_module(trb)
make_minified_js = trb.make_minified_js
_runs_on_javascript = trb._runs_on_javascript

# scanner.sast imported HERE -- before any spinner/envelope window
from scanner import sast  # noqa: E402


class SpinnerCk:
    """v4-style spinner: rolling CPU checkpoint (cpu_now) updated every
    chunk so the test can isolate the CPU burned inside a sub-window."""
    def __init__(self):
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.cpu = 0.0
        self.cpu_now = 0.0

    def _run(self):
        c0 = time.thread_time()
        x = 1.0
        while not self._stop.is_set():
            for _ in range(5000):
                x = x * 1.0000001 + 0.1
            self.cpu_now = (time.thread_time() - c0) * 1000
        self.cpu = (time.thread_time() - c0) * 1000
        self.cpu_now = self.cpu

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=10)
        if self._thread.is_alive():
            raise RuntimeError("spinner did not stop")


def run_scan(mod, src, gap_holder):
    """Pure scan loop = the 43 JS-relevant rule windows, nothing else."""
    first = {"t": None}
    orig = mod.timed_finditer

    def wrapped(*a, **kw):
        if first["t"] is None:
            first["t"] = time.thread_time()
        return orig(*a, **kw)

    mod.timed_finditer = wrapped
    try:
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
    finally:
        mod.timed_finditer = orig
    gap_holder["gap"] = (first["t"] - gap_holder["tt0"]) * 1000 \
        if first["t"] is not None else float("nan")
    return mod.current().checks()


OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

log(f"=== S2 v4 calibration === {time.strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}; N={N} per implementation; boundaries: sast "
    f"import OUTSIDE windows; spinner checkpointed; envelope tight around "
    f"the pure scan loop")
log("")

src = make_minified_js(5 * 1024 * 1024)
data = {"pre": [], "post": []}
for i in range(1, N + 1):
    for tag, mod in (("pre", pre_mod), ("post", post_mod)):
        mod.begin_scan()
        with SpinnerCk() as sp:
            sp_before = sp.cpu_now
            gaph = {"tt0": None, "gap": None}
            tt0 = time.thread_time()
            gaph["tt0"] = tt0
            rows = run_scan(mod, src, gaph)
            external = (time.thread_time() - tt0) * 1000
            sp_after = sp.cpu_now
        recorded = sum(r["cpu_ms"] for r in rows)
        excess = recorded - external
        sp_win = sp_after - sp_before
        worst = max(rows, key=lambda r: r["cpu_ms"])
        data[tag].append(dict(rec=recorded, ext=external, exc=excess,
                              spw=sp_win, spt=sp.cpu, gap=gaph["gap"],
                              worst=worst["cpu_ms"]))
        log(f"  {i:>2} {tag:<4} recorded={recorded:7.1f} external={external:7.1f} "
            f"excess={excess:+7.1f} sp_in_win={sp_win:7.1f} sp_total={sp.cpu:7.1f} "
            f"gap0={gaph['gap']:5.2f} worst={worst['cpu_ms']:6.1f} "
            f"{'PASS' if (excess <= 300 and sp_win >= 250) else 'FAIL'}")

log("")
for tag, label in (("pre", "PRE-FIX (process_time, 3d1ec9c)"),
                   ("post", "POST-FIX (thread_time, 3563a0e core)")):
    rs = data[tag]
    def stat(key):
        v = sorted(r[key] for r in rs)
        return f"min={v[0]:+.1f} med={v[len(v)//2]:+.1f} max={v[-1]:+.1f}"
    log(f"--- {label} ---")
    log(f"  excess         : {stat('exc')}")
    log(f"  spinner_in_win : {stat('spw')}")
    log(f"  spinner_total  : {stat('spt')}")
    log(f"  gap tt0->first : {stat('gap')}")
    log(f"  worst row      : {stat('worst')}")
    n_env = sum(1 for r in rs if r["exc"] <= 300)
    log(f"  envelope<=300 would-pass: {n_env}/{N}")

(HERE / "v4_calibration.txt").write_text("\n".join(OUT), encoding="utf-8")
