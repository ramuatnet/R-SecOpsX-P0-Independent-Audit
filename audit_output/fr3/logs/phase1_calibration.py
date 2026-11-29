# F-R3 design-time calibration probe (pre-implementation, baseline 3d1ec9c).
# Purpose: measure, under the CURRENT process_time metric, the contamination
# behaviour of candidate scenario designs so the red-first assertions are
# evidence-calibrated (red pre-fix with margin, green post-fix with margin).
# Writes phase1_calibration.txt next to this script. No repo files modified.
import pathlib
import re
import sys
import threading
import time
import importlib.util

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

from core import regex_budget  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "trb", REPO / "tests" / "test_redos_budget.py")
trb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trb)
make_minified_js = trb.make_minified_js
_runs_on_javascript = trb._runs_on_javascript

from scanner import sast  # noqa: E402

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)


class Spinner:
    """Pure-Python CPU-bound thread (GIL-bound contamination source)."""
    def __init__(self):
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.cpu0 = None
        self.cpu = 0.0

    def _run(self):
        self.cpu0 = time.thread_time()
        x = 1.0
        while not self.stop.is_set():
            for _ in range(5000):
                x = x * 1.0000001 + 0.1
        self.cpu = time.thread_time() - self.cpu0

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(timeout=10)
        if self.thread.is_alive():
            raise RuntimeError("spinner did not stop")


class _MultiSpinner:
    """N concurrent Spinner instances usable as one context manager."""
    def __init__(self, n):
        self.spinners = [Spinner() for _ in range(n)]

    def __enter__(self):
        for s in self.spinners:
            s.thread.start()
        self.cpu = 0.0
        return self

    def __exit__(self, *exc):
        for s in self.spinners:
            s.stop.set()
        for s in self.spinners:
            s.thread.join(timeout=10)
        if any(s.thread.is_alive() for s in self.spinners):
            raise RuntimeError("spinner did not stop")
        self.cpu = sum(s.cpu for s in self.spinners)


def scan(pattern, source, rule_id, budget_ms=None):
    """One production timed_finditer call; returns the recorded row +
    externally observed thread/wall deltas around the same window."""
    regex_budget.begin_scan()
    tt0 = time.thread_time()
    w0 = time.perf_counter()
    list(regex_budget.timed_finditer(pattern, source, rule_id=rule_id,
                                     file_path="probe", budget_ms=budget_ms))
    wall = (time.perf_counter() - w0) * 1000
    tcpu = (time.thread_time() - tt0) * 1000
    rows = [r for r in regex_budget.current().checks() if r["rule_id"] == rule_id]
    row = rows[-1] if rows else None
    return row, tcpu, wall


log(f"=== F-R3 phase-1 calibration probe === {time.strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}")
log(f"thread_time available: {hasattr(time, 'thread_time')}")
log(f"GIL switch interval: {sys.getswitchinterval()} s")

# ---------------------------------------------------------------- section 1
# Heaviest JS-relevant rules on a 1 MB bundle (quiet, uncontended).
log("")
log("--- section 1: per-rule quiet cpu on 1 MB bundle (all JS-relevant rules)")
src1mb = make_minified_js(1024 * 1024)
quiet = {}
regex_budget.begin_scan()
for rule in sast.REGEX_RULES:
    if not _runs_on_javascript(rule, compiled=False):
        continue
    rid = rule.get("id") or "?"
    list(regex_budget.timed_finditer(rule["pattern"], src1mb, rule_id=rid,
                                     file_path="bundle.js"))
for rule in sast.COMPILED_ENTERPRISE_RULES:
    if not _runs_on_javascript(rule, compiled=True):
        continue
    rid = rule.get("id") or "?"
    list(regex_budget.timed_finditer(rule["pattern"], src1mb, rule_id=rid,
                                     file_path="bundle.js"))
for r in regex_budget.current().checks():
    quiet[r["rule_id"]] = r["cpu_ms"]
top = sorted(quiet.items(), key=lambda kv: -kv[1])[:8]
for rid, cpu in top:
    log(f"  {rid:<40} cpu={cpu:8.1f} ms")
n_js = len(quiet)
log(f"  JS-relevant rules measured: {n_js}; total cpu={sum(quiet.values()):.0f} ms")

# ---------------------------------------------------------------- section 2
# Contamination profiles for candidate S2/S3 single-rule designs.
log("")
log("--- section 2: single-rule contamination profiles (pre-fix = process_time)")
RID = top[0][0]
rule = next(r for r in sast.REGEX_RULES if (r.get("id") or "?") == RID)
pat = rule["pattern"]
for size_kb in (256, 512, 1024):
    src = make_minified_js(size_kb * 1024)
    row, tcpu, wall = scan(pat, src, RID)
    log(f"  [{RID} @{size_kb}KB] quiet: recorded={row['cpu_ms']:.1f} "
        f"(thread={tcpu:.1f}, wall={wall:.1f}, matches={row['matches']})")
    for n, mgr in ((1, Spinner()), (8, _MultiSpinner(8))):
        with mgr as sp:
            row, tcpu, wall = scan(pat, src, RID)
        q = quiet.get(RID, 0.001)
        log(f"  [{RID} @{size_kb}KB] {n} spinner: recorded={row['cpu_ms']:.1f} "
            f"(thread={tcpu:.1f}, wall={wall:.1f}) inflation={row['cpu_ms'] / q:.2f}x")
        log(f"            spinner cpu consumed: {sp.cpu:.1f} ms")

# ---------------------------------------------------------------- section 3
# Match-dense synthetic identifier pattern (many iterator round-trips).
log("")
log("--- section 3: match-dense identifier pattern, 512 KB")
idpat = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{2,}")
idsrc = make_minified_js(512 * 1024)
row, tcpu, wall = scan(idpat, idsrc, "PROBE_IDENTIFIER")
q3 = row['cpu_ms']
log(f"  quiet: recorded={row['cpu_ms']:.1f} (thread={tcpu:.1f}, "
    f"wall={wall:.1f}, matches={row['matches']})")
for n, mgr in ((1, Spinner()), (8, _MultiSpinner(8))):
    with mgr as sp:
        row, tcpu, wall = scan(idpat, idsrc, "PROBE_IDENTIFIER")
    log(f"  {n} spinner: recorded={row['cpu_ms']:.1f} (thread={tcpu:.1f}, "
        f"wall={wall:.1f}) inflation={row['cpu_ms'] / max(q3, 0.001):.2f}x")
    log(f"            spinner cpu consumed: {sp.cpu:.1f} ms")

# ---------------------------------------------------------------- section 4
# Multi-rule totals under contention (S5 design).
log("")
log("--- section 4: multi-rule totals on 256 KB, quiet vs 8 spinners")
src256 = make_minified_js(256 * 1024)
def total_scan(tag):
    regex_budget.begin_scan()
    tt0 = time.thread_time()
    w0 = time.perf_counter()
    for rule in sast.REGEX_RULES:
        if not _runs_on_javascript(rule, compiled=False):
            continue
        list(regex_budget.timed_finditer(rule["pattern"], src256,
                                         rule_id=rule.get("id") or "?",
                                         file_path="b.js"))
    for rule in sast.COMPILED_ENTERPRISE_RULES:
        if not _runs_on_javascript(rule, compiled=True):
            continue
        list(regex_budget.timed_finditer(rule["pattern"], src256,
                                         rule_id=rule.get("id") or "?",
                                         file_path="b.js"))
    wall = (time.perf_counter() - w0) * 1000
    tcpu = (time.thread_time() - tt0) * 1000
    rows = regex_budget.current().checks()
    tot = sum(r["cpu_ms"] for r in rows)
    worst = max(rows, key=lambda r: r["cpu_ms"]) if rows else None
    log(f"  {tag}: rules={len(rows)} total_recorded_cpu={tot:.0f} ms "
        f"(thread={tcpu:.0f}, wall={wall:.0f}) worst={worst['rule_id']}"
        f"={worst['cpu_ms']:.1f} ms")
    return tot
tq = total_scan("quiet      ")
with _MultiSpinner(8):
    tc = total_scan("8 spinners ")
log(f"  total inflation: {tc / tq:.2f}x")

# ---------------------------------------------------------------- section 5
# Existing 5 MB acceptance scan duration (S1 cost + existing-gate reference).
log("")
log("--- section 5: full 5 MB quiet acceptance scan (existing gate reference)")
src5mb = make_minified_js(5 * 1024 * 1024)
regex_budget.begin_scan()
w0 = time.perf_counter()
n = 0
for rule in sast.REGEX_RULES:
    if not _runs_on_javascript(rule, compiled=False):
        continue
    list(regex_budget.timed_finditer(rule["pattern"], src5mb,
                                     rule_id=rule.get("id") or "?",
                                     file_path="bundle.min.js"))
    n += 1
for rule in sast.COMPILED_ENTERPRISE_RULES:
    if not _runs_on_javascript(rule, compiled=True):
        continue
    list(regex_budget.timed_finditer(rule["pattern"], src5mb,
                                     rule_id=rule.get("id") or "?",
                                     file_path="bundle.min.js"))
    n += 1
wall5 = (time.perf_counter() - w0) * 1000
rows = regex_budget.current().checks()
worst5 = sorted(rows, key=lambda r: -r["cpu_ms"])[:5]
log(f"  rules={n} wall={wall5/1000:.1f} s worst5="
    + ", ".join(f"{r['rule_id']}={r['cpu_ms']:.0f}" for r in worst5))

log("")
log("=== probe complete ===")
(HERE / "phase1_calibration.txt").write_text("\n".join(OUT), encoding="utf-8")
