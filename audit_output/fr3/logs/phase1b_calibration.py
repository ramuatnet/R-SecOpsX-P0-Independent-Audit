# F-R3 calibration probe, part 2 (pre-implementation, baseline 3d1ec9c).
# Section A: multi-rule contamination on the 5 MB acceptance shape (1 and 8
#            spinners) -- calibrates S2/S3.
# Section B: per-row quiet-vs-contended mapping on 1 MB (8 spinners) -- S5.
# Section C: thread_time micro-benchmarks (resolution, sleep exclusion, busy
#            tracking) -- S9. Plus single worst-rule 5 MB window profile.
# Writes phase1b_calibration.txt next to this script.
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


def js_scan(source):
    """Full JS-relevant multi-rule scan through the production path."""
    regex_budget.begin_scan()
    tt0 = time.thread_time()
    w0 = time.perf_counter()
    for rule in sast.REGEX_RULES:
        if not _runs_on_javascript(rule, compiled=False):
            continue
        list(regex_budget.timed_finditer(rule["pattern"], source,
                                         rule_id=rule.get("id") or "?",
                                         file_path="bundle.js"))
    for rule in sast.COMPILED_ENTERPRISE_RULES:
        if not _runs_on_javascript(rule, compiled=True):
            continue
        list(regex_budget.timed_finditer(rule["pattern"], source,
                                         rule_id=rule.get("id") or "?",
                                         file_path="bundle.js"))
    wall = (time.perf_counter() - w0) * 1000
    rows = regex_budget.current().checks()
    tot = sum(r["cpu_ms"] for r in rows)
    worst = max(rows, key=lambda r: r["cpu_ms"])
    return rows, tot, worst, wall, (time.thread_time() - tt0) * 1000


log(f"=== F-R3 phase-1b calibration probe === {time.strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}")

# ---------------------------------------------------------------- section A
log("")
log("--- section A: multi-rule 5 MB acceptance shape, quiet vs spinners")
src5 = make_minified_js(5 * 1024 * 1024)
rows, tot, worst, wall, tcpu = js_scan(src5)
log(f"  quiet       : rules={len(rows)} total={tot:.1f} worst={worst['rule_id']}"
    f"={worst['cpu_ms']:.1f} wall={wall:.0f} thread={tcpu:.1f}")
qrows = {r["rule_id"]: r["cpu_ms"] for r in rows}
qtot, qworst = tot, worst["cpu_ms"]
for n in (1, 8):
    mgr = Spinner() if n == 1 else _MultiSpinner(8)
    with mgr as sp:
        rows, tot, worst, wall, tcpu = js_scan(src5)
    infl = {r["rule_id"]: r["cpu_ms"] / max(qrows.get(r["rule_id"], 0.001), 0.001)
            for r in rows}
    top3 = sorted(infl.items(), key=lambda kv: -kv[1])[:3]
    log(f"  {n} spinner(s): rules={len(rows)} total={tot:.1f} "
        f"(x{tot / qtot:.2f}) worst={worst['rule_id']}={worst['cpu_ms']:.1f} "
        f"(x{worst['cpu_ms'] / max(qworst, 0.001):.2f}) wall={wall:.0f} "
        f"thread={tcpu:.1f} spinner_cpu={sp.cpu:.1f}")
    log(f"    top3 row inflation: "
        + ", ".join(f"{k}={v:.1f}x" for k, v in top3))
    over = [r["rule_id"] for r in rows if r["cpu_ms"] > regex_budget.DEFAULT_BUDGET_MS]
    log(f"    rows over 250 ms budget: {over}")

# ---------------------------------------------------------------- section B
log("")
log("--- section B: per-row mapping on 1 MB, 8 spinners (S5 calibration)")
src1 = make_minified_js(1024 * 1024)
rows, tot, worst, wall, tcpu = js_scan(src1)
qrows1 = {r["rule_id"]: r["cpu_ms"] for r in rows}
log(f"  quiet: rules={len(rows)} total={tot:.1f} worst={worst['rule_id']}"
    f"={worst['cpu_ms']:.1f}")
with _MultiSpinner(8):
    rows, tot, worst, wall, tcpu = js_scan(src1)
log(f"  8 spinners: total={tot:.1f} (x{tot / sum(qrows1.values()):.2f}) "
    f"wall={wall:.0f} thread={tcpu:.1f}")
band_viol = []
for r in rows:
    q = qrows1.get(r["rule_id"], 0.0)
    lim = 2.5 * q + 50.0
    if r["cpu_ms"] > lim:
        band_viol.append((r["rule_id"], r["cpu_ms"], q, lim))
log(f"  rows outside band 2.5*q+50: {len(band_viol)}")
for rid, c, q, lim in band_viol[:8]:
    log(f"    {rid}: contended={c:.1f} quiet={q:.1f} band={lim:.1f}")

# ---------------------------------------------------------------- section C
log("")
log("--- section C: thread_time micro-benchmarks (S9 calibration)")
deltas = []
prev = time.thread_time()
for _ in range(20000):
    cur = time.thread_time()
    if cur > prev:
        deltas.append((cur - prev) * 1000)
    prev = cur
log(f"  resolution probe: {len(deltas)} positive deltas over 20000 calls; "
    f"min={min(deltas):.6f} ms" if deltas else
    "  resolution probe: no positive delta over 20000 back-to-back calls")
t0 = time.thread_time(); time.sleep(0.2)
sleep_d = (time.thread_time() - t0) * 1000
log(f"  sleep exclusion: delta over 200 ms sleep = {sleep_d:.3f} ms")
t0 = time.thread_time()
x = 1.0
while (time.thread_time() - t0) < 0.15:
    for _ in range(1000):
        x = x * 1.0000001 + 0.1
busy_d = (time.thread_time() - t0) * 1000
log(f"  busy tracking: delta over ~150 ms busy loop = {busy_d:.1f} ms")
mono = all(time.thread_time() >= prev for prev in [time.thread_time()])

# single worst-rule 5 MB window profile (mechanism note for the report)
log("")
log("--- section D: single worst-rule 5 MB window, quiet vs 8 spinners")
_all_rules = ([(r["pattern"], r.get("id") or "?") for r in sast.REGEX_RULES]
              + [(r["pattern"], r.get("id") or "?")
                 for r in sast.COMPILED_ENTERPRISE_RULES])
wpat, wrid = next((p, i) for p, i in _all_rules
                  if i == "NODE_PROTOTYPE_POLLUTION_MERGE")
regex_budget.begin_scan()
list(regex_budget.timed_finditer(wpat, src5, rule_id=wrid, file_path="b.js"))
row = regex_budget.current().checks()[-1]
log(f"  quiet: recorded={row['cpu_ms']:.1f}")
with _MultiSpinner(8):
    regex_budget.begin_scan()
    list(regex_budget.timed_finditer(wpat, src5, rule_id=wrid, file_path="b.js"))
row = regex_budget.current().checks()[-1]
log(f"  8 spinners: recorded={row['cpu_ms']:.1f}")

log("")
log("=== probe complete ===")
(HERE / "phase1b_calibration.txt").write_text("\n".join(OUT), encoding="utf-8")
