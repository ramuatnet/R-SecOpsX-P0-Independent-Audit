# Read-only pytest probe v2: captures the S2 test's measured values
# (spinner CPU, recorded total, external envelope) during a real pytest run.
import threading
import time as _time

_orig_tt = _time.thread_time
_calls = []
_cap = {}


def _tt_wrap():
    v = _orig_tt()
    _calls.append((threading.get_ident(), v))
    return v


def pytest_runtest_setup(item):
    mod = item.module
    _time.thread_time = _tt_wrap
    orig_run = mod._run_js_rules

    def run_wrap(src):
        rows = orig_run(src)
        _cap["rows"] = rows
        return rows

    mod._run_js_rules = run_wrap
    orig_exit = mod._SpinnerCpu.__exit__

    def exit_wrap(self, *a):
        r = orig_exit(self, *a)
        _cap["spinner"] = self.cpu
        return r

    mod._SpinnerCpu.__exit__ = exit_wrap
    src = open(mod.regex_budget.__file__, encoding="utf-8").read()
    metric = "process_time" if "time.process_time()" in src else "thread_time"
    print(f"\n[probe2] core={mod.regex_budget.__file__} metric={metric} "
          f"switchinterval={__import__('sys').getswitchinterval()}", flush=True)


def pytest_runtest_teardown(item, nextitem):
    _time.thread_time = _orig_tt
    rows = _cap.get("rows", [])
    recorded = sum(r["cpu_ms"] for r in rows)
    spinner = _cap.get("spinner", float("nan"))
    main = [v for tid, v in _calls if tid == threading.get_ident()]
    external = (main[-1] - main[-2]) * 1000 if len(main) >= 2 else float("nan")
    worst = max(rows, key=lambda r: r["cpu_ms"]) if rows else {}
    print(f"[probe2] rows={len(rows)} recorded={recorded:.1f} "
          f"external={external:.1f} excess={recorded - external:+.1f} "
          f"spinner={spinner:.1f} worst={worst.get('cpu_ms', 0):.1f} "
          f"-> S2 would-be "
          f"{'PASS' if (recorded <= external + 300 and spinner >= 250 and (not rows or max(r['cpu_ms'] for r in rows) <= 250)) else 'FAIL'}",
          flush=True)
    _calls.clear()
    _cap.clear()
