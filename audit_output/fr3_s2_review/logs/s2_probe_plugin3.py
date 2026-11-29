# Probe v3: wrap BOTH clocks and capture wall boundaries, to find which
# measurement is unfaithful in the passing pre-fix runs.
import threading
import time as _time

_orig_pt = _time.process_time
_orig_tt = _time.thread_time
_pt_calls = []   # (ident, value) for process_time
_tt_calls = []
_cap = {}


def _pt_wrap():
    v = _orig_pt()
    _pt_calls.append((threading.get_ident(), v))
    return v


def _tt_wrap():
    v = _orig_tt()
    _tt_calls.append((threading.get_ident(), v))
    return v


def pytest_runtest_setup(item):
    mod = item.module
    _time.process_time = _pt_wrap
    _time.thread_time = _tt_wrap
    orig_run = mod._run_js_rules

    def run_wrap(src):
        t0w = _orig_tt()
        w0 = _time.perf_counter()
        rows = orig_run(src)
        _cap["run_wall"] = (_time.perf_counter() - w0) * 1000
        _cap["run_maincpu"] = (_orig_tt() - t0w) * 1000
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
    print(f"\n[probe3] core={mod.regex_budget.__file__} metric={metric}",
          flush=True)


def pytest_runtest_teardown(item, nextitem):
    _time.process_time = _orig_pt
    _time.thread_time = _orig_tt
    rows = _cap.get("rows", [])
    recorded = sum(r["cpu_ms"] for r in rows)
    spinner = _cap.get("spinner", float("nan"))
    run_wall = _cap.get("run_wall", float("nan"))
    run_maincpu = _cap.get("run_maincpu", float("nan"))
    main_tt = [v for tid, v in _tt_calls if tid == threading.get_ident()]
    main_pt = [v for tid, v in _pt_calls if tid == threading.get_ident()]
    external = (main_tt[-1] - main_tt[-2]) * 1000 if len(main_tt) >= 2 else float("nan")
    pt_delta = (main_pt[-1] - main_pt[0]) * 1000 if len(main_pt) >= 2 else float("nan")
    print(f"[probe3] rows={len(rows)} recorded={recorded:.1f} "
          f"external_tt={external:.1f} process_delta={pt_delta:.1f} "
          f"spinner={spinner:.1f} run_wall={run_wall:.0f} "
          f"run_maincpu={run_maincpu:.1f} n_pt_calls={len(main_pt)}",
          flush=True)
    _pt_calls.clear()
    _tt_calls.clear()
    _cap.clear()
