# Read-only review instrument (S2 v4 independent review §2/§3/§4).
# Captures, for the S2 test only: bound module path + bytecode clock +
# sast binding; recorded/external/excess; spinner_in_window (via cpu_now
# read interception -- exactly the value the test asserts on);
# spinner_total; the tt0 -> first-timed_finditer WALL gap; worst row; and
# the three assertion outcomes.  No test modification.
import dis
import io
import threading
import time as _time

_orig_tt = _time.thread_time
_tt_calls = []
_state = {}


def _tt_wrap():
    v = _orig_tt()
    _tt_calls.append((threading.get_ident(), v))
    return v


def _is_s2(item):
    return "s2_one_spinner" in getattr(item, "name", "")


def pytest_runtest_setup(item):
    if not _is_s2(item):
        return
    mod = item.module
    rb = mod.regex_budget
    buf = io.StringIO()
    dis.dis(rb.timed_finditer, file=buf)
    d = buf.getvalue()
    clock = ("process_time" if "process_time" in d
             else ("thread_time" if "thread_time" in d else "UNKNOWN"))
    sast_file = getattr(mod.sast, "__file__", "?")
    preimported = "scanner" in list(
        m.split(".")[0] for m in __import__("sys").modules)
    print(f"\n[v4r] core={rb.__file__} clock={clock} sast={sast_file} "
          f"scanner_preimported_at_setup={preimported}", flush=True)

    # 1. capture rows + wall marks around _run_js_rules
    orig_run = mod._run_js_rules
    orig_tfi = rb.timed_finditer
    marks = {}

    def run_wrap(src):
        marks["entry"] = _time.perf_counter()
        rows = orig_run(src)
        marks["exit"] = _time.perf_counter()
        _state["rows"] = rows
        return rows

    def tfi_wrap(*a, **kw):
        marks.setdefault("first", _time.perf_counter())
        return orig_tfi(*a, **kw)

    mod._run_js_rules = run_wrap
    rb.timed_finditer = tfi_wrap
    _state["orig_run"] = orig_run
    _state["orig_tfi"] = orig_tfi
    _state["rb"] = rb

    # 2. capture spinner_in_window exactly as the test computes it:
    #    intercept cpu_now reads (class-level data descriptor)
    cls = mod._SpinnerCpu
    reads = []

    def getter(self):
        v = self.__dict__.get("_cpu_now_v", 0.0)
        reads.append(v)
        return v

    def setter(self, v):
        self.__dict__["_cpu_now_v"] = v

    cls.cpu_now = property(getter, setter)
    orig_exit = cls.__exit__

    def exit_wrap(self, *a):
        r = orig_exit(self, *a)
        _state["spinner_total"] = self.__dict__.get("_cpu_now_v", 0.0)
        return r

    cls.__exit__ = exit_wrap
    _state["reads"] = reads
    _state["marks"] = marks

    # 3. wrap thread_time for the external reconstruction
    _time.thread_time = _tt_wrap
    _state["mod"] = mod


def pytest_runtest_teardown(item, nextitem):
    if not _is_s2(item):
        return
    _time.thread_time = _orig_tt
    mod = _state["mod"]
    # undo wraps
    mod._run_js_rules = _state.get("orig_run", mod._run_js_rules)
    if "orig_tfi" in _state:
        _state["rb"].timed_finditer = _state["orig_tfi"]
    rows = _state.get("rows", [])
    recorded = sum(r["cpu_ms"] for r in rows)
    main = [v for tid, v in _tt_calls if tid == threading.get_ident()]
    # main[0] = the test's tt0; main[-1] = its external-end read; the
    # calls in between are the (post-fix) timed_finditer internal clock
    # reads -- so external = last - first, NOT last - second-to-last.
    external = (main[-1] - main[0]) * 1000 if len(main) >= 2 else float("nan")
    reads = _state.get("reads", [])
    sp_win = (reads[1] - reads[0]) if len(reads) >= 2 else float("nan")
    marks = _state.get("marks", {})
    gap = ((marks["first"] - marks["entry"]) * 1000
           if "first" in marks and "entry" in marks else float("nan"))
    scan_wall = ((marks["exit"] - marks["entry"]) * 1000
                 if "exit" in marks else float("nan"))
    worst = max((r["cpu_ms"] for r in rows), default=float("nan"))
    env_ok = recorded <= external + 300.0
    floor_ok = sp_win >= 450.0
    budget_ok = all(r["cpu_ms"] <= 250 for r in rows)
    verdict = ("PASS" if (rows and recorded > 0 and env_ok and floor_ok
                          and budget_ok) else "FAIL")
    print(f"[v4r] recorded={recorded:.1f} external={external:.1f} "
          f"excess={recorded - external:+.1f} sp_in_win={sp_win:.1f} "
          f"sp_total={_state.get('spinner_total', float('nan')):.1f} "
          f"scan_wall={scan_wall:.0f} gap_wall={gap:.3f}ms "
          f"rows={len(rows)} worst={worst:.1f} "
          f"env={'OK' if env_ok else 'X'} floor={'OK' if floor_ok else 'X'} "
          f"budget={'OK' if budget_ok else 'X'} -> {verdict}", flush=True)
    _tt_calls.clear()
    _state.clear()
