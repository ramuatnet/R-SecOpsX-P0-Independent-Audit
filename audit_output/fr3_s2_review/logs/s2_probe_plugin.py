# Read-only pytest probe plugin: reports the bound regex_budget module and
# measured values of the S2 test during a real pytest run. No test changes.
import time as _time

_binds = []


def pytest_runtest_setup(item):
    mod = getattr(item, "module", None)
    if mod is not None and hasattr(mod, "regex_budget"):
        rb = mod.regex_budget
        src = open(rb.__file__, encoding="utf-8").read()
        metric = "process_time" if "time.process_time()" in src else "thread_time"
        line = f"[probe] {item.name}: core={rb.__file__} metric={metric}"
        _binds.append(line)
        print("\n" + line, flush=True)


def pytest_runtest_teardown(item, nextitem):
    if _binds and item.name.startswith("test_fr3_s2"):
        print(f"[probe] teardown {item.name}", flush=True)
