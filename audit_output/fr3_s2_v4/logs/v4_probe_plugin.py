# Read-only pytest plugin for S2 v4 batteries: records the bound
# regex_budget module path, its clock source (bytecode names of
# timed_finditer), and the test-module's scanner.sast binding on every
# test setup, so each run's implementation identity is on record.
import dis
import io


def pytest_runtest_setup(item):
    mod = getattr(item, "module", None)
    if mod is None or not hasattr(mod, "regex_budget"):
        return
    rb = mod.regex_budget
    buf = io.StringIO()
    dis.dis(rb.timed_finditer, file=buf)
    d = buf.getvalue()
    clock = ("process_time" if "process_time" in d
             else ("thread_time" if "thread_time" in d else "UNKNOWN"))
    sast_file = getattr(getattr(mod, "sast", None), "__file__", "NOT_BOUND")
    print(f"\n[bind] test={item.name} core={rb.__file__} clock={clock} "
          f"sast={sast_file}", flush=True)
