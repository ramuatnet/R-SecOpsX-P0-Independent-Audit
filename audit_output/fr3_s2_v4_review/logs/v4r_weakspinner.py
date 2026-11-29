# Read-only negative-control instrument (S2 v4 review §3): sabotages the
# spinner via plugin hooks only -- starts it and immediately stops it, so
# the real test runs with effectively zero spinner execution.  Expected:
# the real test FAILS on the in-window floor assertion ("contamination
# source too weak"), proving the corrected test cannot pass when spinner
# execution is insufficient.  No test modification.


def _is_s2(item):
    return "s2_one_spinner" in getattr(item, "name", "")


def pytest_runtest_setup(item):
    if not _is_s2(item):
        return
    cls = item.module._SpinnerCpu
    orig_enter = cls.__enter__

    def weak_enter(self):
        orig_enter(self)          # start the thread
        self._stop.set()          # ...and stop it before any scan work
        self._thread.join(timeout=5)
        return self

    cls.__enter__ = weak_enter
    print("\n[v4r-weak] spinner sabotaged: start->immediate stop", flush=True)
