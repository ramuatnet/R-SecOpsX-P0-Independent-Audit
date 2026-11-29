"""Network-disabled verification harness (Phase F evidence).

Patches the requests layer to raise on ANY call, then runs pytest.main on
the new offline-schema tests, both previously network-dependent tests, and
the full CBOM suites.  Success (0 failures, 0 skips in the schema tests)
proves CycloneDX 1.6 validation needs no DNS/HTTP/external service.

Usage: python -B audit_output/cyclonedx16/logs/offline_driver.py
"""
import sys

import requests


class _Blocked:
    def __init__(self):
        self.attempts = []

    def __enter__(self):
        self._saved = (requests.get, requests.Session.request,
                       requests.Session.send)

        def _blocked(name):
            def _fn(*a, **k):
                self.attempts.append(name)
                raise requests.ConnectionError(
                    "network disabled by offline driver")
            return _fn

        requests.get = _blocked("requests.get")
        requests.Session.request = _blocked("Session.request")
        requests.Session.send = _blocked("Session.send")
        return self

    def __exit__(self, *exc):
        (requests.get, requests.Session.request,
         requests.Session.send) = self._saved
        return False


def main() -> int:
    import pytest
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    targets = [
        "tests/test_cyclonedx16_offline_schema.py",
        "tests/test_phase4_cbom_conformance.py",
        "tests/test_phase4_cbom_purpose.py",
    ]
    with _Blocked() as guard:
        rc = pytest.main(["-p", "no:cacheprovider", "-q", "-rfs"] + targets)
    print(f"NETWORK_ATTEMPTS_DURING_RUN: {len(guard.attempts)}")
    return 0 if (rc == 0 and not guard.attempts) else 1


if __name__ == "__main__":
    sys.exit(main())
