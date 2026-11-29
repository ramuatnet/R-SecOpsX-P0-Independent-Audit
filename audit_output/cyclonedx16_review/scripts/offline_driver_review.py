"""Independent network-disabled harness (review reconstruction).

Replicates the preserved audit_output/cyclonedx16/logs/offline_driver.py
contract with an explicit target-root argument: block the requests layer,
run the new offline-schema tests + both previously network-dependent tests
+ both full CBOM suites, count every attempted call.

Usage: python -I offline_driver_review.py <target_root>
"""
import os
import sys


def main() -> int:
    root = sys.argv[1]
    os.chdir(root)
    sys.path.insert(0, root)
    import requests

    attempts = []
    saved = (requests.get, requests.Session.request, requests.Session.send)

    def blocked(name):
        def _fn(*a, **k):
            attempts.append(name)
            raise requests.ConnectionError("network disabled by review harness")
        return _fn

    requests.get = blocked("requests.get")
    requests.Session.request = blocked("Session.request")
    requests.Session.send = blocked("Session.send")
    try:
        import pytest
        rc = pytest.main(["-p", "no:cacheprovider", "-q", "-rfs",
                          "tests/test_cyclonedx16_offline_schema.py",
                          "tests/test_phase4_cbom_conformance.py",
                          "tests/test_phase4_cbom_purpose.py"])
    finally:
        requests.get, requests.Session.request, requests.Session.send = saved
    print("NETWORK_ATTEMPTS_DURING_RUN: %d" % len(attempts))
    print("ATTEMPT_DETAIL: %r" % (attempts,))
    return 0 if (rc == 0 and not attempts) else 1


if __name__ == "__main__":
    sys.exit(main())
