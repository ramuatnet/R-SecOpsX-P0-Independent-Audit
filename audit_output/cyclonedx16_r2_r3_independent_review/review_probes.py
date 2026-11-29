"""Independent review probes for the R2/R3 remediation (read-only vs repo).

Usage: python -I review_probes.py <review_worktree_root>

Proves, inside the review copy only:
  P1  guard effectiveness: a real network attempt under _NetworkGuard is
      blocked AND counted (counter is not vacuous).
  P2  old-assertion gap: the pre-remediation assertion set passes on a
      sabotaged (unresolved-ref) loader output.
  P3  sabotage taxonomy: failing resolver -> Unresolvable error;
      silent-skip resolver -> valid True (evades positive assertions)
      -- and which committed tests catch each.
"""
import sys

root = sys.argv[1]
sys.path.insert(0, root)
from analysis.validation import sbom_conformance as sc


def valid_doc():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z",
                     "component": {"type": "application", "name": "t",
                                   "version": "1"}},
        "components": [{"type": "library", "name": "x", "version": "1"}],
    }


def guard_doc():
    doc = valid_doc()
    doc["components"][0]["licenses"] = [{"license": {"id": "Apache-2.0"}}]
    doc["signature"] = {"algorithm": "https://example.com/proprietary-algo",
                        "value": "c2ln"}
    return doc


print("== P1: guard effectiveness ==")
import requests
saved = (requests.get, requests.Session.request, requests.Session.send)


class G:
    def __enter__(self):
        self.attempts = []

        def blocked(name):
            def _fn(*a, **k):
                self.attempts.append(name)
                raise requests.ConnectionError("blocked")
            return _fn

        requests.get = blocked("get")
        requests.Session.request = blocked("sreq")
        requests.Session.send = blocked("ssend")
        return self

    def __exit__(self, *a):
        requests.get, requests.Session.request, requests.Session.send = saved
        return False


with G() as g:
    try:
        requests.get("https://raw.githubusercontent.com/x", timeout=1)
        print("  UNEXPECTED: request went through")
    except requests.ConnectionError as e:
        print("  blocked: ConnectionError raised ->", e)
print("  attempts recorded:", g.attempts)
print("  GUARD_EFFECTIVE =", bool(g.attempts))
requests.get, requests.Session.request, requests.Session.send = saved

real = sc._load_vendored_schema_16
real_check = sc._cyclonedx_schema_check

print("== P2: old-assertion gap under failing-resolver sabotage ==")
def empty_resources(base_dir=None):
    out = real(base_dir)
    out["resources"] = {}
    return out


sc._load_vendored_schema_16 = empty_resources
doc = valid_doc()
doc["signature"] = {"algorithm": "not-a-real-jsf-algorithm"}
e = sc._cyclonedx_schema_check(doc, target_versions=("1.6",))["1.6"]
print("  sabotage output:", e.get("valid"), e.get("errors"))
old_pass = ("valid" in e and e["valid"] is False and bool(e.get("errors")))
print("  OLD assertion set verdict on this output: PASS" if old_pass
      else "  OLD assertion set verdict: FAIL")
print("  -> gap confirmed" if old_pass else "  -> gap NOT reproduced")
sc._load_vendored_schema_16 = real

print("== P3: failing resolver vs silently-skipping resolver ==")
with G() as g:
    e = real_check(guard_doc(), target_versions=("1.6",))["1.6"]
print("  real loader, exercising doc:", e.get("valid"), e.get("errors"))
print("  restored guard attempts:", g.attempts)


def silent_skip_check(doc, target_versions=("1.5", "1.7")):
    """Simulated silently-skipping resolver: unresolved refs are accepted."""
    results = {}
    for ver in target_versions:
        if ver == "1.6":
            try:
                vendored = real()
                out = {"valid": True, "errors": []}
                import jsonschema
                from referencing import Registry, Resource
                from referencing.jsonschema import DRAFT7
                registry = Registry().with_resources([
                    (rid, Resource.from_contents(rs, default_specification=DRAFT7))
                    for rid, rs in vendored["resources"].items()])
                cls = jsonschema.validators.validator_for(vendored["schema"])
                cls(vendored["schema"], registry=registry).validate(doc)
                out = {"valid": True, "errors": []}
            except Exception:
                out = {"valid": True, "errors": []}  # silent skip
            results[ver] = out
            continue
        results[ver] = real_check(doc, target_versions=(ver,)).get(ver, {})
    return results


sc._cyclonedx_schema_check = silent_skip_check
with G() as g:
    e = sc._cyclonedx_schema_check(guard_doc(), target_versions=("1.6",))["1.6"]
print("  silent-skip resolver, exercising doc:", e.get("valid"), e.get("errors"))
doc2 = valid_doc()
doc2["signature"] = {"algorithm": "not-a-real-jsf-algorithm"}
e2 = sc._cyclonedx_schema_check(doc2, target_versions=("1.6",))["1.6"]
print("  silent-skip resolver, malformed doc:", e2.get("valid"), e2.get("errors"))
print("  -> tests that catch silent skip: any asserting valid is False on")
print("     retargeted/unresolvable refs (test_unresolved_external_ref_fails_")
print("     explicitly) or on malformed docs (test_external_refs_resolve_offline)")
sc._cyclonedx_schema_check = real_check
