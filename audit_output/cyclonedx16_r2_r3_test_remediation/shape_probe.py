"""R2/R3 test-design probe: capture exact verdicts and error strings.

Usage: python -I shape_probe.py <worktree_root>
Read-only; prints observed behaviors used to design discriminating assertions.
"""
import json
import os
import shutil
import sys
import tempfile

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


def run(doc):
    e = sc._cyclonedx_schema_check(doc, target_versions=("1.6",))["1.6"]
    return e.get("valid"), [str(x)[:160] for x in (e.get("errors") or [])[:2]]


print("== positive spdx (license id) ==")
d = valid_doc()
d["components"][0]["licenses"] = [{"license": {"id": "Apache-2.0"}}]
print(run(d))

print("== negative spdx (bogus id) ==")
d = valid_doc()
d["components"][0]["licenses"] = [{"license": {"id": "NOT-A-REAL-SPDX-ID"}}]
print(run(d))

print("== positive jsf (URI algorithm) ==")
d = valid_doc()
d["signature"] = {"algorithm": "https://example.com/proprietary-algo",
                  "value": "c2ln"}
print(run(d))

print("== negative jsf (missing value) ==")
d = valid_doc()
d["signature"] = {"algorithm": "not-a-real-jsf-algorithm"}
print(run(d))

print("== negative jsf (HS256 quirk) ==")
d = valid_doc()
d["signature"] = {"algorithm": "HS256", "value": "c2ln"}
print(run(d))

print("== sabotage: empty resources (simulated unresolved refs) ==")
real = sc._load_vendored_schema_16

def empty_resources(base_dir=None):
    out = real(base_dir)
    out["resources"] = {}
    return out

sc._load_vendored_schema_16 = empty_resources
d = valid_doc()
d["components"][0]["licenses"] = [{"license": {"id": "Apache-2.0"}}]
d["signature"] = {"algorithm": "https://example.com/proprietary-algo",
                  "value": "c2ln"}
print("exercising doc under sabotage:", run(d))
d2 = valid_doc()
d2["signature"] = {"algorithm": "not-a-real-jsf-algorithm"}
print("old-R2 doc under sabotage:", run(d2))
sc._load_vendored_schema_16 = real

print("== wrong \$id (schema tampered, manifest hash updated) ==")
tmp = tempfile.mkdtemp(prefix="shape_")
try:
    base = os.path.join(tmp, "1.6")
    shutil.copytree(os.path.join(root, "schemas", "cyclonedx", "1.6"), base)
    spath = os.path.join(base, "schema.json")
    raw = open(spath, "rb").read()
    tampered = raw.replace(b"http://cyclonedx.org/schema/bom-1.6.schema.json",
                           b"http://evil.example/schema/bom-1.6.json     ",
                           1)
    open(spath, "wb").write(tampered)
    import hashlib
    mpath = os.path.join(base, "MANIFEST.json")
    m = json.load(open(mpath, encoding="utf-8"))
    m["files"]["schema.json"]["sha256"] = hashlib.sha256(tampered).hexdigest()
    open(mpath, "w", encoding="utf-8").write(json.dumps(m))
    try:
        sc._load_vendored_schema_16(base_dir=base)
        print("NO EXCEPTION (unexpected)")
    except RuntimeError as e:
        print("RuntimeError ->", e)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
