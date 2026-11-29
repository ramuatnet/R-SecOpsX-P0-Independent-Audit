"""Probe the loader's explicit-failure paths: wrong $id and wrong manifest version.

Usage: python -I identity_failure_probe.py <schemas_dir>
Copies the schema set to a temp dir (untrusted bytes never executed),
mutates MANIFEST.json only, and calls _load_vendored_schema_16(base_dir=...).
"""
import json
import os
import shutil
import sys
import tempfile

root = sys.argv[1]
sys.path.insert(0, root)
from analysis.validation import sbom_conformance as sc

src = os.path.join(root, "schemas", "cyclonedx", "1.6")

def case(name, mutate):
    d = tempfile.mkdtemp(prefix="idprobe_")
    try:
        base = os.path.join(d, "1.6")
        shutil.copytree(src, base)
        mpath = os.path.join(base, "MANIFEST.json")
        m = json.loads(open(mpath, encoding="utf-8").read())
        mutate(m)
        open(mpath, "w", encoding="utf-8").write(json.dumps(m))
        try:
            sc._load_vendored_schema_16(base_dir=base)
            print("%s: NO ERROR RAISED (unexpected)" % name)
        except RuntimeError as e:
            print("%s: RuntimeError -> %s" % (name, e))
    finally:
        shutil.rmtree(d, ignore_errors=True)

case("wrong-canonical-id", lambda m: m.update(canonical_id="http://evil.example/schema.json"))
case("wrong-manifest-version", lambda m: m.update(schema_version="1.5"))
case("manifest-hash-lie", lambda m: m["files"]["schema.json"].update(sha256="0" * 64))
