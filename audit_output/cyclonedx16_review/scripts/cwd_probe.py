"""CWD-independence probe: load + validate from a foreign working directory."""
import os
import sys

root = sys.argv[1]
sys.path.insert(0, root)
os.chdir("C:/Users/janan")
from analysis.validation import sbom_conformance as sc

r = sc._load_vendored_schema_16()
print("loaded from CWD", os.getcwd(), "->", r["schema"]["$id"])

import requests
saved = (requests.get, requests.Session.request, requests.Session.send)

def b(*a, **k):
    raise requests.ConnectionError("blocked by cwd probe")

requests.get = b
requests.Session.request = b
requests.Session.send = b
try:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": "2026-01-01T00:00:00Z",
                        "component": {"type": "application", "name": "t",
                                      "version": "1"}},
           "components": [{"type": "library", "name": "x", "version": "1"}]}
    e = sc._cyclonedx_schema_check(doc, target_versions=("1.6",))["1.6"]
    print("offline check from foreign CWD:", e["valid"])
finally:
    requests.get, requests.Session.request, requests.Session.send = saved
