"""Semantic invariance battery + offline $ref resolution probe (review).

Runs 4 documents + 3 ref-probes through _cyclonedx_schema_check(..., ("1.6",))
in the given target root:
  mode=pre  -> live network (the historical pre-fix fetch path)
  mode=post -> requests layer hard-blocked (offline)

Documents (reconstructed per implementation report §10; the original
battery files were not preserved):
  valid-basic / invalid-component-type / license+bad-signature / missing-bomFormat

Ref probes (independent discriminator for offline external-$ref resolution):
  probe_spdx_valid  -> licenses:[{"license":{"id":"Apache-2.0"}}]  expect valid=True
  probe_jsf_valid   -> signature {"algorithm":"HS256","value":".."}  expect valid=True
  probe_jsf_bad     -> signature {"algorithm":"not-a-real-jsf-algorithm","value":".."}
                       expect valid=False with an error naming the signature branch

Usage: python -I semantic_battery.py <target_root> <pre|post>
"""
import json
import os
import sys


def valid_doc():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {"type": "application", "name": "t", "version": "1"},
        },
        "components": [{"type": "library", "name": "x", "version": "1"}],
    }


def build_docs():
    docs = {}
    docs["valid-basic"] = valid_doc()
    d = valid_doc()
    d["components"][0]["type"] = "not-a-cyclonedx-component-type"
    docs["invalid-component-type"] = d
    d = valid_doc()
    d["components"][0]["licenses"] = [{"expression": "Apache-2.0"}]
    d["signature"] = {"algorithm": "not-a-real-jsf-algorithm"}
    docs["license+bad-signature"] = d
    d = valid_doc()
    del d["bomFormat"]
    docs["missing-bomFormat"] = d
    return docs


def build_probes():
    probes = {}
    d = valid_doc()
    d["components"][0]["licenses"] = [{"license": {"id": "Apache-2.0"}}]
    probes["probe_spdx_valid"] = d
    d = valid_doc()
    d["signature"] = {"algorithm": "HS256", "value": "c2lnbmF0dXJl"}
    probes["probe_jsf_valid"] = d
    d = valid_doc()
    d["signature"] = {"algorithm": "not-a-real-jsf-algorithm", "value": "x"}
    probes["probe_jsf_bad"] = d
    return probes


def run(sc, name, doc):
    e = sc._cyclonedx_schema_check(doc, target_versions=("1.6",)).get("1.6", {})
    return {
        "valid": e.get("valid"),
        "has_valid_key": "valid" in e,
        "errors": [str(x)[:300] for x in (e.get("errors") or [])[:2]],
    }


def main():
    root, mode = sys.argv[1], sys.argv[2]
    os.chdir(root)
    sys.path.insert(0, root)
    from analysis.validation import sbom_conformance as sc

    attempts = []
    saved = None
    if mode == "post":
        import requests
        saved = (requests.get, requests.Session.request, requests.Session.send)

        def blocked(name):
            def _fn(*a, **k):
                attempts.append(name)
                raise requests.ConnectionError("blocked by review battery")
            return _fn

        requests.get = blocked("requests.get")
        requests.Session.request = blocked("Session.request")
        requests.Session.send = blocked("Session.send")

    out = {"mode": mode, "root": root, "battery": {}, "probes": {}}
    try:
        for name, doc in build_docs().items():
            out["battery"][name] = run(sc, name, doc)
        for name, doc in build_probes().items():
            out["probes"][name] = run(sc, name, doc)
    finally:
        if saved:
            import requests
            requests.get, requests.Session.request, requests.Session.send = saved
    out["network_attempts"] = len(attempts)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
