"""Independent live provenance probe: fetch official CycloneDX schema URLs in memory,
compare SHA-256 against the expected pinned values. No bytes are written to disk.

Usage: python -I provenance_probe.py
"""
import hashlib
import sys
import urllib.request

EXPECTED = {
    "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json":
        "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/spdx.schema.json":
        "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/jsf-0.82.schema.json":
        "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
LICENSE_URL = "https://raw.githubusercontent.com/CycloneDX/specification/master/LICENSE"

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "R-SecOpsX-review-probe"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read()

ok_all = True
for url, expected in EXPECTED.items():
    try:
        body = get(url)
        got = hashlib.sha256(body).hexdigest()
        match = got == expected
        ok_all = ok_all and match
        print("FETCHED %s bytes=%d sha256=%s MATCH=%s" % (url, len(body), got, match))
    except Exception as e:
        ok_all = False
        print("FETCH_FAILED %s : %r" % (url, e))

try:
    lic = get(LICENSE_URL)
    head = lic[:120].decode("utf-8", "replace").replace("\n", " | ")
    print("LICENSE bytes=%d head=%r" % (len(lic), head))
    print("LICENSE mentions Apache 2.0:", b"Apache License" in lic and b"Version 2.0" in lic)
except Exception as e:
    ok_all = False
    print("LICENSE_FETCH_FAILED : %r" % (e,))

print("PROVENANCE_PROBE_ALL_MATCH=%s" % ok_all)
sys.exit(0)
