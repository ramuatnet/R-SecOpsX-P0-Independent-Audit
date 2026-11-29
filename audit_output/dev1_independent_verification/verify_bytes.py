"""Independent DEV-1 fresh-checkout byte verification (read-only).

Usage: python -I verify_bytes.py <fresh_worktree_root> <commit> <main_repo_root>
For each vendored schema file independently computes: git blob SHA-256,
fresh-checkout file SHA-256, byte-for-byte equality, size equality, CR and
CRLF counts, and manifest agreement. Does not reuse any prior checkout
outputs.
"""
import hashlib
import json
import os
import subprocess
import sys

root, commit, repo = sys.argv[1], sys.argv[2], sys.argv[3]
expected = {
    "schema.json":
        "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "spdx.schema.json":
        "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "jsf-0.82.schema.json":
        "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
sdir = os.path.join(root, "schemas", "cyclonedx", "1.6")
manifest = json.load(open(os.path.join(sdir, "MANIFEST.json"), encoding="utf-8"))
allok = True
for name, pin in expected.items():
    blob = subprocess.run(
        ["git", "cat-file", "blob", "%s:schemas/cyclonedx/1.6/%s" % (commit, name)],
        capture_output=True, cwd=repo).stdout
    with open(os.path.join(sdir, name), "rb") as f:
        data = f.read()
    bhash, fhash = hashlib.sha256(blob).hexdigest(), hashlib.sha256(data).hexdigest()
    crlf = data.count(b"\r\n")
    cr = data.count(b"\r")
    size_ok = len(blob) == len(data)
    ok = (blob == data and size_ok and fhash == pin and bhash == pin
          and manifest["files"][name]["sha256"] == pin)
    allok = allok and ok
    print("%s:" % name)
    print("  blob_sha256   = %s" % bhash)
    print("  file_sha256   = %s" % fhash)
    print("  expected_pin  = %s" % pin)
    print("  blob==file    = %s ; sizes %d/%d equal=%s" %
          (blob == data, len(blob), len(data), size_ok))
    print("  CR=%d CRLF=%d" % (cr, crlf))
    print("  manifest_agrees=%s  OK=%s" %
          (manifest["files"][name]["sha256"] == pin, ok))
print("INDEPENDENT_FRESH_CHECKOUT_BYTE_VERIFICATION:", "PASS" if allok else "FAIL")
