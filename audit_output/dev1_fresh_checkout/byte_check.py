"""DEV-1 fresh-checkout byte validation (read-only).

Usage: python -I byte_check.py <fresh_worktree_root> <commit> <main_repo_root>
For each vendored schema file: compare the committed blob (git cat-file)
against the freshly checked-out file byte-for-byte, verify size, SHA-256
vs the expected pin, and vs the manifest.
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
        file_bytes = f.read()
    bhash = hashlib.sha256(blob).hexdigest()
    fhash = hashlib.sha256(file_bytes).hexdigest()
    cr = file_bytes.count(b"\r")
    ok = (blob == file_bytes and fhash == pin and bhash == pin
          and manifest["files"][name]["sha256"] == pin)
    allok = allok and ok
    print("%s: blob==file=%s size=%d CR=%d sha256=%s==pin:%s==manifest:%s OK=%s"
          % (name, blob == file_bytes, len(file_bytes), cr, fhash,
             fhash == pin, manifest["files"][name]["sha256"] == pin, ok))
print("FRESH_CHECKOUT_BYTE_VALIDATION:", "PASS" if allok else "FAIL")
