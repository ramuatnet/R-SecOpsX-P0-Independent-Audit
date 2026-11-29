"""Independent $ref traversal + identity check for the vendored CycloneDX 1.6 schema set.

Usage: python -I ref_scan.py <schemas_dir> <manifest_path>
Reads only; prints findings. Run with -I; schemas are untrusted downloaded data,
so this script lives in a separate directory and takes paths as arguments.
"""
import hashlib
import json
import os
import sys


def walk(node, path, refs):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                refs.append((path, v))
            else:
                walk(v, path + "/" + str(k), refs)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, path + "[%d]" % i, refs)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    d = sys.argv[1]
    manifest_path = sys.argv[2]
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    print("== MANIFEST ==")
    print("schema_version:", manifest.get("schema_version"))
    print("canonical_id:", manifest.get("canonical_id"))
    print("dialect:", manifest.get("json_schema_dialect"))
    print("license:", manifest.get("license"))

    files = ["schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]
    all_ext = []
    for fn in files:
        p = os.path.join(d, fn)
        print("\n== %s ==" % fn)
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        print("$id:", data.get("$id"))
        print("$schema:", data.get("$schema"))
        print("title:", data.get("title"))
        # manifest cross-check
        m = manifest.get("files", {}).get(fn, {})
        print("manifest sha256 match:", m.get("sha256") == sha256(p))
        print("manifest bytes match:", m.get("bytes") == os.path.getsize(p))
        print("manifest id match:", m.get("id") == data.get("$id"))
        refs = []
        walk(data, "#", refs)
        ext = [(pth, r) for pth, r in refs if not r.startswith("#")]
        print("total $refs: %d ; external: %d" % (len(refs), len(ext)))
        for pth, r in ext:
            print("  EXT REF at %s -> %s" % (pth, r))
        all_ext.append((fn, ext))
        # any $ref that is an absolute URL?
        urlrefs = [(pth, r) for pth, r in refs if r.startswith("http")]
        print("  URL-form $refs (should be 0): %d" % len(urlrefs))
        for pth, r in urlrefs:
            print("   !!", r)

    print("\n== EXTERNAL REF RESOLUTION ==")
    seen = set()
    for fn, ext in all_ext:
        for pth, r in ext:
            if r in seen:
                continue
            seen.add(r)
            target = r.split("#")[0]
            frag = r.split("#", 1)[1] if "#" in r else None
            tp = os.path.join(d, target) if target else os.path.join(d, fn)
            ok = os.path.isfile(tp)
            print("ref %r -> file %r exists=%s" % (r, target, ok))
            if ok and frag:
                with open(tp, "r", encoding="utf-8") as f:
                    tdata = json.load(f)
                node = tdata
                for part in frag.strip("/").split("/"):
                    if isinstance(node, dict) and part in node:
                        node = node[part]
                    else:
                        node = None
                        break
                print("   fragment %r resolves: %s" % (frag, node is not None))
            if ok:
                # transitive externals of the target
                with open(tp, "r", encoding="utf-8") as f:
                    tdata = json.load(f)
                trefs = []
                walk(tdata, "#", trefs)
                text = [(a, b) for a, b in trefs if not b.startswith("#")]
                print("   transitive external refs in %s: %d" % (target, len(text)))
                for a, b in text:
                    print("    !! TRANSITIVE", b)


if __name__ == "__main__":
    main()
