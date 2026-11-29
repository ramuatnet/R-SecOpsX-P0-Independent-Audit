"""R2.2 final review (read-only): fresh NodeGoat scan vs Task 6 baseline artifact.

Verifies the R2.2e disclosed behavior change end-to-end:
- npm unscoped bom-refs/purls byte-identical;
- npm scoped refs differ ONLY by raw '@' -> '%40';
- dependencies[] structure identical after scoped normalization;
- join summary counts identical.
"""
import json
import re
from pathlib import Path

ROOT = Path.cwd()
FRESH = ROOT / "data/outputs/r22_review_nodegoat"
BASE = ROOT / "data/outputs/task6_nodegoat"


def load(d):
    rep = json.loads((d / "clean_report.json").read_text(encoding="utf-8"))
    cdx = json.loads((d / "Security_CycloneDX.json").read_text(encoding="utf-8"))
    return rep, cdx


def refs(cdx):
    return sorted(c.get("bom-ref", "") for c in cdx.get("components", []))


def scoped_ref(ref):
    return re.sub(r"^pkg:npm/@", "pkg:npm/%40", ref)


fresh_rep, fresh_cdx = load(FRESH)
base_rep, base_cdx = load(BASE)

fr, br = refs(fresh_cdx), refs(base_cdx)
print(f"components: fresh={len(fresh_cdx.get('components', []))} "
      f"base={len(base_cdx.get('components', []))}")

changed = [x for x in fr if x not in set(br)]
changed_base = [x for x in br if x not in set(fr)]
print(f"bom-refs changed fresh-side: {len(changed)}  base-side: {len(changed_base)}")
for c in changed[:20]:
    norm = scoped_ref(c)
    hit = norm in set(br)
    print(f"  fresh-only: {c[:70]}  (@->%40-normalized matches baseline: {hit})")
non_scoped = [c for c in changed if not c.startswith("pkg:npm/@")]
print(f"fresh-side changes NOT of the scoped '@->%40' class: {len(non_scoped)}")
for c in non_scoped[:10]:
    print("   ", c[:90])

# purls
def purls(cdx):
    return sorted((c.get("name"), c.get("purl", ""))
                  for c in cdx.get("components", []))
fp, bp = purls(fresh_cdx), purls(base_cdx)
purl_changed = [(n, p) for (n, p) in fp if p not in {q for _, q in bp}]
print(f"component purls changed fresh-side: {len(purl_changed)}")
for n, p in purl_changed[:8]:
    print(f"   {n}: {p[:80]}")


def deps_struct(cdx):
    out = []
    for dep in cdx.get("dependencies", []):
        out.append((scoped_ref(dep.get("ref", "")),
                    tuple(sorted(scoped_ref(x) for x in dep.get("dependsOn", [])))))
    out.sort()
    return out


same_struct = deps_struct(fresh_cdx) == deps_struct(base_cdx)
print(f"dependencies[] structure identical after '@->%40' normalization: {same_struct}")
if not same_struct:
    a, b = deps_struct(fresh_cdx), deps_struct(base_cdx)
    print(f"  fresh entries: {len(a)} base entries: {len(b)}")
    only_a = [x for x in a if x not in set(b)]
    print(f"  fresh-only: {len(only_a)}", only_a[:3])

jb = base_rep.get("verified_edge_join") or {}
jf = fresh_rep.get("verified_edge_join") or {}
print("join summary base:", {k: jb.get(k) for k in ("matched", "parented", "ambiguous", "direct")})
print("join summary fresh:", {k: jf.get(k) for k in ("matched", "parented", "ambiguous", "direct")})
keys_b = {k: jb.get(k) for k in sorted(jb) if isinstance(jb.get(k), (int, float, str))}
keys_f = {k: jf.get(k) for k in sorted(jf) if isinstance(jf.get(k), (int, float, str))}
diff_keys = {k for k in set(keys_b) | set(keys_f) if keys_b.get(k) != keys_f.get(k)}
print(f"join summary scalar keys differing: {sorted(diff_keys)[:10]}")
for k in sorted(diff_keys)[:10]:
    print(f"   {k}: base={keys_b.get(k)!r} fresh={keys_f.get(k)!r}")
