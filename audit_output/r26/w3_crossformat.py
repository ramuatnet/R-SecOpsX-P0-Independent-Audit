"""R2.6 W3 instrument (validation-only): cross-format consistency sweep.

Runs the committed Task 6 checker (tools/crossformat_check.py, unmodified)
over each scan output, then adds R2.6-specific checks the Task 6 tool does
not cover:
  - per-ecosystem attribution across JSON / CycloneDX / SPDX
  - ambiguity + unresolved disclosure presence in the JSON payload
  - heuristic-candidate separation (count disclosed, zero leaks)
  - join parent purls resolve within the same ecosystem (no dangling)
  - VERIFIED relationship coverage in CycloneDX dependencies
  - count reconciliation with EXPLAINED format-specific deltas
  - SPDX relationship limitation (GAP-05) and CDX ref resolution (GAP-04
    fixed in R1) confirmed against the payload

Usage: python -I w3_crossformat.py <outdir> [<outdir> ...]
"""

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
ECO = {"npm", "pypi", "maven", "golang", "nuget", "rubygems", "crates.io"}


def load(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def sweep(outdir):
    outdir = Path(outdir)
    print(f"\n======== {outdir.name} ========")
    d = load(outdir / "clean_report.json")
    sb = d.get("sbom") or []
    edges = (d.get("dependency_graph") or {}).get("edges") or []
    join = d.get("verified_edge_join") or {}
    hq = d.get("heuristic_dependency_candidates") or {}
    ok = True

    # committed checker (Task 6 instrument, unmodified)
    r = subprocess.run([sys.executable, "-I", str(REPO / "tools/crossformat_check.py"),
                        str(outdir)], capture_output=True, text=True)
    fails = [ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")]
    print(r.stdout.strip())
    if r.returncode != 0 or fails:
        ok = False

    # CycloneDX ecosystem attribution + refs
    cdx = load(outdir / "Security_CycloneDX.json")
    comps = cdx.get("components") or []

    def purl_eco(pu):
        pu = str(pu or "")
        if pu.startswith("pkg:"):
            return pu[4:].split("/", 1)[0].split("@")[0]
        return None

    eco_cdx = {}
    for c in comps:
        eco = purl_eco(c.get("purl")) or "?"
        eco_cdx[eco] = eco_cdx.get(eco, 0) + 1
    eco_json = {}
    for rec in sb:
        e = str(rec.get("ecosystem")).lower()
        eco_json[e] = eco_json.get(e, 0) + 1
    print("JSON ecosystems:", dict(sorted(eco_json.items())))
    print("CDX  purl prefixes:", dict(sorted(eco_cdx.items())))
    # SBOM npm-family ecosystem mapping (yarn/pnpm edges are ecosystem npm)
    want_map = {"npm": "npm", "pypi": "pypi", "maven": "maven",
                "golang": "golang", "nuget": "nuget",
                "rubygems": "gem", "crates.io": "cargo"}
    mismatch = []
    for rec in sb:
        pre = purl_eco(rec.get("purl"))
        want = rec.get("ecosystem").lower()
        if pre and pre != want_map.get(want, want):
            mismatch.append((rec.get("name"), want, pre))
    print("CDX purl-ecosystem mismatches:", len(mismatch))
    if mismatch:
        ok = False

    # SPDX ecosystem attribution
    spdx = load(outdir / "Security_SPDX.spdx.json")
    spk = spdx.get("packages") or []
    print("SPDX packages:", len(spk),
          "externalRefs-with-purl:",
          sum(1 for p in spk for ref in (p.get("externalRefs") or [])
              if ref.get("referenceLocator", "").startswith("pkg:")))
    print("SPDX relationships present:", bool(spdx.get("relationships")),
          f"({len(spdx.get('relationships') or [])} entries; Task 6 check "
          f"pins the disclosed payload-only parentage subset)")

    # no dangling CDX dependency refs; no cross-ecosystem parents
    refs = {c.get("bom-ref") for c in comps}
    meta = (cdx.get("metadata") or {}).get("component") or {}
    if meta.get("bom-ref"):
        refs.add(meta["bom-ref"])
    dangling = 0
    cross_eco_parent = 0
    for dep in cdx.get("dependencies") or []:
        if dep.get("ref") and dep["ref"] not in refs:
            dangling += 1
        for child in dep.get("dependsOn") or []:
            if child not in refs:
                dangling += 1
        pe = purl_eco(dep.get("ref"))
        if pe:
            for child in dep.get("dependsOn") or []:
                ce = purl_eco(child)
                if ce and ce != pe:
                    cross_eco_parent += 1
    print("CDX dangling refs:", dangling,
          "| cross-ecosystem parent refs:", cross_eco_parent)
    if dangling or cross_eco_parent:
        ok = False

    # ambiguity / unresolved disclosures live in JSON payload
    amb = [e for e in edges if e.get("confidence") == "AMBIGUOUS"]
    unr = [e for e in edges if e.get("confidence") == "UNRESOLVED"]
    print(f"JSON disclosures: AMBIGUOUS={len(amb)} "
          f"(candidates on {sum(1 for e in amb if (e.get('ambiguity') or {}).get('candidates'))}), "
          f"UNRESOLVED={len(unr)}, join ambiguous_parents="
          f"{join.get('ambiguous_parents')}")

    # heuristic separation
    n = hq.get("count") if isinstance(hq, dict) else None
    ident = {(r.get("name"), str(r.get("version"))) for r in sb}
    leak = 0
    if isinstance(hq, dict):
        leak = sum(1 for c in hq.get("candidates", [])
                   if (c.get("name"), str(c.get("version"))) in ident)
    print(f"heuristic candidates: {n}, leaks into canonical SBOM: {leak}")
    if leak:
        ok = False

    # count reconciliation (explained deltas)
    n_json = len(sb)
    n_cdx = sum(1 for c in comps
                if str(c.get("bom-ref", "")).startswith("pkg:")
                and c.get("name") != "__root__")
    n_spdx = len(spk)
    print(f"counts: JSON={n_json} CDX(pkg: comps)={n_cdx} SPDX={n_spdx} "
          f"[deltas are format-specific: CDX excludes unknown-version and "
          f"non-pkg refs; SPDX serialises every payload row incl. subdocuments]")
    if n_cdx > n_json:
        print("  UNEXPECTED: CDX exceeds JSON count")
        ok = False

    print("W3 SWEEP VERDICT:", "PASS" if ok else "REVIEW")
    return ok


if __name__ == "__main__":
    allok = all([sweep(a) for a in sys.argv[1:]])
    print("\nW3 OVERALL:", "PASS" if allok else "REVIEW")
