"""R2.6 W1 checker (validation-only instrument, lives outside production
source/test paths).

Compares the full-scan payload of the SYNTHETIC multi-ecosystem tree
against the INDEPENDENT hand-authored expected graph
(expected/expected_graph.json). Reports per-evidence-source
expected/actual/correct/wrong/missing/invented/ambiguous/unresolved and
runs the W1 scenario checks:

  - registry dispatch (all 11 formats -> correct engines)
  - single-walk discovery (all files discovered in one scan)
  - direct/transitive classification (SBOM records)
  - ambiguous/unresolved disclosure
  - parent-child identity + provenance preservation
  - deterministic edge fingerprints (run2 vs run3 payload)
  - duplicate package handling (multi-version records)
  - no cross-ecosystem contamination (identity collisions, join scope)

Usage:
  python -I w1_check.py <clean_report.json> [run3_clean_report.json]
"""

import json
import sys
from collections import Counter
from pathlib import Path

R26 = Path(__file__).resolve().parent
EXPECTED = json.loads((R26 / "expected" / "expected_graph.json")
                      .read_text(encoding="utf-8"))

ENGINE_BY_SOURCE = {
    "NPM_LOCKFILE_DEPENDENCIES": "npm",
    "YARN_ENTRY_DEPENDENCIES": "yarn",
    "PNPM_SNAPSHOT_DEPENDENCIES": "pnpm",
    "MAVEN_DEPENDENCY_TREE": "maven",
    "GRADLE_DEPENDENCIES": "gradle",
    "GO_MODULE_GRAPH": "go",
    "CARGO_LOCK_DEPENDENCIES": "cargo",
    "BUNDLER_LOCK_SPECS": "rubygems",
    "NUGET_LOCK_TARGETS": "nuget",
    "POETRY_PACKAGE_DEPENDENCIES": "poetry",
    "UV_REQUIRES_DIST": "uv",
}

# the expected-graph composite key for the two pypi formats
PYPI_MAP = {"POETRY_PACKAGE_DEPENDENCIES": "POETRY_PACKAGE_DEPENDENCIES",
            "UV_REQUIRES_DIST": "UV_REQUIRES_DIST"}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def expected_edges_for(src):
    """(source) -> list of expected edge dicts, from the composite PYPI
    bucket or the per-source bucket."""
    if src in PYPI_MAP:
        return EXPECTED["ecosystems"]["PYPI"].get(src, [])
    return EXPECTED["ecosystems"].get(src, {}).get("edges", [])


def edge_key(e):
    return (e.get("parent_name"), e.get("parent_version"),
            e.get("child_name"), e.get("child_version"))


def compare(edges, src):
    exp = expected_edges_for(src)
    act = [e for e in edges if e.get("evidence_source") == src]
    # index actual edges
    act_idx = {}
    for e in act:
        act_idx.setdefault((e.get("parent_name"), e.get("child_name")),
                           []).append(e)
    correct, wrong, missing, invented = [], [], [], []
    amb = [e for e in act if e.get("confidence") == "AMBIGUOUS"]
    unr = [e for e in act if e.get("confidence") == "UNRESOLVED"]
    for x in exp:
        parent = x["parent_name"]
        child = x["child_name"]
        if x.get("class") == "ROOT_DECLARED":
            # standing npm root-declared edges: parent_name is null in the
            # payload; match by child identity only
            cand = [e for e in act
                    if e.get("child_name") == child
                    and not e.get("parent_name")]
        elif x.get("class") == "CHILD_UNRESOLVED":
            cand = [e for e in act
                    if e.get("parent_name") == parent
                    and e.get("resolution_status") == x["resolution_status"]]
        else:
            cand = act_idx.get((parent, child), [])
        want_conf = x["confidence"]
        if not cand:
            missing.append(x)
            continue
        if want_conf == "NOT_VERIFIED":
            # correct answer: any non-VERIFIED state; VERIFIED is the
            # known F-1 discordance
            if all(e.get("confidence") == "VERIFIED" for e in cand):
                wrong.append({**x, "actual": cand[0].get("confidence"),
                              "discordance": "KNOWN_F_1_GRADLE_N_MARKER"})
            else:
                correct.append(x)
            continue
        match = None
        for e in cand:
            same_conf = e.get("confidence") == want_conf
            if x.get("child_version") is not None:
                same_ver = e.get("child_version") == x["child_version"]
            else:
                same_ver = e.get("child_version") in (None, "")
            parent_ver_ok = (x.get("parent_version") is None
                             or x.get("parent_name") == "__root__"
                             or e.get("parent_version") == x["parent_version"])
            if same_conf and same_ver and parent_ver_ok:
                match = e
                break
        if match:
            # candidates check for AMBIGUOUS expectations
            if want_conf == "AMBIGUOUS" and x.get("candidates"):
                amb_c = ((match.get("ambiguity") or {}).get("candidates")
                         or match.get("candidates") or [])
                if not set(x["candidates"]) <= set(str(c).split("@")[-1]
                                                   for c in amb_c):
                    wrong.append({**x, "actual_candidates": amb_c})
                    continue
            correct.append(x)
        else:
            wrong.append({**x, "actual": [e.get("confidence") + ":" +
                                          str(e.get("child_version"))
                                          for e in cand]})
    # invented: actual edges whose (parent, child) pair never expected
    exp_pairs = {(x["parent_name"], x["child_name"]) for x in exp}
    exp_children = {x["child_name"] for x in exp}
    unresolved_parents = {x["parent_name"] for x in exp
                          if x.get("class") == "CHILD_UNRESOLVED"}
    for (p, c), es in act_idx.items():
        if (p, c) in exp_pairs:
            continue
        if x_class_root := [x for x in exp
                            if x.get("class") == "ROOT_DECLARED"
                            and x["child_name"] == c]:
            continue  # root-declared edges carry null parents by design
        if p is None and c in exp_children:
            continue
        if p in unresolved_parents and c is None:
            continue  # CHILD_UNRESOLVED edges carry no child identity
        invented.append({"parent": p, "child": c,
                         "edges": [edge_key(e) + (e.get("confidence"),)
                                   for e in es]})
    return {"expected": len(exp), "actual": len(act),
            "correct": len(correct), "wrong": wrong, "missing": missing,
            "invented": invented, "AMBIGUOUS": len(amb),
            "UNRESOLVED": len(unr)}


def main():
    report = load(sys.argv[1])
    run3 = load(sys.argv[2]) if len(sys.argv) > 2 else None
    dg = report.get("dependency_graph") or {}
    edges = dg.get("edges") or []
    sbom = report.get("sbom") or []
    join = report.get("verified_edge_join") or {}

    print("== W1 comparison vs independent expected graph ==")
    srcs = sorted({e.get("evidence_source") for e in edges})
    results = {}
    t = {"expected": 0, "actual": 0, "correct": 0, "wrong": 0,
         "missing": 0, "invented": 0, "AMBIGUOUS": 0, "UNRESOLVED": 0}
    for src in srcs:
        r = compare(edges, src)
        results[src] = r
        for k in t:
            if k in ("wrong", "missing", "invented"):
                t[k] += len(r[k])
            else:
                t[k] += r[k]
        print(f"{src:32s} exp={r['expected']:2d} act={r['actual']:2d} "
              f"correct={r['correct']:2d} wrong={len(r['wrong'])} "
              f"missing={len(r['missing'])} invented={len(r['invented'])} "
              f"A={r['AMBIGUOUS']} U={r['UNRESOLVED']}")
        for w in r["wrong"]:
            print("   WRONG:", json.dumps(w))
        for m in r["missing"]:
            print("   MISSING:", json.dumps(m))
        for iv in r["invented"]:
            print("   INVENTED:", json.dumps(iv))
    print("TOTALS:", json.dumps(t))

    print("\n== registry dispatch / single walk ==")
    print("sources discovered:", len(srcs), "->", srcs)
    print("graph_status:", dg.get("graph_status"),
          "verified_edge_count:", dg.get("verified_edge_count"))

    print("\n== join tallies ==")
    print({k: join.get(k) for k in ("edges_seen", "matched", "parented",
                                    "ambiguous_parents", "root_declared_only",
                                    "unmatched", "skipped_non_npm",
                                    "skipped_incomplete_identity")})
    print("by_ecosystem:", json.dumps(join.get("by_ecosystem")))

    print("\n== direct/transitive (SBOM) ==")
    dtt = Counter()
    for r in sbom:
        dtt[(r.get("ecosystem"), r.get("dependency_type"))] += 1
    print(dict(dtt))
    # npm direct expectations: manifest introduction is required for Direct;
    # the synthetic tree intentionally carries NO package.json, so npm
    # root-declared deps classify Transitive (standing npm behavior).
    npm_expected_direct = {tuple(x.split("@", 1)) for x in
                           EXPECTED["ecosystems"]["NPM_LOCKFILE_DEPENDENCIES"]
                           .get("expected_direct", [])}
    npm_direct = {(r["name"], r["version"]) for r in sbom
                  if r.get("ecosystem") == "npm"
                  and r.get("dependency_type") == "Direct"}
    print("npm Direct records (expected [] without package.json):",
          sorted(npm_direct))
    print("npm root-declared multi-version duplicates preserved:",
          sorted((r["name"], r["version"]) for r in sbom
                 if r["name"] == "lodash"))

    print("\n== cross-ecosystem contamination ==")
    # identity collisions that MUST remain distinct SBOM records
    collisions = [("lodash", "4.17.21", "npm", "com.example:lodash"),
                  ("shared", "3.3.3", "org.example:shared", None)]
    by_name = {}
    for r in sbom:
        by_name.setdefault(r.get("name"), []).append(
            (r.get("ecosystem"), r.get("version")))
    for name in ("lodash", "shared", "gamma", "pgamma"):
        print(f"  {name}:", by_name.get(name))
    # join identity is ecosystem-scoped: no SBOM record may carry a parent
    # purl of a different ecosystem
    bad_parent = []
    for r in sbom:
        eco = (r.get("ecosystem") or "").casefold()
        for ib in (r.get("introduced_by") or []):
            if isinstance(ib, dict):
                p = str(ib.get("purl") or ib.get("parent_purl") or "")
                if p.startswith("pkg:") and not p.startswith("pkg:" + eco.split("/")[0][:4]) \
                        and not _same_family(eco, p):
                    bad_parent.append((r.get("name"), eco, p))
    print("  cross-ecosystem parent purls:", bad_parent or "NONE")

    print("\n== provenance preservation ==")
    prov = []
    for e in edges:
        q = e.get("qualifiers") or {}
        sk = q.get("source_kind") or q.get("child_source_kind")
        if sk:
            prov.append((e.get("evidence_source"), e.get("parent_name"),
                         e.get("child_name"), sk,
                         q.get("child_source_kind") or ""))
    print("  edges carrying source_kind provenance:", len(prov))
    for p in prov[:12]:
        print("   ", p)

    print("\n== determinism (run2 vs run3) ==")
    if run3:
        e2 = sorted(json.dumps(x, sort_keys=True)
                    for x in (report.get("dependency_graph") or {}).get("edges") or [])
        e3 = sorted(json.dumps(x, sort_keys=True)
                    for x in (run3.get("dependency_graph") or {}).get("edges") or [])
        print("  edge set identical:", e2 == e3, len(e2), len(e3))
        f2 = sorted(str(x.get("fingerprint")) for x in
                    (report.get("dependency_graph") or {}).get("edges") or [])
        f3 = sorted(str(x.get("fingerprint")) for x in
                    (run3.get("dependency_graph") or {}).get("edges") or [])
        print("  fingerprint multiset identical:", f2 == f3)
        print("  unique fingerprints:", len(set(f2)), "of", len(f2))

    print("\n== candidate / ambiguity separation ==")
    hq = report.get("heuristic_dependency_candidates")
    print("  heuristic_dependency_candidates:", len(hq) if isinstance(hq, list) else hq)

    # F-1 (Gradle (n) -> VERIFIED) is a REGISTERED latent finding since R2.2;
    # R2.6 is validation-only so it is recorded as a disclosed discordance,
    # not a new failure.
    real_wrong = [w for r in results.values() for w in r["wrong"]
                  if w.get("discordance") != "KNOWN_F_1_GRADLE_N_MARKER"]
    verdict = ("PASS" if (not real_wrong and t["missing"] == 0
                          and t["invented"] == 0)
               else "REVIEW")
    print("\nW1 COMPARISON VERDICT:", verdict,
          "(discordances: known F-1 gradle (n) -> VERIFIED, disclosed)")
    print("UNEXPECTED wrong/missing/invented:", len(real_wrong))


def _same_family(eco, purl):
    fam = {"npm": ("pkg:npm",), "pypi": ("pkg:pypi",),
           "maven": ("pkg:maven",), "golang": ("pkg:golang",),
           "nuget": ("pkg:nuget",), "rubygems": ("pkg:gem", "pkg:rubygems"),
           "crates.io": ("pkg:cargo", "pkg:crates")}
    allowed = fam.get(eco, ())
    return any(purl.startswith(a) for a in allowed)


if __name__ == "__main__":
    main()
