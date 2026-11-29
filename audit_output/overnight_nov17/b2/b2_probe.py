"""B-2 latent-metadata probe (read-only w.r.t. repo; fixtures in this evidence dir).

Demonstrates the empty-string parent_requested_version qualifier for the
2-part platform+(n)-parent shape, and checks the neighboring shapes for
contrast (assessment B1_B7 section B-2 / F-RG2-R2).
"""
import json
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))

from analysis.lock_graph.gradle import extract  # noqa: E402

HERE = Path(__file__).resolve().parent

FIXTURES = {
    # candidate shapes: name -> (description, tree text)
    "platform_n_parent_with_child": (
        "2-part platform parent selected to (n), child beneath",
        """\
root project 'p'
+--- com.example:platform -> (n)
|    \\--- com.example:child:2.0
\\--- com.example:leaf:3.0
""",
    ),
    "platform_selected_parent_with_child": (
        "2-part platform parent selected to a real version, child beneath",
        """\
root project 'p'
+--- com.example:platform -> 1.0
|    \\--- com.example:child:2.0
\\--- com.example:leaf:3.0
""",
    ),
    "ordinary_conflict_parent_with_child": (
        "3-part ordinary conflict parent (left version present), child beneath",
        """\
root project 'p'
+--- com.example:parent:1.0 -> 2.0
|    \\--- com.example:child:2.0
\\--- com.example:leaf:3.0
""",
    ),
}

out = {}
for name, (desc, tree) in FIXTURES.items():
    fx = HERE / f"fixture_{name}.txt"
    fx.write_text(tree, encoding="utf-8")
    result = extract(str(fx))
    edges = result.get("edges") or []
    hits = []
    for e in edges:
        q = e.get("qualifiers") or {}
        if "parent_requested_version" in q:
            hits.append({
                "parent": e.get("parent") or e.get("parent_name"),
                "child": e.get("name") or e.get("child"),
                "parent_requested_version": repr(q["parent_requested_version"]),
                "resolution_status": e.get("resolution_status"),
            })
    out[name] = {
        "description": desc,
        "n_edges": len(edges),
        "parent_requested_version_hits": hits,
        "empty_string_qualifier_present": any(
            h["parent_requested_version"] == "''" for h in hits),
    }
    print(f"== {name}: {desc}")
    print(f"   edges={len(edges)} hits={json.dumps(hits)}")

(HERE / "probe_result.json").write_text(
    json.dumps(out, indent=2), encoding="utf-8")
empties = [k for k, v in out.items() if v["empty_string_qualifier_present"]]
print("EMPTY_STRING_QUALIFIER_SHAPES:", empties or "none")
