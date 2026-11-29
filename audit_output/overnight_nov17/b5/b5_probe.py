"""B-5 (a/b/c) red-first fixture probes — evidence for the remediation proposal.

Fixtures live in this evidence directory; extractors invoked directly (the
registry maps go-mod-graph.txt / Cargo.lock to the same functions).  No repo
files are modified.

  B-5a  non-graph content in a go-mod-graph.txt-named file -> observed
        envelope vs the finding's expected UNSUPPORTED_FORMAT;
        + preservation probes (genuine empty / UNRESOLVED-only graphs).
  B-5b  Cargo.lock git-sourced child -> observed qualifiers (parent-side only)
        vs expected child-side source disclosure (R2.5.1 precedent).
  B-5c  Cargo.lock two instances sharing name+version -> observed duplicate
        candidate strings vs expected deduped disclosure (yarn precedent).
"""
import json
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))

from analysis.lock_graph import gomod, cargo  # noqa: E402

HERE = Path(__file__).resolve().parent


def write(name: str, text: str) -> str:
    p = HERE / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def status_of(result: dict) -> dict:
    return {
        "graph_status": result.get("graph_status"),
        "n_edges": len(result.get("edges") or []),
        "tallies": result.get("tallies"),
        "limitations": (result.get("limitations") or [])[:2],
    }


out = {}

# ---------------- B-5a ----------------
nongraph = write(
    "fixture_a_nongraph__go-mod-graph.txt",
    "hello world\nthis file is not go mod graph output\nno edges here\n")
empty_graph = write("fixture_a_empty__go-mod-graph.txt", "")
unresolved_only = write(
    "fixture_a_unresolved_only__go-mod-graph.txt",
    "github.com/x/y@v1.0.0 github.com/a/b@v\n")
valid_graph = write(
    "fixture_a_valid__go-mod-graph.txt",
    "github.com/x/y@v1.0.0 github.com/a/b@v0.2.0\n"
    "github.com/a/b@v0.2.0 github.com/c/d@v0.1.0\n")
out["B5a"] = {
    "nongraph_content": status_of(gomod.extract_graph(nongraph)),
    "genuinely_empty_file": status_of(gomod.extract_graph(empty_graph)),
    "valid_graph_unresolved_only": status_of(gomod.extract_graph(unresolved_only)),
    "valid_graph_with_edges": status_of(gomod.extract_graph(valid_graph)),
}

# ---------------- B-5b ----------------
b_lock = write("fixture_b__Cargo.lock", """\
version = 3

[[package]]
name = "parent"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["child 1.0.0"]

[[package]]
name = "child"
version = "1.0.0"
source = "git+https://github.com/example/child?branch=main#abc123def4567890"
""")
res_b = cargo.extract(b_lock)
b_edges = [e for e in res_b.get("edges") or []
           if e.get("child_name") == "child"]
out["B5b"] = {
    "graph_status": res_b.get("graph_status"),
    "edge_qualifiers": b_edges[0].get("qualifiers") if b_edges else None,
    "has_parent_source_kind": bool(
        b_edges and (b_edges[0].get("qualifiers") or {}).get("source_kind")),
    "has_child_source_kind": bool(
        b_edges and (b_edges[0].get("qualifiers") or {}).get("child_source_kind")),
    "has_child_source": bool(
        b_edges and (b_edges[0].get("qualifiers") or {}).get("child_source")),
}

# ---------------- B-5c ----------------
c_lock = write("fixture_c__Cargo.lock", """\
version = 3

[[package]]
name = "parent"
version = "0.1.0"
dependencies = ["d"]

[[package]]
name = "d"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "d"
version = "1.0.0"
source = "git+https://github.com/example/d"
""")
res_c = cargo.extract(c_lock)
c_edges = [e for e in res_c.get("edges") or []
           if e.get("confidence") == "AMBIGUOUS"]
out["B5c"] = {
    "graph_status": res_c.get("graph_status"),
    "ambiguous_candidates": (c_edges[0].get("ambiguity") or {}).get("candidates") if c_edges else None,
    "candidates_have_duplicates": bool(c_edges) and len(
        set((c_edges[0].get("ambiguity") or {}).get("candidates") or [])) != len(
        (c_edges[0].get("ambiguity") or {}).get("candidates") or []),
}

(HERE / "b5_probe_result.json").write_text(
    json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
