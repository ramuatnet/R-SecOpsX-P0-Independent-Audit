# F-RG-1 review: pre/post edge-set identity accounting over BOTH real
# reports.  Pre-fix extractor materialized fresh from `git show 3fbc317`
# (no reliance on implementation-time artifacts).  Every changed identity
# between the pre-fix and post-fix extractions must be accounted for.
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))
LOGS = REPO / "audit_output" / "frg1_review" / "logs"
OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

# --- materialize the pre-fix extractor from 3fbc317 -----------------------
src = subprocess.run(
    ["git", "show", "3fbc317:analysis/lock_graph/gradle.py"],
    capture_output=True, text=True, cwd=str(REPO)).stdout
assert "version_selected_by_platform" in src  # sanity: 3fbc317 carries F-RG-2
assert "sel_star" not in src                  # sanity: pre-F-RG-1
pre_path = REPO / "audit_output" / "frg1_review" / "scratch" / \
    "gradle_prefix.py"
pre_path.write_text(src, encoding="utf-8")
import importlib.util
spec = importlib.util.spec_from_file_location("gradle_prefix", pre_path)
pre = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pre)
import analysis.lock_graph.gradle as post  # noqa: E402

def classify(edges):
    ver, empty, nres, cons = set(), set(), set(), set()
    for e in edges:
        ident = (e["parent_name"], e.get("parent_version") or "",
                 e["child_name"], e.get("child_version") or "")
        conf = e["confidence"]
        st = e.get("resolution_status") or ""
        if conf == "VERIFIED":
            ver.add(ident)
        elif st == "GRADLE_VERSION_NOT_RESOLVED":
            nres.add(ident)
        elif st == "GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY":
            cons.add(ident)
        else:
            empty.add(ident + (st,))
    return ver, empty, nres, cons

for name in ("mockito", "micrometer"):
    raw = str(REPO / "audit_output" / "real_gradle" / name /
              "raw_dependencies.txt")
    rp = pre.extract(raw)
    rq = post.extract(raw)
    log(f"=== {name} ===")
    log(f"  pre : status={rp['graph_status']} edges={len(rp['edges'])} "
        f"tallies={json.dumps(rp['tallies'])}")
    log(f"  post: status={rq['graph_status']} edges={len(rq['edges'])} "
        f"tallies={json.dumps(rq['tallies'])}")
    tp = classify(rp["edges"])
    tq = classify(rq["edges"])
    for label, a, b in (("VERIFIED", tp[0], tq[0]),
                        ("UNRESOLVED-empty", tp[1], tq[1]),
                        ("UNRESOLVED-(n)", tp[2], tq[2]),
                        ("UNRESOLVED-(c)", tp[3], tq[3])):
        gone, new = a - b, b - a
        log(f"  [{label}] pre={len(a)} post={len(b)} gone={len(gone)} "
            f"new={len(new)}")
        for t in sorted(gone):
            log(f"    - GONE: {t}")
        for t in sorted(new):
            log(f"    + NEW : {t}")
    # any identity changing CLASS (e.g. parent-version remediation under
    # (c)/(n) edges): pair gone/new by (parent_name, child_name)
    log("")

# --- payload byte-compare (embedded pre-fix payload == actual output) ----
log("=== FRG1_PREFIX_PAYLOAD vs actual pre-fix output ===")
tree = REPO / "audit_output" / "frg1" / "logs" / "m_combo_fixture_tree.txt"
fresh = pre.extract(str(tree))
captured = json.loads((REPO / "audit_output" / "frg1" / "logs" /
                       "combo_prefix_edges.json").read_text(encoding="utf-8"))
same_full = json.dumps(fresh["edges"], indent=1) == \
    json.dumps(captured, indent=1)
log(f"  fresh pre-fix extraction == captured JSON (full fields): "
    f"{same_full}")
# the byte-embedded test payload: extract FRG1_PREFIX_PAYLOAD from the
# committed test file and compare identity-relevant fields
test_src = (REPO / "tests" / "test_lock_graph_gradle.py").read_text(
    encoding="utf-8")
import ast
mod = ast.parse(test_src)
embedded = None
for node in mod.body:
    if isinstance(node, ast.Assign) and \
            getattr(node.targets[0], "id", "") == "FRG1_PREFIX_PAYLOAD":
        embedded = ast.literal_eval(node.value)
assert embedded is not None
fresh_keys = [{k: e.get(k) for k in ("parent_name", "parent_version",
                                     "child_name", "child_version",
                                     "confidence", "resolution_status",
                                     "fingerprint")}
              for e in fresh["edges"]]
emb_keys = [{k: e.get(k) for k in ("parent_name", "parent_version",
                                   "child_name", "child_version",
                                   "confidence", "resolution_status",
                                   "fingerprint")}
            for e in embedded]
log(f"  embedded payload identity-relevant fields == fresh pre-fix "
    f"output: {fresh_keys == emb_keys}")
qual_eq = all(sorted(a["qualifiers"].items()) == sorted(b["qualifiers"].items())
              for a, b in zip(embedded, fresh["edges"]))
log(f"  embedded qualifiers == fresh qualifiers: {qual_eq}")
(LOGS / "pre_post_accounting.txt").write_text("\n".join(OUT),
                                              encoding="utf-8")
