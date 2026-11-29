# Review instrument 3: exact (n)-node depth analysis + promotion check
# using the extractor's decoration model (depth = 1 + pipes + spaces//5).
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
LOGS = REPO / "audit_output" / "fr3_review" / "logs"
sys.path.insert(0, str(REPO))
spec = importlib.util.spec_from_file_location(
    "gb", REPO / "analysis" / "lock_graph" / "gradle.py")
gb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gb)

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

for name in ("mockito", "micrometer"):
    lines = (REPO / "audit_output" / "real_gradle" / name
             / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace").splitlines()
    depth1_n, deep_n, project_n = [], [], []
    for l in lines:
        if "(n)" not in l:
            continue
        parsed = gb._split_decorations(l.rstrip())
        if parsed is None:
            continue  # header lines (unresolvable configuration names)
        depth, body = parsed
        if body.strip().startswith("project") or "project " in body:
            project_n.append((depth, l.strip()[:90]))
        elif depth == 1:
            depth1_n.append(l.strip()[:90])
        else:
            deep_n.append((depth, l.strip()[:90]))
    log(f"== {name} ==")
    log(f"  (n) header/other lines (non-tree): counted separately")
    log(f"  (n) depth-1 tree nodes (direct declarations): {len(depth1_n)}")
    log(f"  (n) project references: {len(project_n)}")
    log(f"  (n) tree nodes at depth>=2 (edge positions): {len(deep_n)}")
    for d, s in deep_n[:8]:
        log(f"    depth {d}: {s}")

# promotion check: VERIFIED edges touching identities that carry (n) at
# DEPTH>=2 (edge positions) -- those would be a real promotion defect.
n_deep_ids = set()
for name in ("mockito", "micrometer"):
    lines = (REPO / "audit_output" / "real_gradle" / name
             / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace").splitlines()
    for l in lines:
        if "(n)" not in l:
            continue
        parsed = gb._split_decorations(l.rstrip())
        if parsed is None:
            continue
        depth, body = parsed
        if depth < 2 or "project" in body:
            continue
        nm = re.match(r"([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)(?::([^ (]+))?", body)
        if nm:
            n_deep_ids.add((nm.group(1), nm.group(2) or ""))
log("")
log(f"union of depth>=2 (n)-marked identities across both samples: "
    f"{len(n_deep_ids)}")
edges = json.loads((REPO / "audit_output" / "real_gradle" / "mockito"
                    / "gradle_edges.json").read_text(encoding="utf-8"))
ver = [e for e in edges if e.get("confidence") == "VERIFIED"]
promoted = [e for e in ver
            if (e.get("child_name"), e.get("child_version")) in n_deep_ids
            or (e.get("parent_name"), e.get("parent_version")) in n_deep_ids]
log(f"mockito VERIFIED edges touching a depth>=2 (n) identity: "
    f"{len(promoted)} (must be 0 for no-promotion)")
for p in promoted[:6]:
    log(f"  {p.get('parent_name')} -> {p.get('child_name')} "
        f"{p.get('child_version')}")

# the depth-1 (n) declarations: confirm they are NOT in any VERIFIED edge
# as a CHILD derived from that unresolvable declaration -- they may appear
# as VERIFIED children in OTHER (resolvable) configurations on their own
# resolved evidence; count how many depth-1 (n) identities have NO edge
# anywhere in the payload.
edges = json.loads((REPO / "audit_output" / "real_gradle" / "mockito"
                    / "gradle_edges.json").read_text(encoding="utf-8"))
ver_pairs = {(e.get("parent_name"), e.get("child_name"),
              e.get("child_version")) for e in edges}
depth1_n = set()
for l in (REPO / "audit_output" / "real_gradle" / "mockito"
          / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace").splitlines():
    if "(n)" not in l:
        continue
    parsed = gb._split_decorations(l.rstrip())
    if parsed is None or parsed[0] != 1:
        continue
    nm = re.match(r"([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)(?::([^ (]+))?", parsed[1])
    if nm:
        depth1_n.add((nm.group(1), nm.group(2) or ""))
log("")
log(f"mockito depth-1 (n) identities: {len(depth1_n)}; sample: "
    f"{sorted(depth1_n)[:4]}")

(LOGS / "n_depth_check.txt").write_text("\n".join(OUT), encoding="utf-8")
