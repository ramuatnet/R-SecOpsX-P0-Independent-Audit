# Review instrument 2: (n) promotion check, oracle skip-orphan count,
# CDX/SPDX/join re-verification. Read-only.
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
LOGS = REPO / "audit_output" / "fr3_review" / "logs"
sys.path.insert(0, str(REPO))

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

spec = importlib.util.spec_from_file_location("og", REPO / "tools" / "oracle_gradle.py")
og = importlib.util.module_from_spec(spec)
spec.loader.exec_module(og)

TREE = re.compile(r"^[| +]*?(?:(\+---)|(\\---)) (.+)$")

log("=== 4. (n) cross-check: any depth>=2 non-project (n) node in either sample? ===")
for name in ("mockito", "micrometer"):
    lines = (REPO / "audit_output" / "real_gradle" / name
             / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace").splitlines()
    deep_n = []
    for l in lines:
        if "(n)" not in l:
            continue
        m = TREE.match(l)
        if not m:
            continue  # headers carry (n) too (unresolvable configuration)
        body = m.group(3)
        if "project " in body or body.strip().startswith("project"):
            continue
        deep_n.append(l.strip()[:100])
    log(f"  {name}: (n)-marked tree nodes at depth>=2 (non-project): "
        f"{len(deep_n)}")
    for d in deep_n[:6]:
        log(f"    {d}")

log("")
log("=== 4b. mockito VERIFIED edges vs (n)-marked identities ===")
edges = json.loads((REPO / "audit_output" / "real_gradle" / "mockito"
                    / "gradle_edges.json").read_text(encoding="utf-8"))
ver = [e for e in edges if e.get("confidence") == "VERIFIED"]
n_names = set()
for l in (REPO / "audit_output" / "real_gradle" / "mockito"
          / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace").splitlines():
    if "(n)" not in l:
        continue
    m = TREE.match(l)
    if not m:
        continue
    body = m.group(3)
    nm = re.match(r"([A-Za-z0-9._-]+:[A-Za-z0-9._-]+)(?::([^ (]+))?", body)
    if nm:
        n_names.add((nm.group(1), nm.group(2) or ""))
promoted = [e for e in ver
            if (e.get("child_name"), e.get("child_version")) in n_names
            or (e.get("parent_name"), e.get("parent_version")) in n_names]
log(f"  VERIFIED edges touching an (n)-marked (name, version) identity: "
    f"{len(promoted)}")
for p in promoted[:6]:
    log(f"    {p.get('parent_name')} -> {p.get('child_name')} "
        f"{p.get('child_version')}")

log("")
log("=== 5. oracle skip-orphan misattribution (micrometer) ===")
mlines = (REPO / "audit_output" / "real_gradle" / "micrometer"
          / "raw_dependencies.txt").read_text(
    encoding="utf-8", errors="replace").splitlines()
parents = [None] * 64
orphans = 0
total_edges_would_be = 0
for raw in mlines:
    line = raw.rstrip()
    if not line.strip() or re.match(r"^>\s*Task\b", line):
        continue
    parsed = og.consume_decoration(line)
    if parsed is None:
        continue
    depth, body = parsed
    if depth == 0:
        parents = [None] * 64
        continue
    if og.parse_project(body) is not None:
        parents[depth] = og.parse_project(body)
        continue
    node = og.parse_node(body)
    if node is None:
        parents[depth] = None   # the skip leaves a hole
        continue
    parent = parents[depth - 1] if depth >= 2 else None
    if depth == 1 or parent is None or parent.get("project"):
        orphans += 1 if (depth >= 2 and parent is None) else 0
        parents[depth] = node
        continue
    parents[depth] = node
    total_edges_would_be += 1
log(f"  oracle-model walk: depth>=2 nodes with NO parent (skip-orphans): "
    f"{orphans}")
log(f"  oracle-model parented edges (excluding skip-orphan reattribution): "
    f"{total_edges_would_be}")

log("")
log("=== 6. CDX/SPDX/join re-verification (preserved payloads) ===")
for name in ("mockito", "micrometer"):
    pdir = REPO / "audit_output" / "real_gradle" / name / "scan"
    cdx = json.loads((pdir / "Security_CycloneDX.json").read_text(
        encoding="utf-8"))
    comps = cdx.get("components", [])
    gcomp = [c for c in comps
             if "gradle" in (c.get("purl") or "").lower()
             or "gradle" in (c.get("bom-ref") or "").lower()]
    spdx = json.loads((pdir / "Security_SPDX.spdx.json").read_text(
        encoding="utf-8"))
    grel = [r for r in spdx.get("relationships", [])
            if "gradle" in json.dumps(r).lower()]
    data = json.loads((pdir / "clean_report.json").read_text(
        encoding="utf-8"))
    join = data.get("verified_edge_join") or {}
    dg = data.get("dependency_graph") or {}
    log(f"  {name}: CDX components={len(comps)} gradle-string={len(gcomp)} "
        f"| SPDX rels={len(spdx.get('relationships', []))} "
        f"gradle-string={len(grel)} | graph_status={dg.get('graph_status')} "
        f"| join edges_seen={join.get('edges_seen')} "
        f"matched={join.get('matched')} parented={join.get('parented')}")

(LOGS / "rg_verify2.txt").write_text("\n".join(OUT), encoding="utf-8")
