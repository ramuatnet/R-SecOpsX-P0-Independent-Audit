# F-RG-2 independent review: real-report verification + FULL oracle
# completeness reconciliation.  Loads BOTH extractor/oracle versions
# (pre-fix materialized from 5f32431; post-fix = working tree) and
# reconciles every source line of both preserved real reports.
# Writes reconciliation.txt alongside.  Read-only over repo content.
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
SCRATCH = REPO / "audit_output" / "frg2_review" / "scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO))

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

# --- both versions ---------------------------------------------------------
pre_src = subprocess.run(["git", "show", "5f32431:analysis/lock_graph/gradle.py"],
                         capture_output=True, text=True, cwd=str(REPO), check=True).stdout
(SCRATCH / "gradle_pre.py").write_text(pre_src, encoding="utf-8")
pre_og_src = subprocess.run(["git", "show", "5f32431:tools/oracle_gradle.py"],
                            capture_output=True, text=True, cwd=str(REPO), check=True).stdout
(SCRATCH / "oracle_pre.py").write_text(pre_og_src, encoding="utf-8")

from analysis.lock_graph import gradle as post_g  # noqa: E402
pre_g = load_mod("gradle_pre", SCRATCH / "gradle_pre.py")
post_og = load_mod("oracle_post", REPO / "tools" / "oracle_gradle.py")
pre_og = load_mod("oracle_pre", SCRATCH / "oracle_pre.py")

RAW = REPO / "audit_output" / "real_gradle"
mock_raw = RAW / "mockito" / "raw_dependencies.txt"
micro_raw = RAW / "micrometer" / "raw_dependencies.txt"

# =====================================================================
log("=== A. mockito: pre vs post extraction (conflict-path isolation) ===")
pre_m = pre_g.extract(str(mock_raw))
post_m = post_g.extract(str(mock_raw))
pre_edges = json.dumps(sorted(pre_m["edges"], key=lambda e: json.dumps(e, sort_keys=True)), sort_keys=True)
post_edges = json.dumps(sorted(post_m["edges"], key=lambda e: json.dumps(e, sort_keys=True)), sort_keys=True)
log(f"  pre: status={pre_m['graph_status']} edges={len(pre_m['edges'])}")
log(f"  post: status={post_m['graph_status']} edges={len(post_m['edges'])}")
log(f"  FULL edge payload identical: {pre_edges == post_edges}")
log(f"  tallies pre : {json.dumps(pre_m['tallies'])}")
log(f"  tallies post: {json.dumps(post_m['tallies'])}")

# =====================================================================
log("")
log("=== B. micrometer: pre vs post extraction ===")
pre_x = pre_g.extract(str(micro_raw))
post_x = post_g.extract(str(micro_raw))
log(f"  pre : status={pre_x['graph_status']} edges={len(pre_x['edges'])} "
    f"limitations={pre_x.get('limitations')}")
log(f"  post: status={post_x['graph_status']} edges={len(post_x['edges'])}")
log(f"  post tallies: {json.dumps(post_x['tallies'])}")

# =====================================================================
log("")
log("=== C. FULL line accounting of micrometer (no matching-total handwaving) ===")
lines = micro_raw.read_text(encoding="utf-8", errors="replace").splitlines()
classes = {"blank": 0, "task_banner": 0, "header_depth0": 0, "project_ref": 0,
           "platform_2part": 0, "conflict_3part_plain": 0,
           "conflict_3part_combo_FRG1": 0, "plain_3part": 0,
           "n_leaf_2part": 0, "unparseable_other": 0}
platform_lines, combo_lines, n_leaf_lines = [], [], []
for idx, raw in enumerate(lines, 1):
    line = raw.rstrip()
    if not line.strip():
        classes["blank"] += 1
        continue
    if re.match(r"^>\s*Task\b", line):
        classes["task_banner"] += 1
        continue
    parsed = post_g._split_decorations(line)
    if parsed is None:
        classes["blank"] += 1   # skipped decoration-less
        continue
    depth, body = parsed
    if depth == 0:
        classes["header_depth0"] += 1
        continue
    if post_g._is_project_reference(body):
        classes["project_ref"] += 1
        continue
    node = post_g._parse_node(body)
    arrow = re.search(r"\s+->\s*", body)
    stripped = re.sub(r"\s*\([nc]\)\s*$", "", body)
    if node is not None and node.get("version_selected_by_platform"):
        classes["platform_2part"] += 1
        platform_lines.append((idx, depth, body.strip(), node))
    elif arrow and stripped[:arrow.start()].count(":") == 2 and node is not None \
            and node.get("conflict") and str(node.get("version", "")).endswith(" (*)"):
        classes["conflict_3part_combo_FRG1"] += 1
        combo_lines.append((idx, depth, body.strip(), node))
    elif arrow and node is not None and node.get("conflict"):
        classes["conflict_3part_plain"] += 1
    elif node is not None:
        classes["plain_3part"] += 1
    else:
        # unparseable to the post-fix extractor
        if re.match(r"^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+ \(n\)$", body.strip()):
            classes["n_leaf_2part"] += 1
            n_leaf_lines.append((idx, depth, body.strip()))
        else:
            classes["unparseable_other"] += 1
            log(f"  UNCLASSIFIED node line {idx}: {body.strip()[:80]!r}")
total = sum(classes.values())
log(f"  classes: {json.dumps(classes)}")
log(f"  total classified = {total} == source lines {len(lines)}: {total == len(lines)}")

# =====================================================================
log("")
log("=== D. the 25 previously-skipped no-left-version lines (all accounted) ===")
noleft = [(i, d, b, n) for (i, d, b, n) in platform_lines]
log(f"  platform-shape lines parsed post-fix: {len(noleft)}")
for i, d, b, n in noleft:
    log(f"    line {i} depth={d} {b[:70]!r} -> {n['name']}@{n['version']!r} "
        f"{'RESOLVED' if n['version'] else ('UNRESOLVED' if n.get('not_resolved') else 'CONSTRAINT')}")
# the review's 25 count was lines matching g:a -> v (any depth); cross-check
recheck = [l for l in lines if re.match(r"^[| +]*(?:\+---|\\---) [A-Za-z0-9._-]+:[A-Za-z0-9._-]+ -> ", l)]
log(f"  raw-regex recount of no-left-version lines: {len(recheck)}")

# =====================================================================
log("")
log("=== E. skip-orphan reconciliation: old vs new oracle walk ===")
def walk(og, path, skip_mode):
    """skip_mode: 'new' (sentinel), 'stale' (true pre-fix: slot unchanged),
    'none' (the review rg_verify2 model: slot cleared -> direct)."""
    lines2 = Path(path).read_text(encoding="utf-8").splitlines()
    parents = [None] * 64
    orphans, parented, direct, stale_hits = 0, 0, 0, 0
    for raw in lines2:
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
            if skip_mode == "new":
                parents[depth] = {"name": "<unparseable>", "version": "",
                                  "project": False, "unknown": True}
            elif skip_mode == "none":
                parents[depth] = None
            # 'stale': leave the slot unchanged (true pre-fix behaviour)
            continue
        parent = parents[depth - 1] if depth >= 2 else None
        if depth == 1:
            direct += 1
            parents[depth] = node
            continue
        if parent is None or parent.get("unknown"):
            orphans += 1
            parents[depth] = node
            continue
        if parent.get("project"):
            direct += 1
            parents[depth] = node
            continue
        parented += 1
        parents[depth] = node
    return orphans, parented, direct

pre_orph, pre_par, pre_dir = walk(pre_og, micro_raw, "stale")
rev_orph, rev_par, rev_dir = walk(pre_og, micro_raw, "none")
post_orph, post_par, post_dir = walk(post_og, micro_raw, "new")
log(f"  OLD oracle (true stale-slot model): None-parent depth>=2 = {pre_orph} "
    f"(parented incl. stale-wrong={pre_par} direct={pre_dir})")
log(f"  OLD oracle (review rg_verify2 None-on-skip model): {rev_orph} "
    f"-- reproduces the reported 54: {rev_orph == 54}")
log(f"  NEW oracle (sentinel): unknown-parent depth>=2 = {post_orph} "
    f"(parented={post_par} direct={post_dir})")
log(f"  previously-orphaned now parented (review model): {rev_orph - post_orph}")

# =====================================================================
log("")
log("=== F. 48 F-RG-1 combo lines -> 23 unique MISSING attribution ===")
combo_idents = {(n["name"], n.get("version") or "") for (_, _, _, n) in combo_lines}
log(f"  combo lines classified: {len(combo_lines)} -> unique (name, version) = {len(combo_idents)}")
exp, exp_u, exp_c, direct = post_og.expected_edges(str(micro_raw))
edges = post_x["edges"]
got_v = {(e["parent_name"], e.get("parent_version") or "",
          e["child_name"], e.get("child_version") or "") for e in edges
         if e["confidence"] == "VERIFIED"}
missing = exp - got_v
wrong = got_v - exp
frg1 = [t for t in missing if any(str(v).endswith(" (*)") for v in (t[1], t[3]))]
other = [t for t in missing if not any(str(v).endswith(" (*)") for v in (t[1], t[3]))]
log(f"  expected={len(exp)} got={len(got_v)} WRONG={len(wrong)} MISSING={len(missing)}")
log(f"  F-RG-1-attributable={len(frg1)} unexplained={len(other)}")
combo_child = {(n["name"], n.get("version") or "") for (_, _, _, n) in combo_lines}
in_combo = [t for t in missing if (t[2], t[3]) in combo_child or (t[0], t[1]) in combo_child]
log(f"  MISSING tuples touching a combo identity (either side): {len(in_combo)}/{len(missing)}")
for t in other[:5]:
    log(f"    unexplained: {t}")

# =====================================================================
log("")
log("=== G. the 9 (n)-without-arrow leaves ===")
log(f"  classified: {len(n_leaf_lines)}")
for i, d, b in n_leaf_lines:
    log(f"    line {i} depth={d} {b!r}")
lims = post_x.get("limitations") or []
log(f"  limitations recorded: {len(lims)}")
log(f"  every leaf named in limitations: {all(any(b.split()[0].split(':')[0] in l or b.split(':')[0] in l for l in lims) for _, _, b in n_leaf_lines)}")
log(f"  tallies invalid_nodes == classified leaves: {post_x['tallies']['invalid_nodes'] == len(n_leaf_lines)}")
# oracle side: are they skipped WITHOUT creating expectations?
exp_names = {t[2] for t in exp} | {t[0] for t in exp}
leaf_names = {b.strip().split()[0] for _, _, b in n_leaf_lines}
log(f"  leaf identities appearing in oracle expectations (should be 0): "
    f"{len(leaf_names & exp_names)}")

# =====================================================================
log("")
log("=== H. oracle diagnostic truncation vs underlying accounting ===")
# the oracle prints sorted(missing)[:5] etc. -- verify the UNDERLYING sets
# are complete by comparing set sizes against the printed counts via the
# module API (already done in F) and against a fresh subprocess output.
proc = subprocess.run([sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
                       str(micro_raw), str(SCRATCH / "post_edges.json")] if False else
                      [sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
                       str(micro_raw), str(REPO / "audit_output/frg2/logs/micrometer_postfix_edges.json")],
                      capture_output=True, text=True, cwd=str(REPO))
printed_missing = re.search(r"MISSING \(VERIFIED\): (\d+)", proc.stdout)
printed_listed = proc.stdout.split("MISSING (VERIFIED):", 1)[1].split("\n", 1)[0].count("('")
log(f"  subprocess printed MISSING count={printed_missing.group(1) if printed_missing else '?'} "
    f"printed tuples={printed_listed} ([:5] truncation)")
log(f"  underlying set size (module API): {len(missing)} -- count matches printed: "
    f"{printed_missing and int(printed_missing.group(1)) == len(missing)}")

# =====================================================================
log("")
log("=== I. requested_version fabrication check on real payload ===")
fab = [e for e in post_x["edges"]
       if (e.get("qualifiers") or {}).get("version_selected_by_platform")
       and ("requested_version" in (e.get("qualifiers") or {}))]
log(f"  platform edges WITH a requested_version qualifier (must be 0): {len(fab)}")
nonplat_req = [e for e in post_x["edges"]
               if "requested_version" in (e.get("qualifiers") or {})
               and not (e.get("qualifiers") or {}).get("requested_version")]
log(f"  empty-string requested_version qualifiers anywhere (cosmetic note): {len(nonplat_req)}")
mock_plat = [e for e in post_m["edges"] if (e.get("qualifiers") or {}).get("version_selected_by_platform")]
log(f"  mockito platform edges (expect 0 -- no platform lines there): {len(mock_plat)}")

log("")
log("=== reconciliation complete ===")
(SCRATCH.parent / "logs" / "reconciliation.txt").write_text("\n".join(OUT), encoding="utf-8")
