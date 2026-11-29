# F-RG-1 independent review: FULL source-line accounting of BOTH preserved
# real reports (adapted from the F-RG-2 review's reconciliation
# instrument; classification updated for the F-RG-1 semantics).
# Every line is classified; combo lines are individually verified
# (pre-fix parse = marker-contaminated selected version; post-fix parse =
# CLEAN selected version; post-fix oracle expects the clean identity).
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
SCRATCH = REPO / "audit_output" / "frg1_review" / "scratch"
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

pre_src = subprocess.run(
    ["git", "show", "3fbc317:analysis/lock_graph/gradle.py"],
    capture_output=True, text=True, cwd=str(REPO), check=True).stdout
(SCRATCH / "gradle_pre.py").write_text(pre_src, encoding="utf-8")
pre_og_src = subprocess.run(
    ["git", "show", "3fbc317:tools/oracle_gradle.py"],
    capture_output=True, text=True, cwd=str(REPO), check=True).stdout
(SCRATCH / "oracle_pre.py").write_text(pre_og_ort := pre_og_src,
                                       encoding="utf-8")

from analysis.lock_graph import gradle as post_g  # noqa: E402
pre_g = load_mod("gradle_pre_frg1", SCRATCH / "gradle_pre.py")
post_og = load_mod("oracle_post_frg1", REPO / "tools" / "oracle_gradle.py")
pre_og = load_mod("oracle_pre_frg1", SCRATCH / "oracle_pre.py")

RAW = REPO / "audit_output" / "real_gradle"

for name in ("micrometer", "mockito"):
    raw = RAW / name / "raw_dependencies.txt"
    lines = raw.read_text(encoding="utf-8", errors="replace").splitlines()
    log(f"=== {name}: FULL line accounting ({len(lines)} source lines) ===")
    classes = {"blank": 0, "task_banner": 0, "header_depth0": 0,
               "project_ref": 0, "platform_2part": 0,
               "platform_2part_elision": 0, "combo_3part_FRG1": 0,
               "conflict_3part_plain": 0, "plain_3part": 0,
               "n_leaf": 0, "unparseable_other": 0}
    combo_detail = []
    unclassified = 0
    for idx, rawline in enumerate(lines, 1):
        line = rawline.rstrip()
        if not line.strip():
            classes["blank"] += 1
            continue
        if re.match(r"^>\s*Task\b", line):
            classes["task_banner"] += 1
            continue
        parsed = post_g._split_decorations(line)
        if parsed is None:
            classes["blank"] += 1
            continue
        depth, body = parsed
        if depth == 0:
            classes["header_depth0"] += 1
            continue
        if post_g._is_project_reference(body):
            classes["project_ref"] += 1
            continue
        node = post_g._parse_node(body)
        pre_node = pre_g._parse_node(body)
        arrow = re.search(r"\s+->\s*(.*)$", body)
        selected_raw = arrow.group(1).strip() if arrow else ""
        left_colons = body[:arrow.start()].count(":") if arrow else 0
        if node is not None and node.get("version_selected_by_platform"):
            if selected_raw.endswith("(*)"):
                classes["platform_2part_elision"] += 1
            else:
                classes["platform_2part"] += 1
        elif arrow and left_colons == 2 and selected_raw.endswith("(*)"):
            classes["combo_3part_FRG1"] += 1
            ok_post = (node is not None and node.get("conflict")
                       and node["version"] == re.sub(
                           r"\s*\(\*\)\s*$", "", selected_raw).strip()
                       and not node["version"].endswith("(*)"))
            ok_pre = (pre_node is not None and pre_node.get("conflict")
                      and pre_node["version"].endswith("(*)"))
            og_post = post_og.parse_node(body)
            og_pre = pre_og.parse_node(body)
            ok_og_post = (og_post is not None
                          and og_post["version"] == node["version"])
            ok_og_pre = (og_pre is not None
                         and og_pre["version"].endswith("(*)"))
            combo_detail.append((idx, depth, body.strip(),
                                 node["version"], ok_pre, ok_post,
                                 ok_og_pre, ok_og_post))
        elif arrow and left_colons == 2 and node is not None \
                and node.get("conflict"):
            classes["conflict_3part_plain"] += 1
        elif node is not None:
            classes["plain_3part"] += 1
        else:
            if re.match(r"^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+ \((n|c)\)$",
                        body.strip()):
                classes["n_leaf"] += 1
            else:
                classes["unparseable_other"] += 1
                unclassified += 1
                log(f"  UNCLASSIFIED line {idx}: {body.strip()[:90]!r}")
    total = sum(classes.values())
    log(f"  classes: " + ", ".join(f"{k}={v}" for k, v in classes.items()))
    log(f"  total classified = {total} == source lines {len(lines)}: "
        f"{total == len(lines)}; unclassified-other = {unclassified}")
    log(f"  combo (F-RG-1) lines: {classes['combo_3part_FRG1']} -- "
        f"per-line pre/post/oracle verification:")
    bad = 0
    for (idx, depth, b, v, ok_pre, ok_post, ok_og_pre, ok_og_post) \
            in combo_detail:
        flag = "OK" if (ok_pre and ok_post and ok_og_pre and ok_og_post) \
            else "MISMATCH"
        if flag == "MISMATCH":
            bad += 1
        log(f"    line {idx} depth={depth} {b[:70]!r} -> clean={v!r} "
            f"[pre-contaminated={ok_pre} post-clean={ok_post} "
            f"og-pre={ok_og_pre} og-post={ok_og_post}] {flag}")
    log(f"  combo verification: {len(combo_detail)} lines, "
        f"{bad} mismatches")
    log("")

log("=== LINE ACCOUNTING COMPLETE ===")
(REPO / "audit_output" / "frg1_review" / "logs" / "line_accounting.txt")\
    .write_text("\n".join(OUT), encoding="utf-8")
