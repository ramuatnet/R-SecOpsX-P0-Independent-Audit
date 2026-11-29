# Overnight preflight real-report validation (identical logic to
# audit_output/frg2_ff/logs/ff_real_report_validation.py; only LOGS points
# at audit_output/overnight/preflight so prior evidence is never
# overwritten). Gates:
#   1. mockito: extraction identity-UNCHANGED vs the A2 pre-fix extraction.
#   2. mockito oracle: unchanged rejection side (0 WRONG, 2 MISSING =
#      the F-RG-1 combo edges -- F-RG-1 deliberately NOT fixed).
#   3. micrometer: successful extraction; oracle agreement classified --
#      exact except the F-RG-1 combo delta (agreement MODULO F-RG-1).
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))
from analysis.lock_graph import gradle as gmod  # noqa: E402

LOGS = REPO / "audit_output" / "overnight" / "preflight"
RAW = REPO / "audit_output" / "real_gradle"
OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)


def oracle(tree: Path, edges_json: Path):
    proc = subprocess.run(
        [sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
         str(tree), str(edges_json)],
        capture_output=True, text=True, cwd=str(REPO))
    return proc.returncode, proc.stdout


def ident_set(edges):
    return {(e["parent_name"], e.get("parent_version") or "",
             e["child_name"], e.get("child_version") or "",
             e["confidence"]) for e in edges}


log("=== overnight preflight real-report validation ===")
log("")

# ---- 1/2: mockito identity reconciliation + unchanged oracle side -------
log("--- mockito-core (identity-unchanged gate) ---")
mock_raw = RAW / "mockito" / "raw_dependencies.txt"
res = gmod.extract(str(mock_raw))
log(f"  status={res['graph_status']} edges={len(res['edges'])} "
    f"tallies={json.dumps(res['tallies'])}")
old = json.loads((RAW / "mockito" / "gradle_edges.json")
                 .read_text(encoding="utf-8"))
same = ident_set(res["edges"]) == ident_set(old)
log(f"  identity-set vs A2 pre-fix extraction: {'IDENTICAL' if same else 'DIFFERS'} "
    f"({len(res['edges'])} vs {len(old)})")
if not same:
    a, b = ident_set(res["edges"]), ident_set(old)
    log(f"    new-only={len(a - b)} old-only={len(b - a)}")
edges_f = LOGS / "mockito_edges.json"
edges_f.write_text(json.dumps(res["edges"], indent=1), encoding="utf-8")
rc, out = oracle(mock_raw, edges_f)
(LOGS / "mockito_oracle.txt").write_text(out, encoding="utf-8")
wrong = next(l for l in out.splitlines() if l.startswith("WRONG (VERIFIED)"))
miss = next(l for l in out.splitlines() if l.startswith("MISSING (VERIFIED)"))
log(f"  oracle exit={rc} {wrong.strip()} {miss.strip()}")
log("")

# ---- 3: micrometer extraction + oracle classification -------------
log("--- micrometer-core (extraction + oracle classification gate) ---")
micro_raw = RAW / "micrometer" / "raw_dependencies.txt"
res = gmod.extract(str(micro_raw))
log(f"  status={res['graph_status']} edges={len(res['edges'])} "
    f"tallies={json.dumps(res['tallies'])}")
ver = [e for e in res["edges"] if e["confidence"] == "VERIFIED"]
log(f"  VERIFIED={len(ver)} "
    f"platform-qualifier={sum(1 for e in res['edges'] if (e.get('qualifiers') or {}).get('version_selected_by_platform'))}")
edges_f = LOGS / "micrometer_edges.json"
edges_f.write_text(json.dumps(res["edges"], indent=1), encoding="utf-8")
rc, out = oracle(micro_raw, edges_f)
(LOGS / "micrometer_oracle.txt").write_text(out, encoding="utf-8")
for tag in ("oracle expected VERIFIED", "extractor VERIFIED",
            "WRONG (VERIFIED)", "MISSING (VERIFIED)",
            "WRONG ((c)", "MISSING ((c)",
            "WRONG ((n)", "MISSING ((n)",
            "CONSTRAINT CONFIDENCE", "ORACLE RESULT"):
    line = next((l for l in out.splitlines() if l.startswith(tag)), "")
    if line:
        log(f"  {line.strip()[:150]}")

import re as _re
missing_tuples = _re.findall(
    r"\('([^']+)', '([^']*)', '([^']+)', '([^']*)'\)",
    out.split("MISSING (VERIFIED):", 1)[-1].split("\n", 1)[0])
frg1 = [t for t in missing_tuples if t[1].endswith(" (*)") or t[3].endswith(" (*)")]
other = [t for t in missing_tuples if not (t[1].endswith(" (*)") or t[3].endswith(" (*)"))]
log(f"  MISSING classification: total={len(missing_tuples)} "
    f"F-RG-1-combo-attributable={len(frg1)} unexplained={len(other)}")
for t in other[:5]:
    log(f"    unexplained: {t}")
log("")
log("=== validation complete ===")
(LOGS / "real_report_validation.txt").write_text("\n".join(OUT), encoding="utf-8")
sys.exit(0 if not other else 1)
