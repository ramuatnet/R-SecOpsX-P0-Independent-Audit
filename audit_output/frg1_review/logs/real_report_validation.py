# F-RG-1 real-report validation (proposal §4 gate: real-file end-to-end).
# Identical logic to audit_output/frg2_ff/logs/ff_real_report_validation.py;
# LOGS points at audit_output/frg1/logs so prior evidence is never
# overwritten.  Post-F-RG-1 expectations:
#   1. mockito: 103 VERIFIED (101 + the 2 remediated combo edges);
#      oracle 0 WRONG / 0 MISSING (exact reconciliation -- the F-RG-1
#      delta is CLOSED).
#   2. micrometer: 547 edges -> 516 VERIFIED (493 + 23 remediated combo
#      identities); oracle 0 WRONG / 0 MISSING -- exact oracle agreement
#      (exit 0) for the FIRST TIME (the agreement-modulo-F-RG-1 delta is
#      eliminated).
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))
from analysis.lock_graph import gradle as gmod  # noqa: E402

LOGS = REPO / "audit_output" / "frg1_review" / "logs"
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


log("=== F-RG-1 REVIEW real-report validation ===")
log("")

# ---- mockito: exact reconciliation --------------------------------------
log("--- mockito-core (exact reconciliation gate) ---")
mock_raw = RAW / "mockito" / "raw_dependencies.txt"
res = gmod.extract(str(mock_raw))
log(f"  status={res['graph_status']} edges={len(res['edges'])} "
    f"tallies={json.dumps(res['tallies'])}")
ver = [e for e in res["edges"] if e["confidence"] == "VERIFIED"]
log(f"  VERIFIED={len(ver)} (target 103 = 101 + 2 remediated combo)")
old = json.loads((RAW / "mockito" / "gradle_edges.json").read_text(
    encoding="utf-8"))
combo_post = [e for e in res["edges"]
              if e["child_name"] == "com.google.guava:guava"
              and e["qualifiers"].get("conflict_resolved") == "true"]
log(f"  remediated combo edges: {len(combo_post)} "
    f"(clean child_version: "
    f"{sorted({e['child_version'] for e in combo_post})})")
edges_f = LOGS / "mockito_edges.json"
edges_f.write_text(json.dumps(res["edges"], indent=1), encoding="utf-8")
rc, out = oracle(mock_raw, edges_f)
(LOGS / "mockito_oracle.txt").write_text(out, encoding="utf-8")
wrong = next(l for l in out.splitlines() if l.startswith("WRONG (VERIFIED)"))
miss = next(l for l in out.splitlines() if l.startswith("MISSING (VERIFIED)"))
log(f"  oracle exit={rc} {wrong.strip()} {miss.strip()}")
log("")

# ---- micrometer: first exact agreement ----------------------------------
log("--- micrometer-core (first-exact-agreement gate) ---")
micro_raw = RAW / "micrometer" / "raw_dependencies.txt"
res = gmod.extract(str(micro_raw))
log(f"  status={res['graph_status']} edges={len(res['edges'])} "
    f"tallies={json.dumps(res['tallies'])}")
ver = [e for e in res["edges"] if e["confidence"] == "VERIFIED"]
log(f"  VERIFIED={len(ver)} (target 516 = 493 + 23 remediated combo "
    f"identities)")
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
log("")
log("=== validation complete ===")
(LOGS / "real_report_validation.txt").write_text("\n".join(OUT),
                                                 encoding="utf-8")
sys.exit(0 if rc == 0 else 1)
