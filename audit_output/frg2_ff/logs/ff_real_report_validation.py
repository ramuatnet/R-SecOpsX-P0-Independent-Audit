# F-RG-2 real-report validation re-run AT THE INTEGRATED FF HEAD (post-FF
# gate addition for this integration). Identical logic to the delivery-time
# audit_output/frg2/logs/real_report_validation.py; only LOGS points at
# frg2_ff/logs so the delivery evidence is never overwritten.
#   1. mockito: extraction identity-UNCHANGED vs the A2 pre-fix extraction
#      (mockito has no platform lines and no unparseable leaves).
#   2. mockito oracle: unchanged rejection side (0 WRONG, 2 MISSING =
#      the F-RG-1 combo edges -- F-RG-1 deliberately NOT fixed here).
#   3. micrometer: successful extraction; oracle agreement classified --
#      exact except the F-RG-1 combo delta (48 lines), which cannot be
#      closed without F-RG-1 (explicitly out of scope).
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))
from analysis.lock_graph import gradle as gmod  # noqa: E402

LOGS = REPO / "audit_output" / "frg2_ff" / "logs"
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


log("=== F-RG-2 real-report validation (integrated FF HEAD) ===")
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
edges_f = LOGS / "ff_mockito_edges.json"
edges_f.write_text(json.dumps(res["edges"], indent=1), encoding="utf-8")
rc, out = oracle(mock_raw, edges_f)
(LOGS / "ff_mockito_oracle.txt").write_text(out, encoding="utf-8")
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
edges_f = LOGS / "ff_micrometer_edges.json"
edges_f.write_text(json.dumps(res["edges"], indent=1), encoding="utf-8")
rc, out = oracle(micro_raw, edges_f)
(LOGS / "ff_micrometer_oracle.txt").write_text(out, encoding="utf-8")
for tag in ("oracle expected VERIFIED", "extractor VERIFIED",
            "WRONG (VERIFIED)", "MISSING (VERIFIED)",
            "WRONG ((c)", "MISSING ((c)",
            "WRONG ((n)", "MISSING ((n)",
            "CONSTRAINT CONFIDENCE", "ORACLE RESULT"):
    line = next((l for l in out.splitlines() if l.startswith(tag)), "")
    if line:
        log(f"  {line.strip()[:150]}")

# classify every MISSING (VERIFIED) tuple: F-RG-1-attributable iff a
# version field carries the trailing elision marker of the combo shape.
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
(LOGS / "ff_real_report_validation.txt").write_text("\n".join(OUT), encoding="utf-8")
sys.exit(0 if not other else 1)
