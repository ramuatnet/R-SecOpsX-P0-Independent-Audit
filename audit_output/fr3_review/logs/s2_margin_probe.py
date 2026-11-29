# Review instrument: S2 band margin distribution (post-fix code, 5 passes).
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

from core import regex_budget  # noqa: E402
from test_redos_budget import (  # noqa: E402
    _fr3_bundle, _run_js_rules, _spinners,
    _FR3_TOTAL_MULT, _FR3_TOTAL_FLOOR)

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

src = _fr3_bundle(5 * 1024 * 1024)
log("pass | quiet_total | contended_total | ratio | band(1.4q+100) | verdict")
for i in range(1, 6):
    regex_budget.begin_scan()
    quiet_total = sum(r["cpu_ms"] for r in _run_js_rules(src))
    with _spinners(1):
        regex_budget.begin_scan()
        rows = _run_js_rules(src)
    total = sum(r["cpu_ms"] for r in rows)
    limit = _FR3_TOTAL_MULT * quiet_total + _FR3_TOTAL_FLOOR
    verdict = "PASS" if total <= limit else "FAIL"
    log(f"  {i}  | {quiet_total:8.1f}   | {total:8.1f}        | "
        f"{total / quiet_total:.2f}x  | {limit:8.1f}       | {verdict}")
    # worst row for context
    worst = max(rows, key=lambda r: r["cpu_ms"])
    log(f"     worst contended row: {worst['rule_id']}="
        f"{worst['cpu_ms']:.1f} ms")

(LOGS := REPO / "audit_output" / "fr3_review" / "logs"
 ).joinpath("s2_margin_probe.txt").write_text("\n".join(OUT), encoding="utf-8")
